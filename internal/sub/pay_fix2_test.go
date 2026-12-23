// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// 收付款模块第二轮修复的回归测试：Creem standard-webhooks 签名、提前退款、按收银台 ID 定位订单、吞错修复。
package sub

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- Creem standard-webhooks（webhook-id / webhook-timestamp / webhook-signature） ----

// payFix2StdSecret 是 standard-webhooks 格式的密钥（whsec_ + base64）。
var payFix2StdKey = []byte("0123456789abcdef0123456789abcdef")
var payFix2StdSecret = "whsec_" + base64.StdEncoding.EncodeToString(payFix2StdKey)

func (e *s2Env) configureCreemSecret(secret string) {
	enc, _ := e.box.Encrypt(secret)
	if err := e.payDB.SavePayChannelConfig(&PayChannelConfig{Channel: "creem", DisplayName: "Creem", WebhookSecret: enc, Enabled: true}); err != nil {
		e.t.Fatal(err)
	}
	if err := e.reg.Reload(); err != nil {
		e.t.Fatal(err)
	}
}

func stdWebhookSig(key []byte, id string, ts int64, body string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + strconv.FormatInt(ts, 10) + "." + body))
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func legacySig(secret, body string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	return fmt.Sprintf("%x", mac.Sum(nil))
}

func (e *s2Env) creemRequest(body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/creem", strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func TestPayFix2_Creem_StandardWebhookAccepted(t *testing.T) {
	e := newS2Env(t)
	e.configureCreemSecret(payFix2StdSecret)
	u, _ := e.user("pf2_std1", false)
	const ord = "ORD-PF2-STD1"
	e.newOrder(ord, u.ID, 1, 999)
	body := s2PayBody("evt_pf2_std1", ord, 999, "USD")
	ts := time.Now().Unix()
	rec := e.creemRequest(body, map[string]string{
		"webhook-id": "msg_1", "webhook-timestamp": strconv.FormatInt(ts, 10),
		"webhook-signature": "v1,bm90LXRoZS1zaWc= " + stdWebhookSig(payFix2StdKey, "msg_1", ts, body),
	})
	if rec.Code != http.StatusOK || e.incomeStatus(ord) != "completed" {
		t.Fatalf("valid standard-webhooks delivery must be accepted: %d %s", rec.Code, rec.Body.String())
	}
}

// 带齐 standard-webhooks 头时必须按新格式校验（与 creem-sdk 一致，不回落旧格式）：
// 时间戳超出 300 秒窗口或签名不对，即使同时带了有效的旧 creem-signature 也拒绝。
func TestPayFix2_Creem_StandardWebhookRejected(t *testing.T) {
	e := newS2Env(t)
	e.configureCreemSecret(payFix2StdSecret)
	u, _ := e.user("pf2_std2", false)
	now := time.Now().Unix() // 容差 300 秒：边界值（301）在测试运行跨秒时会落进容差内而偶发失败，所以取 360
	cases := []struct {
		name string
		ts   int64
		sig  func(body string, ts int64) string
	}{
		{"too old", now - 360, func(b string, ts int64) string { return stdWebhookSig(payFix2StdKey, "msg_2", ts, b) }},
		{"too new", now + 360, func(b string, ts int64) string { return stdWebhookSig(payFix2StdKey, "msg_2", ts, b) }},
		{"bad signature", now, func(b string, ts int64) string { return stdWebhookSig([]byte("wrong-key"), "msg_2", ts, b) }},
		{"other message id", now, func(b string, ts int64) string { return stdWebhookSig(payFix2StdKey, "msg_other", ts, b) }},
	}
	for i, c := range cases {
		ord := fmt.Sprintf("ORD-PF2-STD2-%d", i)
		e.newOrder(ord, u.ID, 1, 999)
		body := s2PayBody(fmt.Sprintf("evt_pf2_std2_%d", i), ord, 999, "USD")
		rec := e.creemRequest(body, map[string]string{
			"webhook-id": "msg_2", "webhook-timestamp": strconv.FormatInt(c.ts, 10), "webhook-signature": c.sig(body, c.ts),
			"creem-signature": legacySig(payFix2StdSecret, body),
		})
		if rec.Code != http.StatusUnauthorized || e.incomeStatus(ord) != "pending" {
			t.Fatalf("%s: must be rejected, got %d %s (order %s)", c.name, rec.Code, rec.Body.String(), e.incomeStatus(ord))
		}
	}
}

// ---- 退款先于到账到达：不能丢 ----

func (e *s2Env) activeSubs(uid uint64) int {
	e.t.Helper()
	subs, err := e.aeroDB.ListSubscriptions(uid)
	if err != nil {
		e.t.Fatal(err)
	}
	n := 0
	for _, s := range subs {
		if s.Status && s.ExpireAt.After(time.Now().Add(24*time.Hour)) {
			n++
		}
	}
	return n
}

func TestPayFix2_EarlyFullRefund_NotFulfilled(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("pf2_early1", false)
	const ord = "ORD-PF2-EARLY1"
	e.newOrder(ord, u.ID, 1, 999)

	if rec := e.webhook(s2RefundBody("evt_pf2_e1_ref", ord, 999)); rec.Code != http.StatusOK {
		t.Fatalf("early refund must be accepted for later: %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.webhook(s2PayBody("evt_pf2_e1_pay", ord, 999, "USD")); rec.Code != http.StatusOK {
		t.Fatalf("pay: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.incomeStatus(ord); st != "refunded" {
		t.Fatalf("payment after a full refund must end refunded, got %s", st)
	}
	if n := e.activeSubs(u.ID); n != 0 {
		t.Fatalf("fully refunded order must not be fulfilled, %d active subscriptions", n)
	}
	if got, out := e.refundedCents(ord), e.outTotal(); got != 999 || out != 999 {
		t.Fatalf("refund must be booked once: refunded=%d out=%d", got, out)
	}
	if st := e.orderStatus(ord); st != "refunded" {
		t.Fatalf("aero.db order must be refunded, got %s", st)
	}
	// 提前退款事件重投：不再记账
	e.webhook(s2RefundBody("evt_pf2_e1_ref", ord, 999))
	if out := e.outTotal(); out != 999 {
		t.Fatalf("redelivered early refund must not book again: out=%d", out)
	}
}

func TestPayFix2_EarlyPartialRefund_FulfilledAndBooked(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("pf2_early2", false)
	const ord = "ORD-PF2-EARLY2"
	e.newOrder(ord, u.ID, 1, 999)
	e.webhook(s2RefundBody("evt_pf2_e2_ref", ord, 400))
	e.webhook(s2PayBody("evt_pf2_e2_pay", ord, 999, "USD"))
	if got, st := e.refundedCents(ord), e.incomeStatus(ord); got != 400 || st != "completed" {
		t.Fatalf("early partial refund must be booked on payment: refunded=%d status=%s", got, st)
	}
	if n := e.activeSubs(u.ID); n != 1 {
		t.Fatalf("partial refund keeps the subscription, got %d active", n)
	}
}

// 并发 + 乱序：到账与全额退款（各重投数次）同时到达，无论谁先，最终都是已退款、只记一次账、没有有效订阅。
func TestPayFix2_RefundAndPaymentConcurrent(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	for i := 0; i < 6; i++ {
		u, _ := e.user(fmt.Sprintf("pf2_conc%d", i), false)
		ord := fmt.Sprintf("ORD-PF2-CONC-%d", i)
		e.newOrder(ord, u.ID, 1, 999)
		pay := s2PayBody("evt_pf2_c_pay_"+ord, ord, 999, "USD")
		ref := s2RefundBody("evt_pf2_c_ref_"+ord, ord, 999)
		var wg sync.WaitGroup
		for j := 0; j < 6; j++ {
			wg.Add(1)
			body := pay
			if (i+j)%2 == 0 {
				body = ref
			}
			go func() {
				defer wg.Done()
				e.webhook(body)
			}()
		}
		wg.Wait()
		// 吊销若因并发留下待办，补做一次（与对账循环相同）
		if _, err := e.wh.ReconcilePendingRevocations(); err != nil {
			t.Fatal(err)
		}
		if st := e.incomeStatus(ord); st != "refunded" {
			t.Fatalf("%s: want refunded, got %s", ord, st)
		}
		if got := e.refundedCents(ord); got != 999 {
			t.Fatalf("%s: refunded_cents=%d", ord, got)
		}
		var out, in int64
		_ = e.payDB.db.QueryRow(`SELECT COALESCE(SUM(amount_cents),0) FROM double_entry_ledger WHERE direction='OUT' AND channel_ref LIKE ?`, "%"+ord+"%").Scan(&out)
		_ = e.payDB.db.QueryRow(`SELECT COALESCE(SUM(amount_cents),0) FROM double_entry_ledger WHERE direction='IN' AND channel_ref = ?`, ord).Scan(&in)
		if in != 999 || out != 999 {
			t.Fatalf("%s: want IN 999 / OUT 999, got %d / %d", ord, in, out)
		}
		if n := e.activeSubs(u.ID); n != 0 {
			t.Fatalf("%s: refunded order must leave no active subscription, got %d", ord, n)
		}
	}
}

// ---- 退款只带收银台 ID：按下单时落库的 external_id 定位订单 ----

func TestPayFix2_Creem_RefundLocatedByCheckoutID(t *testing.T) {
	e := newS2Env(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "ch_pf2_live_1", "checkout_url": "https://pay.example/ch_pf2_live_1"})
	}))
	defer srv.Close()
	gw := NewCreemGateway("live_key", s2Secret, false, nil)
	gw.baseURL = srv.URL
	e.reg.mu.Lock()
	e.reg.gateways["creem"] = gw
	e.reg.mu.Unlock()

	u, tok := e.user("pf2_ext", false)
	rec := e.do(http.MethodPost, "/api/v1/orders/checkout/", "Bearer", tok, `{"plan_id":1,"channel":"creem"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("checkout: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data struct {
			OrderNo string `json:"order_no"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	ord := resp.Data.OrderNo
	e.webhook(s2PayBody("evt_pf2_ext_pay", ord, 999, "USD"))
	if st := e.incomeStatus(ord); st != "completed" {
		t.Fatalf("pay: %s", st)
	}
	// 线上格式的退款：checkout 只是 ID 字符串，没有 request_id / metadata
	refund := `{"id":"evt_pf2_ext_ref","eventType":"refund.created","object":{"id":"ref_1","object":"refund","status":"succeeded",
		"refund_amount":999,"refund_currency":"USD","checkout":"ch_pf2_live_1","order":"ord_x","customer":"cust_x"}}`
	if rec := e.webhook(refund); rec.Code != http.StatusOK {
		t.Fatalf("refund: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.incomeStatus(ord); st != "refunded" {
		t.Fatalf("refund carrying only the checkout id must refund the order, got %s", st)
	}
	if n := e.activeSubs(u.ID); n != 0 {
		t.Fatalf("refunded order must revoke, %d active", n)
	}
}

// ---- 吞错修复 ----

// failingStore 在指定方法上注入失败。
type failingStore struct {
	UserStore
	failList, failRenew, failGetOrder atomic.Int32
}

func (f *failingStore) ListSubscriptions(uid uint64) ([]*Subscription, error) {
	if f.failList.Add(-1) >= 0 {
		return nil, errors.New("injected list failure")
	}
	return f.UserStore.ListSubscriptions(uid)
}

func (f *failingStore) RenewSubscription(subID string, months int32, price int64, name string) (*Subscription, error) {
	if f.failRenew.Add(-1) >= 0 {
		return nil, errors.New("injected renew failure")
	}
	return f.UserStore.RenewSubscription(subID, months, price, name)
}

// 履约改走按订单幂等的续期后，续期失败同样在这里注入。
func (f *failingStore) RenewSubscriptionForOrder(orderNo, subID string, months int32, price int64, name string, notBefore time.Time) (OrderFulfillment, error) {
	if f.failRenew.Add(-1) >= 0 {
		return OrderFulfillment{}, errors.New("injected renew failure")
	}
	return f.UserStore.RenewSubscriptionForOrder(orderNo, subID, months, price, name, notBefore)
}

func (f *failingStore) GetOrderByOrderNo(no string) (*Order, error) {
	if f.failGetOrder.Add(-1) >= 0 {
		return nil, errors.New("injected order failure")
	}
	return f.UserStore.GetOrderByOrderNo(no)
}

// 读订阅失败：不得当成“没有订阅”再新开一条；返回 5xx，由对账补齐。
func TestPayFix2_Fulfill_ListSubscriptionsErrorNotSwallowed(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	fs := &failingStore{UserStore: e.aeroDB}
	e.wh.userStore = fs
	u, _ := e.user("pf2_list", false)
	const ord = "ORD-PF2-LIST"
	e.newOrder(ord, u.ID, 1, 999)
	fs.failList.Store(1)
	if rec := e.webhook(s2PayBody("evt_pf2_list", ord, 999, "USD")); rec.Code != http.StatusInternalServerError {
		t.Fatalf("list failure must surface as 5xx, got %d", rec.Code)
	}
	if subs, _ := e.aeroDB.ListSubscriptions(u.ID); len(subs) != 0 {
		t.Fatalf("no subscription may be created on a failed lookup, got %d", len(subs))
	}
	if n, err := e.wh.ReconcileUnfulfilledOrders(); err != nil || n != 1 {
		t.Fatalf("reconcile must fulfill the order: %d %v", n, err)
	}
	if subs, _ := e.aeroDB.ListSubscriptions(u.ID); len(subs) != 1 {
		t.Fatalf("want exactly 1 subscription after reconcile, got %d", len(subs))
	}
}

// 续期失败：不得改为新开第二条订阅。
func TestPayFix2_Fulfill_RenewErrorNotSwallowed(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	fs := &failingStore{UserStore: e.aeroDB}
	e.wh.userStore = fs
	u, _ := e.user("pf2_renew", false)
	e.newOrder("ORD-PF2-RN1", u.ID, 1, 999)
	e.newOrder("ORD-PF2-RN2", u.ID, 1, 999)
	e.webhook(s2PayBody("evt_pf2_rn1", "ORD-PF2-RN1", 999, "USD"))
	fs.failRenew.Store(1)
	if rec := e.webhook(s2PayBody("evt_pf2_rn2", "ORD-PF2-RN2", 999, "USD")); rec.Code != http.StatusInternalServerError {
		t.Fatalf("renew failure must surface as 5xx, got %d", rec.Code)
	}
	if subs, _ := e.aeroDB.ListSubscriptions(u.ID); len(subs) != 1 {
		t.Fatalf("renew failure must not create a second subscription, got %d", len(subs))
	}
}

func closedAeroDB(t *testing.T) *AeroDB {
	t.Helper()
	db, err := NewAeroDB(filepath.Join(t.TempDir(), "closed.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return db
}

// orderReadFailStore 在读订单（套餐快照所在）上注入库故障（不是“订单不存在”）。
type orderReadFailStore struct {
	UserStore
	fail atomic.Bool
}

func (f *orderReadFailStore) GetOrderByOrderNo(orderNo string) (*Order, error) {
	if f.fail.Load() {
		return nil, errors.New("injected order read failure")
	}
	return f.UserStore.GetOrderByOrderNo(orderNo)
}

// 读套餐快照失败（库故障，不是快照缺失）：不得按默认时长开通或吊销，也不得转人工（临时故障由对账重试）。
// 履约与退款扣回按订单的套餐快照执行（审核 M3），故障注入点从 billing 移到订单读取；billing 故障不再影响履约。
func TestPayFix2_PlanLookupErrorNotSwallowed(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("pf2_plan", false)
	e.newOrder("ORD-PF2-PL1", u.ID, 1, 999)
	fs := &orderReadFailStore{UserStore: e.aeroDB}
	e.wh.userStore = fs
	broken := NewBillingService(closedAeroDB(t))
	e.wh.billing = broken // 履约不再读当前套餐：billing 故障与本测试结果无关

	fs.fail.Store(true)
	if rec := e.webhook(s2PayBody("evt_pf2_pl1", "ORD-PF2-PL1", 999, "USD")); rec.Code != http.StatusInternalServerError {
		t.Fatalf("plan snapshot lookup failure must surface as 5xx on fulfill, got %d", rec.Code)
	}
	if subs, _ := e.aeroDB.ListSubscriptions(u.ID); len(subs) != 0 {
		t.Fatalf("must not fulfill with default plan values, got %d subscriptions", len(subs))
	}
	if ord, _ := e.aeroDB.GetOrderByOrderNo("ORD-PF2-PL1"); ord == nil || ord.Status == orderStatusManualReview {
		t.Fatalf("a transient read failure must not move the order to manual review: %+v", ord)
	}

	fs.fail.Store(false)
	if n, err := e.wh.ReconcileUnfulfilledOrders(); err != nil || n != 1 {
		t.Fatalf("reconcile must fulfil once the order can be read: %d %v", n, err)
	}
	fs.fail.Store(true)
	e.webhook(s2RefundBody("evt_pf2_pl1_ref", "ORD-PF2-PL1", 999))
	if st := e.revokeState("ORD-PF2-PL1"); st != revokePending {
		t.Fatalf("revocation must stay pending while the plan snapshot cannot be read, got %q", st)
	}
	if _, err := broken.GetPlan(1); err == nil {
		t.Fatal("GetPlan must report the database failure instead of falling back to in-memory defaults")
	}
	if _, err := broken.CreatePlan("x", 1, 1, 1); err == nil {
		t.Fatal("CreatePlan must report the database failure instead of creating an in-memory plan")
	}
}

// 已下架的套餐不能再下单。
func TestPayFix2_Checkout_DisabledPlanRejected(t *testing.T) {
	e := newS2Env(t)
	off := false
	if err := e.aeroDB.UpdatePlan(1, nil, nil, nil, &off, nil); err != nil {
		t.Fatal(err)
	}
	_, tok := e.user("pf2_off", false)
	if rec := e.do(http.MethodPost, "/api/v1/orders/checkout/", "Bearer", tok, `{"plan_id":1,"channel":"creem"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled plan: want 404, got %d %s", rec.Code, rec.Body.String())
	}
}

// 修改不存在的套餐：报 404，不再报“成功”。
func TestPayFix2_UpdatePlan_ErrorReported(t *testing.T) {
	e := newS2Env(t)
	_, admin := e.user("pf2_admin_plan", true)
	if rec := e.do(http.MethodPatch, "/api/v1/plans/999/", "Bearer", admin, `{"price_cents":1}`); rec.Code != http.StatusNotFound {
		t.Fatalf("update of a missing plan: want 404, got %d %s", rec.Code, rec.Body.String())
	}
}

// 列表遇到坏行如实报错（以前跳过：对账会漏单）。
func TestPayFix2_ListScanErrorsReported(t *testing.T) {
	e := newS2Env(t)
	now := time.Now().Format(time.RFC3339)
	mustExec := func(q string, args ...any) {
		if _, err := e.payDB.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(`INSERT INTO income (order_no, user_id, plan_id, plan_name, amount_cents, pay_channel, status, created_at)
		VALUES ('ORD-BAD', 'not-a-number', 1, 'x', 999, 'creem', 'completed', ?)`, now)
	mustExec(`INSERT INTO double_entry_ledger (ledger_no, user_id, amount_cents, direction, channel, created_at)
		VALUES ('LDG-BAD', 0, 'x', 'IN', 'creem', ?)`, now)
	mustExec(`UPDATE pay_channel_config SET priority = 'x' WHERE channel = 'creem'`)

	if _, _, err := e.payDB.ListIncome(0, 10); err == nil {
		t.Fatal("ListIncome must report a bad row")
	}
	if _, err := e.payDB.ListCompletedIncomeAfter(0, 10); err == nil {
		t.Fatal("ListCompletedIncomeAfter must report a bad row")
	}
	if _, _, err := e.payDB.List(0, 10); err == nil {
		t.Fatal("ledger List must report a bad row")
	}
	if _, err := e.payDB.ListUnsettled("IN"); err == nil {
		t.Fatal("ListUnsettled must report a bad row")
	}
	if _, err := e.payDB.ListPayChannelConfigs(); err == nil {
		t.Fatal("ListPayChannelConfigs must report a bad row")
	}
	if err := e.payDB.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.payDB.GetDailySummary(time.Now()); err == nil {
		t.Fatal("GetDailySummary must report a query failure")
	}
}

// 默认数据写入失败时建库报错（以前吞掉）。
func TestPayFix2_NewAeroPayDB_SeedErrorReported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aeropay.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// 结构不兼容的旧表：CREATE TABLE IF NOT EXISTS 会跳过它，随后的默认通道写入必然失败
	if _, err := db.Exec(`CREATE TABLE pay_channel_config (id INTEGER PRIMARY KEY, channel TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if p, err := NewAeroPayDB(path); err == nil {
		_ = p.Close()
		t.Fatal("NewAeroPayDB must report a failed default-data write")
	}
}

// 保存通道配置后网关重载失败：如实报错，不再报“保存成功”。
func TestPayFix2_SaveAccount_ReloadErrorReported(t *testing.T) {
	e := newS2Env(t)
	other, err := NewAeroPayDB(filepath.Join(t.TempDir(), "other.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = other.Close()
	e.reg.payDB = other
	_, admin := e.user("pf2_admin_acct", true)
	rec := e.do(http.MethodPost, "/api/v1/payment/accounts", "Bearer", admin, `{"channel":"creem","enabled":true}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("reload failure must be reported, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestPayFix2_RegistryLoadErrorLogged(t *testing.T) {
	closed, err := NewAeroPayDB(filepath.Join(t.TempDir(), "closed.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	buf := &lockedBuf{}
	prev := log.Writer()
	log.SetOutput(buf)
	defer log.SetOutput(prev)
	NewGatewayRegistry(closed, nil)
	if !strings.Contains(buf.String(), "load payment gateways") {
		t.Fatalf("registry load failure must be logged, got %q", buf.String())
	}
}

func TestPayFix2_ReconcileOrderLoadErrorLogged(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	// 请求之前换上存储（之后只改原子计数），避免与履约后的异步同步协程竞争读字段
	fs := &failingStore{UserStore: e.aeroDB}
	e.wh.userStore = fs
	u, _ := e.user("pf2_recon", false)
	e.newOrder("ORD-PF2-RC", u.ID, 1, 999)
	e.webhook(s2PayBody("evt_pf2_rc", "ORD-PF2-RC", 999, "USD"))
	fs.failGetOrder.Store(1)
	buf := &lockedBuf{}
	prev := log.Writer()
	log.SetOutput(buf)
	defer log.SetOutput(prev)
	if _, err := e.wh.ReconcileUnfulfilledOrders(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "ORD-PF2-RC") {
		t.Fatalf("reconcile must log an order it could not load, got %q", buf.String())
	}
}

func TestPayFix2_LedgerSummary_BadDateRejected(t *testing.T) {
	e := newS2Env(t)
	NewLedgerHandler(e.payDB).RegisterRoutes(e.mux)
	_, admin := e.user("pf2_admin_sum", true)
	if rec := e.do(http.MethodGet, "/api/v1/ledger/summary?date=2026-13-45", "Bearer", admin, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad date: want 400, got %d", rec.Code)
	}
}

// 手工入账：远程记账失败或没有任何账本时如实报错（以前后台发送、丢弃错误，照样返回“已入账”）。
func TestPayFix2_PayIn_LedgerFailureReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer srv.Close()
	if _, err := NewPayInService(srv.URL, nil).CreateOrder(1, "alipay", 100); err == nil {
		t.Fatal("remote ledger failure must be reported")
	}
	if _, err := NewPayInService("", nil).CreateOrder(1, "alipay", 100); err == nil {
		t.Fatal("an order without any ledger must be rejected")
	}
}

// hookStore 在履约读取用户时（第一次 GetUser）触发一次回调，用来把退款精确地插进“入账成功”与“开通订阅”之间。
type hookStore struct {
	UserStore
	once sync.Once
	hook func()
}

func (h *hookStore) GetUser(id uint64) (*User, error) {
	h.once.Do(h.hook)
	return h.UserStore.GetUser(id)
}

// 退款落在入账与开通之间：吊销不得抢在开通之前“找不到订阅就算完成”，最终不能留下有效订阅。
func TestPayFix2_RefundDuringFulfillment_Revokes(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("pf2_mid", false)
	const ord = "ORD-PF2-MID"
	e.newOrder(ord, u.ID, 1, 999)
	done := make(chan struct{})
	e.wh.userStore = &hookStore{UserStore: e.aeroDB, hook: func() {
		go func() {
			defer close(done)
			e.webhook(s2RefundBody("evt_pf2_mid_ref", ord, 999))
		}()
		// 给退款足够时间：旧代码里它会在这段时间内跑完（找不到订阅即记为完成）；新代码里它会等履约释放锁
		select {
		case <-done:
		case <-time.After(300 * time.Millisecond):
		}
	}}
	if rec := e.webhook(s2PayBody("evt_pf2_mid_pay", ord, 999, "USD")); rec.Code != http.StatusOK {
		t.Fatalf("pay: %d %s", rec.Code, rec.Body.String())
	}
	<-done
	if st := e.incomeStatus(ord); st != "refunded" {
		t.Fatalf("want refunded, got %s", st)
	}
	if n := e.activeSubs(u.ID); n != 0 {
		t.Fatalf("refund during fulfillment must still revoke, %d active subscriptions", n)
	}
}
