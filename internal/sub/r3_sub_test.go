// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// 第三轮收尾（中台）回归测试：退款吊销可重试、部分退款累计全额、会话权限以库为准、币种、账本错误、
// 随机数错误、RefreshEndpoint 错误挑选、安装端口校验、诊断字段改名。
package sub

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- 会话令牌：权限与状态以库中当前值为准 ----

func TestR3_SessionToken_StaffAndStatusFollowDatabase(t *testing.T) {
	e := newS2Env(t)
	admin, adminTok := e.user("r3_admin", true)

	if rec := e.do(http.MethodGet, "/api/v1/users/", "Bearer", adminTok, ""); rec.Code != http.StatusOK {
		t.Fatalf("staff token before demotion: want 200, got %d", rec.Code)
	}
	if err := e.aeroDB.SetStaff(admin.ID, false); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(http.MethodGet, "/api/v1/users/", "Bearer", adminTok, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("demoted user's old token must lose admin rights immediately: want 403, got %d", rec.Code)
	}
	if _, staff, err := e.userSvc.VerifyToken(adminTok); err != nil || staff {
		t.Fatalf("VerifyToken after demotion: staff=%v err=%v", staff, err)
	}

	disabled := false
	if err := e.aeroDB.UpdateUser(admin.ID, UpdateUserParams{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(http.MethodGet, "/api/v1/auth/me/", "Bearer", adminTok, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled user's token must be rejected: want 401, got %d", rec.Code)
	}

	if err := e.aeroDB.DeleteUser(admin.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.userSvc.VerifyToken(adminTok); err == nil {
		t.Fatal("deleted user's token must be rejected")
	}
}

// ---- 随机数读取失败不再被丢弃 ----

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("entropy unavailable") }

func TestR3_RandomFailurePropagates(t *testing.T) {
	prev := randReader
	randReader = failingReader{}
	t.Cleanup(func() { randReader = prev })

	if _, err := GenerateUserSlug("alice"); err == nil {
		t.Fatal("GenerateUserSlug must return the read error")
	}
	if _, err := GenerateUserToken(); err == nil {
		t.Fatal("GenerateUserToken must return the read error")
	}
	if _, err := GenerateTicketSeed(); err == nil {
		t.Fatal("GenerateTicketSeed must return the read error")
	}
	if _, err := GenerateShortUUID(); err == nil {
		t.Fatal("GenerateShortUUID must return the read error")
	}
	svc := NewUserService(NewMemoryUserStore(), "r3-hmac")
	if _, err := svc.Register(CreateUserParams{Username: "r3rand", Password: "Password123#", Email: "r3rand@aero-net.com"}); err == nil {
		t.Fatal("Register must fail instead of storing a predictable slug/token")
	}
}

// ---- 退款吊销：失败后持久待办 + 有界重试 ----

// flakyStore 在指定方法上注入失败（failExpiry / failOrder 为剩余失败次数，<0 表示一直失败）。
type flakyStore struct {
	UserStore
	failExpiry atomic.Int32
	failOrder  atomic.Int32
	expiryCall atomic.Int32 // RevokeSubscriptionForOrder 调用次数
	expiryDone atomic.Int32 // 其中真正扣减了到期的次数
}

func takeFail(c *atomic.Int32) bool {
	for {
		v := c.Load()
		if v == 0 {
			return false
		}
		if v < 0 {
			return true
		}
		if c.CompareAndSwap(v, v-1) {
			return true
		}
	}
}

func (f *flakyStore) RevokeSubscriptionForOrder(orderNo, subID string, months int32, now time.Time) (bool, error) {
	f.expiryCall.Add(1)
	if takeFail(&f.failExpiry) {
		return false, errors.New("injected expiry failure")
	}
	applied, err := f.UserStore.RevokeSubscriptionForOrder(orderNo, subID, months, now)
	if applied {
		f.expiryDone.Add(1)
	}
	return applied, err
}

func (f *flakyStore) UpdateOrderStatus(orderNo, status string) error {
	if status == "refunded" && takeFail(&f.failOrder) {
		return errors.New("injected order status failure")
	}
	return f.UserStore.UpdateOrderStatus(orderNo, status)
}

// flaky 在任何请求之前给 webhook 处理器换上可注入失败的存储（之后只改原子计数，不再写字段）。
func (e *s2Env) flaky() *flakyStore {
	fs := &flakyStore{UserStore: e.aeroDB}
	e.wh.userStore = fs
	return fs
}

// payTwice 让同一用户付两单（第二单续期同一订阅），返回订阅号与第一单后的到期时间。
func (e *s2Env) payTwice(name, ord1, ord2 string) (*User, string, time.Time) {
	e.t.Helper()
	u, _ := e.user(name, false)
	e.newOrder(ord1, u.ID, 1, 999)
	e.newOrder(ord2, u.ID, 1, 999)
	if rec := e.webhook(s2PayBody("evt_"+ord1, ord1, 999, "USD")); rec.Code != http.StatusOK {
		e.t.Fatalf("pay %s: %d %s", ord1, rec.Code, rec.Body.String())
	}
	subs, _ := e.aeroDB.ListSubscriptions(u.ID)
	first := subs[0]
	if rec := e.webhook(s2PayBody("evt_"+ord2, ord2, 999, "USD")); rec.Code != http.StatusOK {
		e.t.Fatalf("pay %s: %d", ord2, rec.Code)
	}
	return u, first.SubID, first.ExpireAt
}

func (e *s2Env) revokeState(orderNo string) string {
	e.t.Helper()
	st, _, err := e.payDB.GetRevokeState(orderNo)
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

func (e *s2Env) orderStatus(orderNo string) string {
	e.t.Helper()
	o, err := e.aeroDB.GetOrderByOrderNo(orderNo)
	if err != nil {
		e.t.Fatal(err)
	}
	return o.Status
}

// 吊销在“订阅已回收（aero.db）、订单状态未写”处失败：对账循环重做全部步骤，
// 订阅侧的幂等标记保证不会再扣一次到期。
func TestR3_RefundRevokeFailure_RetriedByReconcileWithoutDoubleDeduct(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	fs := e.flaky()
	_, subID, firstExp := e.payTwice("r3_rev1", "ORD-R3-A1", "ORD-R3-A2")
	fs.failOrder.Store(1)

	if rec := e.webhook(s2RefundBody("evt_r3_a2_ref", "ORD-R3-A2", 999)); rec.Code < 500 {
		t.Fatalf("revoke failure must return 5xx, got %d", rec.Code)
	}
	if st := e.revokeState("ORD-R3-A2"); st != revokePending {
		t.Fatalf("revoke state after partial failure: want %s, got %q", revokePending, st)
	}
	if st := e.orderStatus("ORD-R3-A2"); st == "refunded" {
		t.Fatal("order status write was injected to fail")
	}

	n, err := e.wh.ReconcilePendingRevocations()
	if err != nil || n != 1 {
		t.Fatalf("reconcile pending revocations: n=%d err=%v", n, err)
	}
	if st := e.revokeState("ORD-R3-A2"); st != revokeDone {
		t.Fatalf("revoke state after retry: want done, got %q", st)
	}
	if st := e.orderStatus("ORD-R3-A2"); st != "refunded" {
		t.Fatalf("order status after retry: want refunded, got %s", st)
	}
	sub, _ := e.aeroDB.GetSubscription(subID)
	if !sub.Status || sub.ExpireAt.Sub(firstExp).Abs() > 2*time.Minute {
		t.Fatalf("refund must remove exactly one month: status=%v exp=%v want≈%v", sub.Status, sub.ExpireAt, firstExp)
	}
	if fs.expiryCall.Load() != 2 || fs.expiryDone.Load() != 1 {
		t.Fatalf("retry must call again but reduce expiry once: calls=%d applied=%d", fs.expiryCall.Load(), fs.expiryDone.Load())
	}
	if n, _ := e.wh.ReconcilePendingRevocations(); n != 0 {
		t.Fatalf("nothing should remain pending, got %d", n)
	}
}

// 吊销在第一步失败：provider 重投同一退款事件时补做吊销（旧实现直接回“已退款”而不吊销）。
func TestR3_RefundRevokeFailure_RetriedOnRedelivery(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	fs := e.flaky()
	u, _ := e.user("r3_rev2", false)
	e.newOrder("ORD-R3-B", u.ID, 1, 999)
	e.webhook(s2PayBody("evt_r3_b", "ORD-R3-B", 999, "USD"))
	fs.failExpiry.Store(1)

	body := s2RefundBody("evt_r3_b_ref", "ORD-R3-B", 999)
	if rec := e.webhook(body); rec.Code < 500 {
		t.Fatalf("revoke failure must return 5xx, got %d", rec.Code)
	}
	if st := e.revokeState("ORD-R3-B"); st != revokePending {
		t.Fatalf("want pending revocation, got %q", st)
	}
	subs, _ := e.aeroDB.ListSubscriptions(u.ID)
	if !subs[0].Status {
		t.Fatal("first attempt failed; subscription not yet revoked")
	}
	if rec := e.webhook(body); rec.Code != http.StatusOK {
		t.Fatalf("redelivery: %d %s", rec.Code, rec.Body.String())
	}
	subs, _ = e.aeroDB.ListSubscriptions(u.ID)
	if subs[0].Status {
		t.Fatal("redelivered refund event must finish the revocation")
	}
	if st := e.revokeState("ORD-R3-B"); st != revokeDone {
		t.Fatalf("want done, got %q", st)
	}
}

// 一直失败的吊销在达到上限后停止自动重试（gave_up），不再出现在待办里。
func TestR3_RefundRevoke_GivesUpAfterMaxAttempts(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	fs := e.flaky()
	u, _ := e.user("r3_rev3", false)
	e.newOrder("ORD-R3-C", u.ID, 1, 999)
	e.webhook(s2PayBody("evt_r3_c", "ORD-R3-C", 999, "USD"))
	fs.failExpiry.Store(-1)
	e.webhook(s2RefundBody("evt_r3_c_ref", "ORD-R3-C", 999)) // 第 1 次失败

	for i := 0; i < revokeMaxAttempts+5; i++ {
		if _, err := e.wh.ReconcilePendingRevocations(); err != nil {
			t.Fatal(err)
		}
	}
	st, attempts, err := e.payDB.GetRevokeState("ORD-R3-C")
	if err != nil || st != revokeGaveUp || attempts != revokeMaxAttempts {
		t.Fatalf("want gave_up after %d attempts, got state=%q attempts=%d err=%v", revokeMaxAttempts, st, attempts, err)
	}
	if got := fs.expiryCall.Load(); got != revokeMaxAttempts {
		t.Fatalf("retries must stop at the cap: %d calls", got)
	}
	if pending, _ := e.payDB.ListPendingRevocations(10); len(pending) != 0 {
		t.Fatalf("gave_up order must leave the queue: %v", pending)
	}
}

// ---- 部分退款累计达到实付额时按全额处理 ----

func TestR3_PartialRefunds_CumulativeFullRefundRevokes(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("r3_part", false)
	e.newOrder("ORD-R3-P", u.ID, 1, 999)
	e.webhook(s2PayBody("evt_r3_p", "ORD-R3-P", 999, "USD"))

	rec := e.webhook(s2RefundBody("evt_r3_p_ref1", "ORD-R3-P", 500))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "partial_refund_recorded") {
		t.Fatalf("first partial refund: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.incomeStatus("ORD-R3-P"); st != "completed" {
		t.Fatalf("below order amount must keep the order, got %s", st)
	}
	rec = e.webhook(s2RefundBody("evt_r3_p_ref2", "ORD-R3-P", 499))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "partial_refund_recorded") {
		t.Fatalf("cumulative full refund must be processed as full: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.incomeStatus("ORD-R3-P"); st != "refunded" {
		t.Fatalf("cumulative refund ≥ paid: want refunded, got %s", st)
	}
	subs, _ := e.aeroDB.ListSubscriptions(u.ID)
	if len(subs) != 1 || subs[0].Status {
		t.Fatal("cumulative full refund must revoke the subscription")
	}
	entries, total, _ := e.payDB.List(0, 10)
	var out int64
	for _, en := range entries {
		if en.Direction == "OUT" {
			out += en.AmountCents
		}
	}
	if total != 3 || out != 999 {
		t.Fatalf("want IN + 2 OUT totalling 999, got %d entries, out=%d", total, out)
	}
	// 全额之后的再一次部分退款事件：订单已退款，不再记账
	e.webhook(s2RefundBody("evt_r3_p_ref3", "ORD-R3-P", 1))
	if _, total, _ := e.payDB.List(0, 10); total != 3 {
		t.Fatalf("refund after full refund must not book again: %d", total)
	}
}

// ---- 币种 ----

func TestR3_Currency_RefundMismatchAndMissingRejected(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("r3_cur", false)

	e.newOrder("ORD-R3-CUR0", u.ID, 1, 999)
	if rec := e.webhook(s2PayBody("evt_r3_cur0", "ORD-R3-CUR0", 999, "")); rec.Code != http.StatusBadRequest {
		t.Fatalf("success without currency: want 400, got %d", rec.Code)
	}
	if st := e.incomeStatus("ORD-R3-CUR0"); st != "pending" {
		t.Fatalf("order must stay pending, got %s", st)
	}

	e.newOrder("ORD-R3-CUR", u.ID, 1, 999)
	e.webhook(s2PayBody("evt_r3_cur", "ORD-R3-CUR", 999, "USD"))
	body := `{"id":"evt_r3_cur_ref","eventType":"refund.created","data":{"id":"rf_x","currency":"JPY","refund":{"refund_amount":999,"refund_currency":"JPY"},"customFields":{"order_no":"ORD-R3-CUR"}}}`
	if rec := e.webhook(body); rec.Code != http.StatusBadRequest {
		t.Fatalf("refund in another currency: want 400, got %d", rec.Code)
	}
	if st := e.incomeStatus("ORD-R3-CUR"); st != "completed" {
		t.Fatalf("foreign-currency refund must not refund the order, got %s", st)
	}
	if _, total, _ := e.payDB.List(0, 10); total != 1 {
		t.Fatalf("foreign-currency refund must not be booked: %d entries", total)
	}
}

// ---- 表结构迁移：老库补列 ----

func TestR3_AeroPayDB_MigratesIncomeColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE income (id INTEGER PRIMARY KEY AUTOINCREMENT, order_no TEXT UNIQUE NOT NULL,
		user_id INTEGER NOT NULL, sub_id TEXT DEFAULT '', plan_id INTEGER NOT NULL, plan_name TEXT NOT NULL,
		amount_cents INTEGER NOT NULL, pay_channel TEXT NOT NULL, channel_trade_no TEXT DEFAULT '', status TEXT NOT NULL,
		settled INTEGER NOT NULL DEFAULT 0, settled_batch_no TEXT DEFAULT '', paid_at TEXT, created_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	p, err := NewAeroPayDB(path)
	if err != nil {
		t.Fatalf("open old db: %v", err)
	}
	defer p.Close()
	for _, c := range incomeColumnMigrations {
		var n int
		if err := p.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('income') WHERE name = ?`, c[0]).Scan(&n); err != nil || n != 1 {
			t.Fatalf("column %s not migrated: n=%d err=%v", c[0], n, err)
		}
	}
}

// ---- 账本/订单写入错误不再被丢 ----

type failingLedger struct{ LedgerStore }

func (failingLedger) Append(*LedgerEntry) (uint64, error) { return 0, errors.New("disk full") }

func TestR3_Settle_LedgerErrorReturned(t *testing.T) {
	svc := NewPayOutService(NewLedgerService(failingLedger{}))
	if _, err := svc.Settle(SettlementRequest{Channel: "pingpong", AmountCents: 100}); err == nil {
		t.Fatal("ledger failure must be returned")
	}
	mux := http.NewServeMux()
	NewPayOutHandler(svc).RegisterRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/payments/out/settle/", strings.NewReader(`{"amount_cents":100}`)))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("settle with failing ledger: want 500, got %d", rec.Code)
	}
}

func TestR3_Checkout_OrderPersistFailureIsReported(t *testing.T) {
	e := newS2Env(t)
	_, tok := e.user("r3_chk", false)
	if err := e.payDB.Close(); err != nil { // 入账库不可写
		t.Fatal(err)
	}
	rec := e.do(http.MethodPost, "/api/v1/orders/checkout/", "Bearer", tok, `{"plan_id":1,"channel":"creem"}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("checkout must fail when the income record cannot be stored, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestR3_CreateOrder_DuplicateOrderNoNotReplaced(t *testing.T) {
	e := newS2Env(t)
	u, _ := e.user("r3_dup", false)
	e.newOrder("ORD-R3-DUP", u.ID, 1, 999)
	if err := e.aeroDB.UpdateOrderStatus("ORD-R3-DUP", "completed"); err != nil {
		t.Fatal(err)
	}
	err := e.aeroDB.CreateOrder(&Order{OrderNo: "ORD-R3-DUP", UserID: u.ID, PlanID: 1, PlanName: "x",
		AmountCents: 1, PayChannel: "creem", Status: "pending", CreatedAt: time.Now()})
	if err == nil {
		t.Fatal("duplicate order number must be an error")
	}
	if st := e.orderStatus("ORD-R3-DUP"); st != "completed" {
		t.Fatalf("existing order must not be overwritten, got %s", st)
	}
}

// ---- RefreshEndpoint：节点给出的应答错误不被后续端口的“连不上”覆盖 ----

func TestR3_RefreshEndpoint_KeepsResponseErrorOverUnreachable(t *testing.T) {
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"code":"EDGE_INTERNAL","title":"boom"}`))
	})
	registered := ep.Port
	inner := edgeDial
	edgeDial = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
		if _, p, _ := net.SplitHostPort(addr); p != fmt.Sprint(registered) {
			return nil, errors.New("connection refused")
		}
		return inner(ctx, network, addr, timeout)
	}
	ep.VPSID = 31
	eps, _ := NewEndpointStore(filepath.Join(t.TempDir(), "eps.json"))
	_ = eps.Upsert(ep)
	_, err := (&VPSService{eps: eps}).RefreshEndpoint(context.Background(), ep.VPSID)
	if err == nil || !strings.Contains(err.Error(), "http 500") {
		t.Fatalf("want the registered port's HTTP 500 reported, got %v", err)
	}
	if errors.Is(err, errEdgeUnreachable) {
		t.Fatalf("response-level error must win over unreachable: %v", err)
	}

	if got := preferEdgeErr(nil, fmt.Errorf("%w: x", errEdgeUnreachable)); !errors.Is(got, errEdgeUnreachable) {
		t.Fatal("first error must be kept when nothing better exists")
	}
	if got := preferEdgeErr(fmt.Errorf("%w: a", errEdgeUnreachable), errEdgeAPIUnavailable); !errors.Is(got, errEdgeAPIUnavailable) {
		t.Fatal("a later response-level error must replace an unreachable one")
	}
}

// ---- 安装端口校验（1-65535），在取凭据与加锁之前拒绝 ----

func TestR3_Install_RejectsOutOfRangePort(t *testing.T) {
	h := NewAeroHandler(NewVPSService(NewMemoryVPSStore(), nil, nil))
	for _, port := range []int{-1, 65536, 70000} {
		rec := httptest.NewRecorder()
		h.Install(rec, httptest.NewRequest(http.MethodPost, "/api/v1/aero/install/", strings.NewReader(fmt.Sprintf(`{"vps_id":5,"port":%d}`, port))))
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("port %d: want 422, got %d", port, rec.Code)
		}
	}
	if !tryLockVPS(5) {
		t.Fatal("rejected install must not hold the VPS lock")
	}
	unlockVPS(5)
}

// ---- 诊断：旧 secret_set 概念改为“中台是否登记了节点管理密钥” ----

func TestR3_Diagnose_ReportsAdminKeyRegistration(t *testing.T) {
	store := NewMemoryVPSStore()
	h, _ := store.Create(CreateVPSParams{Name: "r3n", IP: "198.51.100.8", Domain: "example.com"})
	eps, _ := NewEndpointStore(filepath.Join(t.TempDir(), "eps.json"))
	svc := NewVPSService(store, nil, eps)
	InvalidateDiagCache(h.ID)
	d, err := svc.Diagnose(context.Background(), h.ID)
	if err != nil {
		t.Fatal(err)
	}
	sub := d["subscription"].(map[string]any)
	if _, old := sub["secret_set"]; old {
		t.Fatal("legacy secret_set field must be gone")
	}
	if sub["admin_key_set"] != false {
		t.Fatalf("no endpoint registered: admin_key_set want false, got %v", sub["admin_key_set"])
	}
}

// ---- 部分退款按 (订单, 事件号) 幂等 ----

func (e *s2Env) refundedCents(orderNo string) int64 {
	e.t.Helper()
	var n int64
	if err := e.payDB.db.QueryRow(`SELECT refunded_cents FROM income WHERE order_no = ?`, orderNo).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestR3_PartialRefund_SameEventCountedOnce(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("r3_idem", false)
	e.newOrder("ORD-R3-I", u.ID, 1, 999)
	e.webhook(s2PayBody("evt_r3_i", "ORD-R3-I", 999, "USD"))

	body := s2RefundBody("evt_r3_i_ref", "ORD-R3-I", 400)
	if rec := e.webhook(body); rec.Code != http.StatusOK {
		t.Fatalf("first delivery: %d", rec.Code)
	}
	// 模拟 MarkPaymentEventProcessed 失败：事件仍是 received，重投会再次进入处理
	if _, err := e.payDB.db.Exec(`UPDATE payment_events SET status = 'received' WHERE event_id = 'evt_r3_i_ref'`); err != nil {
		t.Fatal(err)
	}
	if rec := e.webhook(body); rec.Code != http.StatusOK {
		t.Fatalf("redelivery: %d", rec.Code)
	}
	if got := e.refundedCents("ORD-R3-I"); got != 400 {
		t.Fatalf("redelivered event must count once: refunded_cents=%d", got)
	}

	// 并发重投同一个新事件（都处于 received）：只记一次
	if _, err := e.payDB.db.Exec(`UPDATE payment_events SET status = 'received' WHERE event_id = 'evt_r3_i_ref'`); err != nil {
		t.Fatal(err)
	}
	body2 := s2RefundBody("evt_r3_i_ref2", "ORD-R3-I", 300)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(b string) {
			defer wg.Done()
			e.webhook(b)
		}(map[bool]string{true: body, false: body2}[i%2 == 0])
	}
	wg.Wait()
	if got := e.refundedCents("ORD-R3-I"); got != 700 {
		t.Fatalf("concurrent duplicates must count once each: refunded_cents=%d, want 700", got)
	}
	if st := e.incomeStatus("ORD-R3-I"); st != "completed" {
		t.Fatalf("700 < 999 must keep the order, got %s", st)
	}
	var outs int
	_ = e.payDB.db.QueryRow(`SELECT COUNT(*) FROM double_entry_ledger WHERE direction = 'OUT'`).Scan(&outs)
	if outs != 2 {
		t.Fatalf("want 2 OUT entries, got %d", outs)
	}
}

func TestR3_RevokeSubscriptionForOrder_IdempotentPerOrder(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	_, subID, _ := e.payTwice("r3_once", "ORD-R3-O1", "ORD-R3-O2")
	before, _ := e.aeroDB.GetSubscription(subID)
	now := time.Now()
	if ok, err := e.aeroDB.RevokeSubscriptionForOrder("ORD-R3-O2", subID, 1, now); err != nil || !ok {
		t.Fatalf("first revoke: %v %v", ok, err)
	}
	if ok, err := e.aeroDB.RevokeSubscriptionForOrder("ORD-R3-O2", subID, 1, now); err != nil || ok {
		t.Fatalf("second revoke of the same order must be a no-op: %v %v", ok, err)
	}
	after, _ := e.aeroDB.GetSubscription(subID)
	want := before.ExpireAt.AddDate(0, -1, 0)
	if after.ExpireAt.Sub(want).Abs() > time.Second || !after.Status {
		t.Fatalf("want one month removed: %v -> %v", before.ExpireAt, after.ExpireAt)
	}
}

func TestR3_CurrencyMismatch_LeftForManualReview(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("r3_review", false)
	e.newOrder("ORD-R3-MR", u.ID, 1, 999)
	e.webhook(s2PayBody("evt_r3_mr", "ORD-R3-MR", 999, "EUR"))
	var st string
	_ = e.payDB.db.QueryRow(`SELECT status FROM payment_events WHERE event_id = 'evt_r3_mr'`).Scan(&st)
	if st != paymentEventManualReview {
		t.Fatalf("currency mismatch must be kept for manual review, got %q", st)
	}
}

func TestR3_CreateOrder_IncomeFailureLeavesNoOrphan(t *testing.T) {
	e := newS2Env(t)
	u, _ := e.user("r3_orphan", false)
	if err := e.payDB.Close(); err != nil {
		t.Fatal(err)
	}
	err := e.aeroDB.CreateOrder(&Order{OrderNo: "ORD-R3-ORPH", UserID: u.ID, PlanID: 1, PlanName: "x",
		AmountCents: 999, PayChannel: "creem", Status: "pending", CreatedAt: time.Now()})
	if err == nil {
		t.Fatal("income failure must be returned")
	}
	if _, gerr := e.aeroDB.GetOrderByOrderNo("ORD-R3-ORPH"); gerr == nil {
		t.Fatal("order_record must be removed when the income record cannot be written")
	}
}
