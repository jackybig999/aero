// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// S2 复审（用户与支付）回归测试：全部走真实 Gate + mux，不直接调用处理器绕过鉴权。
package sub

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const s2Secret = "s2_creem_webhook_secret"

type s2Env struct {
	t       *testing.T
	handler http.Handler
	mux     *http.ServeMux
	payDB   *AeroPayDB
	aeroDB  *AeroDB
	userSvc *UserService
	wh      *PayWebhookHandler
	payIn   *PayInHandler
	reg     *GatewayRegistry
	box     *SecretBox
}

func newS2Env(t *testing.T) *s2Env {
	payDB, aeroDB, box, reg, wh, payIn, userSvc, billing := setupTestPaymentEnv(t)
	userSvc.SetTrafficLedger(newLedger(t, aeroDB)) // 流量接口需要计量库（ADR-0022）
	mux := http.NewServeMux()
	NewUserHandler(userSvc).RegisterRoutes(mux)
	wh.RegisterRoutes(mux)
	payIn.RegisterRoutes(mux)
	NewBillingHandler(billing).RegisterRoutes(mux)
	return &s2Env{t: t, handler: &Gate{Verify: userSvc.VerifyToken, Next: mux}, mux: mux,
		payDB: payDB, aeroDB: aeroDB, userSvc: userSvc, wh: wh, payIn: payIn, reg: reg, box: box}
}

// configureCreem 给 creem 通道配置 webhook 密钥。
func (e *s2Env) configureCreem() {
	enc, _ := e.box.Encrypt(s2Secret)
	if err := e.payDB.SavePayChannelConfig(&PayChannelConfig{Channel: "creem", DisplayName: "Creem", WebhookSecret: enc, Enabled: true}); err != nil {
		e.t.Fatal(err)
	}
	_ = e.reg.Reload()
}

func (e *s2Env) user(name string, staff bool) (*User, string) {
	u, err := e.userSvc.Register(CreateUserParams{Username: name, Password: "Password123#", Email: name + "@aero-net.com", IsStaff: staff})
	if err != nil {
		e.t.Fatalf("register %s: %v", name, err)
	}
	return u, e.userSvc.GenerateSessionToken(u)
}

// do 通过 Gate 发请求；scheme 为 "Bearer" 或 "Token"。
func (e *s2Env) do(method, path, scheme, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", scheme+" "+token)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *s2Env) newOrder(orderNo string, uid uint64, planID uint64, amount int64) {
	if err := e.aeroDB.CreateOrder(&Order{OrderNo: orderNo, UserID: uid, PlanID: planID, PlanName: "月度套餐",
		AmountCents: amount, PayChannel: "creem", Status: "pending", CreatedAt: time.Now()}); err != nil {
		e.t.Fatal(err)
	}
}

func s2Sign(body string) string {
	mac := hmac.New(sha256.New, []byte(s2Secret))
	mac.Write([]byte(body))
	return hex.EncodeToString(mac.Sum(nil))
}

func s2PayBody(eventID, orderNo string, amount int64, currency string) string {
	return fmt.Sprintf(`{"id":%q,"eventType":"checkout.completed","data":{"id":"ch_%s","amount":%d,"currency":%q,"customFields":{"order_no":%q}}}`,
		eventID, eventID, amount, currency, orderNo)
}

func s2RefundBody(eventID, orderNo string, amount int64) string {
	return fmt.Sprintf(`{"id":%q,"eventType":"refund.created","data":{"id":"rf_%s","currency":"USD","refund":{"refund_amount":%d},"customFields":{"order_no":%q}}}`,
		eventID, eventID, amount, orderNo)
}

func (e *s2Env) webhook(body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/creem", strings.NewReader(body))
	req.Header.Set("creem-signature", s2Sign(body))
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *s2Env) incomeStatus(orderNo string) string {
	inc, err := e.payDB.GetIncomeByOrderNo(orderNo)
	if err != nil {
		e.t.Fatal(err)
	}
	return inc.Status
}

// ---- 1. 公开注册只收基础字段 ----

func TestS2_PublicRegister_IgnoresPrivilegedFields(t *testing.T) {
	e := newS2Env(t)
	body := func(name string) string {
		return fmt.Sprintf(`{"username":%q,"password":"Password123#","email":"%s@aero-net.com","is_staff":true,"plan_name":"白嫖十年","plan_months":120,"price_cents":1}`, name, name)
	}

	// 匿名
	rec := e.do(http.MethodPost, "/api/v1/users/", "", "", body("anon_reg"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("anon register: %d %s", rec.Code, rec.Body.String())
	}
	u, _ := e.aeroDB.GetUserByUsername("anon_reg")
	if u.IsStaff || u.PlanName != "" || !u.ExpireAt.IsZero() && u.ExpireAt.After(time.Now().AddDate(0, 1, 0)) {
		t.Fatalf("anonymous caller got privileged fields: staff=%v plan=%q expire=%v", u.IsStaff, u.PlanName, u.ExpireAt)
	}
	if subs, _ := e.aeroDB.ListSubscriptions(u.ID); len(subs) != 0 {
		t.Fatalf("anonymous register must not create a subscription: %d", len(subs))
	}

	// 无效令牌按匿名处理
	rec = e.do(http.MethodPost, "/api/v1/users/", "Bearer", "garbage:token", body("badtok_reg"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("bad-token register: %d", rec.Code)
	}
	if u, _ := e.aeroDB.GetUserByUsername("badtok_reg"); u.IsStaff {
		t.Fatal("invalid token must be treated as anonymous")
	}

	// 普通用户令牌同样忽略
	_, normalTok := e.user("normal_caller", false)
	e.do(http.MethodPost, "/api/v1/users/", "Bearer", normalTok, body("by_normal"))
	if u, _ := e.aeroDB.GetUserByUsername("by_normal"); u == nil || u.IsStaff || u.PlanName != "" {
		t.Fatalf("normal user caller got privileged fields: %+v", u)
	}

	// 管理员令牌才采纳
	_, staffTok := e.user("staff_caller", true)
	rec = e.do(http.MethodPost, "/api/v1/users/", "Token", staffTok, body("by_staff"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("staff register: %d %s", rec.Code, rec.Body.String())
	}
	if u, _ := e.aeroDB.GetUserByUsername("by_staff"); !u.IsStaff {
		t.Fatal("staff caller should be allowed to create staff users")
	}
}

// ---- 2. webhook 密钥为空 fail-closed ----

func TestS2_Webhook_EmptySecretFailsClosed(t *testing.T) {
	e := newS2Env(t) // 默认通道：密钥为空
	user, _ := e.user("fc_user", false)
	e.newOrder("ORD-S2-FC", user.ID, 1, 999)

	for _, tc := range []struct{ path, sigHeader, body string }{
		{"/api/v1/webhooks/creem", "creem-signature", s2PayBody("evt_fc_1", "ORD-S2-FC", 999, "USD")},
		{"/api/v1/webhooks/lemonsqueezy", "x-signature", fmt.Sprintf(`{"meta":{"event_name":"order_created","custom_data":{"order_no":"ORD-S2-FC"}},"data":{"id":"1","attributes":{"total":999,"currency":"USD"}}}`)},
	} {
		// 不签名，以及用空密钥签名，都必须拒绝
		for _, sig := range []string{"", func() string {
			m := hmac.New(sha256.New, nil)
			m.Write([]byte(tc.body))
			return hex.EncodeToString(m.Sum(nil))
		}()} {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			if sig != "" {
				req.Header.Set(tc.sigHeader, sig)
			}
			rec := httptest.NewRecorder()
			e.handler.ServeHTTP(rec, req)
			if rec.Code < 400 {
				t.Fatalf("%s with empty secret must be rejected, got %d", tc.path, rec.Code)
			}
		}
	}
	if st := e.incomeStatus("ORD-S2-FC"); st != "pending" {
		t.Fatalf("unsigned webhook must not complete the order, status=%s", st)
	}
	if _, total, _ := e.payDB.List(0, 10); total != 0 {
		t.Fatalf("no ledger entries expected, got %d", total)
	}
}

// ---- 3. mock 支付 ----

func TestS2_MockPay_NotRegisteredByDefault(t *testing.T) {
	e := newS2Env(t)
	_, staffTok := e.user("mock_staff0", true)
	rec := e.do(http.MethodPost, "/api/v1/payments/mock/complete", "Bearer", staffTok, `{}`)
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("mock complete must not be registered by default, got %d", rec.Code)
	}
	rec = e.do(http.MethodGet, "/api/v1/payments/mock/checkout?order_no=x", "", "", "")
	if rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), "AERO 托管收银台") {
		t.Fatal("mock checkout page must not be served by default")
	}
}

func TestS2_MockPay_StaffOnlyAndValidated(t *testing.T) {
	e := newS2Env(t)
	e.wh.RegisterMockRoutes(e.mux)
	user, userTok := e.user("mock_buyer", false)
	_, staffTok := e.user("mock_staff", true)
	e.newOrder("ORD-S2-MOCK", user.ID, 1, 999)
	ok := `{"order_no":"ORD-S2-MOCK","provider":"creem","amount_cents":999,"action":"pay"}`

	if rec := e.do(http.MethodPost, "/api/v1/payments/mock/complete", "", "", ok); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous mock complete: want 401, got %d", rec.Code)
	}
	if rec := e.do(http.MethodPost, "/api/v1/payments/mock/complete", "Bearer", userTok, ok); rec.Code != http.StatusForbidden {
		t.Fatalf("normal user mock complete: want 403, got %d", rec.Code)
	}
	bad := `{"order_no":"ORD-S2-MOCK","provider":"creem","amount_cents":1,"action":"pay"}`
	if rec := e.do(http.MethodPost, "/api/v1/payments/mock/complete", "Bearer", staffTok, bad); rec.Code != http.StatusBadRequest {
		t.Fatalf("amount mismatch: want 400, got %d", rec.Code)
	}
	wrongCh := `{"order_no":"ORD-S2-MOCK","provider":"lemonsqueezy","amount_cents":999,"action":"pay"}`
	if rec := e.do(http.MethodPost, "/api/v1/payments/mock/complete", "Bearer", staffTok, wrongCh); rec.Code != http.StatusBadRequest {
		t.Fatalf("channel mismatch: want 400, got %d", rec.Code)
	}
	if st := e.incomeStatus("ORD-S2-MOCK"); st != "pending" {
		t.Fatalf("rejected mock calls must leave order pending, got %s", st)
	}
	if rec := e.do(http.MethodPost, "/api/v1/payments/mock/complete", "Bearer", staffTok, ok); rec.Code != http.StatusOK {
		t.Fatalf("staff mock complete: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.incomeStatus("ORD-S2-MOCK"); st != "completed" {
		t.Fatalf("want completed, got %s", st)
	}
}

func TestS2_MockCheckoutPage_EscapesReflectedInput(t *testing.T) {
	e := newS2Env(t)
	e.wh.RegisterMockRoutes(e.mux)
	payload := `"><script>alert(1)</script>`
	q := "?order_no=" + strings.NewReplacer(`"`, "%22", "<", "%3C", ">", "%3E", "(", "%28", ")", "%29").Replace(payload) +
		"&provider=" + "%27%3B%3C%2Fscript%3E%3Cimg%20src%3Dx%3E&amount=100"
	rec := e.do(http.MethodGet, "/api/v1/payments/mock/checkout"+q, "", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("page: %d", rec.Code)
	}
	b := rec.Body.String()
	if strings.Contains(b, "<script>alert(1)</script>") || strings.Contains(b, "<img src=x>") || strings.Contains(b, "</script><img") {
		t.Fatalf("reflected input not escaped:\n%s", b)
	}
}

// ---- 4. payments/in/orders 仅 staff，不无条件续期 ----

func TestS2_PayInOrders_StaffOnly_NoAutoRenew(t *testing.T) {
	e := newS2Env(t)
	renewals := 0
	e.payIn.svc.SetOnOrderSuccess(func(uint64, int64) { renewals++ })
	victim, userTok := e.user("po_user", false)
	_, staffTok := e.user("po_staff", true)
	body := fmt.Sprintf(`{"user_id":%d,"channel":"alipay","amount_cents":99999}`, victim.ID)

	if rec := e.do(http.MethodPost, "/api/v1/payments/in/orders/", "", "", body); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous: want 401, got %d", rec.Code)
	}
	if rec := e.do(http.MethodPost, "/api/v1/payments/in/orders/", "Bearer", userTok, body); rec.Code != http.StatusForbidden {
		t.Fatalf("normal user: want 403, got %d", rec.Code)
	}
	if renewals != 0 {
		t.Fatal("normal user must not trigger renewal")
	}
	if rec := e.do(http.MethodPost, "/api/v1/payments/in/orders/", "Bearer", staffTok, body); rec.Code != http.StatusCreated {
		t.Fatalf("staff: %d %s", rec.Code, rec.Body.String())
	}
	if renewals != 0 {
		t.Fatal("order creation must not renew unless apply=true")
	}
	apply := fmt.Sprintf(`{"user_id":%d,"channel":"alipay","amount_cents":999,"apply":true}`, victim.ID)
	if rec := e.do(http.MethodPost, "/api/v1/payments/in/orders/", "Token", staffTok, apply); rec.Code != http.StatusCreated {
		t.Fatalf("staff apply: %d", rec.Code)
	}
	if renewals != 1 {
		t.Fatalf("apply=true should renew exactly once, got %d", renewals)
	}
}

// ---- 5. 用户资料/流量只允许本人或 staff ----

func TestS2_GetUserAndTraffic_SelfOrStaffOnly(t *testing.T) {
	e := newS2Env(t)
	a, aTok := e.user("priv_a", false)
	b, _ := e.user("priv_b", false)
	_, staffTok := e.user("priv_staff", true)

	for _, suffix := range []string{"", "traffic/"} {
		path := fmt.Sprintf("/api/v1/users/%d/%s", b.ID, suffix)
		rec := e.do(http.MethodGet, path, "Bearer", aTok, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("A reading B %q: want 403, got %d", suffix, rec.Code)
		}
		if strings.Contains(rec.Body.String(), b.SubToken) || strings.Contains(rec.Body.String(), b.SubTicketSeed) {
			t.Fatal("B's secrets leaked to A")
		}
		if rec := e.do(http.MethodGet, path, "", "", ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("anonymous: want 401, got %d", rec.Code)
		}
		if rec := e.do(http.MethodGet, path, "Token", staffTok, ""); rec.Code != http.StatusOK {
			t.Fatalf("staff reading B %q: want 200, got %d", suffix, rec.Code)
		}
		if rec := e.do(http.MethodGet, fmt.Sprintf("/api/v1/users/%d/%s", a.ID, suffix), "Bearer", aTok, ""); rec.Code != http.StatusOK {
			t.Fatalf("A reading self %q: want 200, got %d", suffix, rec.Code)
		}
	}
}

// ---- 6. 订单/订阅列表 uid 取自上下文 ----

func TestS2_ListOrders_UsesContextUserOnly(t *testing.T) {
	e := newS2Env(t)
	a, aTok := e.user("lo_a", false)
	b, _ := e.user("lo_b", false)
	e.newOrder("ORD-S2-LO-A", a.ID, 1, 999)
	e.newOrder("ORD-S2-LO-B", b.ID, 1, 999)

	for _, scheme := range []string{"Bearer", "Token"} {
		rec := e.do(http.MethodGet, fmt.Sprintf("/api/v1/orders/?user_id=%d", b.ID), scheme, aTok, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", scheme, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "ORD-S2-LO-B") || !strings.Contains(rec.Body.String(), "ORD-S2-LO-A") {
			t.Fatalf("%s: must return only own orders: %s", scheme, rec.Body.String())
		}
	}
	if rec := e.do(http.MethodGet, "/api/v1/orders/?user_id=0", "", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous: want 401, got %d", rec.Code)
	}
	for _, scheme := range []string{"Bearer", "Token"} {
		if rec := e.do(http.MethodGet, "/api/v1/user/subscriptions/", scheme, aTok, ""); rec.Code != http.StatusOK {
			t.Fatalf("subscriptions with %s: %d", scheme, rec.Code)
		}
		rec := e.do(http.MethodPost, "/api/v1/orders/checkout/", scheme, aTok, `{"plan_id":1,"channel":"creem"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("checkout with %s: %d %s", scheme, rec.Code, rec.Body.String())
		}
	}
}

// ---- 7. 并发成功事件只履约一次 ----

func TestS2_Webhook_ConcurrentSuccessEventsFulfillOnce(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	user, _ := e.user("conc_user", false)
	e.newOrder("ORD-S2-CONC", user.ID, 1, 999)

	const n = 20
	var wg sync.WaitGroup
	codes := make(chan int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// 每个事件 ID 都不同，绕开事件幂等，专测订单状态条件更新
			codes <- e.webhook(s2PayBody(fmt.Sprintf("evt_conc_%d", i), "ORD-S2-CONC", 999, "USD")).Code
		}(i)
	}
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != http.StatusOK {
			t.Fatalf("unexpected status %d", c)
		}
	}
	if _, total, _ := e.payDB.List(0, 100); total != 1 {
		t.Fatalf("exactly one IN ledger entry expected, got %d", total)
	}
	subs, _ := e.aeroDB.ListSubscriptions(user.ID)
	if len(subs) != 1 {
		t.Fatalf("exactly one subscription expected, got %d", len(subs))
	}
	if time.Until(subs[0].ExpireAt) > 32*24*time.Hour {
		t.Fatalf("subscription renewed more than once: %v", subs[0].ExpireAt)
	}
}

// ---- 8. 状态机 / 退款 ----

func TestS2_Refund_RevokesOnlyThatOrder_AndNoResurrection(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	user, userTok := e.user("ref_user", false)
	e.newOrder("ORD-S2-R1", user.ID, 1, 999)
	e.newOrder("ORD-S2-R2", user.ID, 1, 999)

	if rec := e.webhook(s2PayBody("evt_r1", "ORD-S2-R1", 999, "USD")); rec.Code != http.StatusOK {
		t.Fatalf("pay1: %d", rec.Code)
	}
	subs, _ := e.aeroDB.ListSubscriptions(user.ID)
	first := subs[0]
	if rec := e.webhook(s2PayBody("evt_r2", "ORD-S2-R2", 999, "USD")); rec.Code != http.StatusOK { // 续期同一条订阅
		t.Fatalf("pay2: %d", rec.Code)
	}
	renewed, _ := e.aeroDB.GetSubscription(first.SubID)
	if !renewed.ExpireAt.After(first.ExpireAt.Add(27 * 24 * time.Hour)) {
		t.Fatalf("second payment should extend the subscription: %v -> %v", first.ExpireAt, renewed.ExpireAt)
	}

	// 退掉第二笔：只扣掉这一笔的 1 个月，订阅仍然有效，created_at 不丢
	if rec := e.webhook(s2RefundBody("evt_r2_ref", "ORD-S2-R2", 999)); rec.Code != http.StatusOK {
		t.Fatalf("refund2: %d %s", rec.Code, rec.Body.String())
	}
	after, _ := e.aeroDB.GetSubscription(first.SubID)
	if !after.Status || after.ExpireAt.Sub(first.ExpireAt).Abs() > time.Minute*2 {
		t.Fatalf("refunding order 2 must only remove its own month: status=%v exp=%v want≈%v", after.Status, after.ExpireAt, first.ExpireAt)
	}
	if !after.CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("created_at must be preserved: %v vs %v", after.CreatedAt, first.CreatedAt)
	}

	// 已退款订单再来成功事件：不得复活
	if rec := e.webhook(s2PayBody("evt_r2_again", "ORD-S2-R2", 999, "USD")); rec.Code != http.StatusOK {
		t.Fatalf("replayed success: %d", rec.Code)
	}
	if st := e.incomeStatus("ORD-S2-R2"); st != "refunded" {
		t.Fatalf("refunded order must stay refunded, got %s", st)
	}
	again, _ := e.aeroDB.GetSubscription(first.SubID)
	if again.ExpireAt.After(after.ExpireAt.Add(time.Minute)) {
		t.Fatal("success event after refund re-extended the subscription")
	}

	// 退掉第一笔：订阅失效，ServePrivateSub 不再放行
	if rec := e.webhook(s2RefundBody("evt_r1_ref", "ORD-S2-R1", 999)); rec.Code != http.StatusOK {
		t.Fatalf("refund1: %d", rec.Code)
	}
	final, _ := e.aeroDB.GetSubscription(first.SubID)
	if final.Status {
		t.Fatalf("subscription must be deactivated, expire=%v", final.ExpireAt)
	}
	u, _ := e.aeroDB.GetUser(user.ID)
	if u.ExpireAt.After(time.Now().Add(time.Second)) {
		t.Fatalf("user-side expiry must be synced to now, got %v", u.ExpireAt)
	}
	sb := NewSubBuilder(e.aeroDB, nil, nil, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/user/subscription", nil)
	req = req.WithContext(WithUser(req, user.ID, false))
	rec := httptest.NewRecorder()
	sb.ServePrivateSub(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("ServePrivateSub after refund: want 403, got %d (%s)", rec.Code, rec.Body.String())
	}
	_ = userTok
	if _, total, _ := e.payDB.List(0, 100); total != 4 { // 2 IN + 2 OUT
		t.Fatalf("want 4 ledger entries, got %d", total)
	}
}

func TestS2_PartialRefund_RecordsLedgerKeepsSubscription(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	user, _ := e.user("part_user", false)
	e.newOrder("ORD-S2-PART", user.ID, 1, 999)
	e.webhook(s2PayBody("evt_part_pay", "ORD-S2-PART", 999, "USD"))

	rec := e.webhook(s2RefundBody("evt_part_ref", "ORD-S2-PART", 100))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "partial_refund_recorded") {
		t.Fatalf("partial refund must be identifiable: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.incomeStatus("ORD-S2-PART"); st != "completed" {
		t.Fatalf("partial refund must not change order status, got %s", st)
	}
	subs, _ := e.aeroDB.ListSubscriptions(user.ID)
	if len(subs) != 1 || !subs[0].Status {
		t.Fatal("partial refund must not revoke the subscription")
	}
	entries, total, _ := e.payDB.List(0, 10)
	if total != 2 {
		t.Fatalf("want IN + partial OUT, got %d", total)
	}
	var out int64
	for _, en := range entries {
		if en.Direction == "OUT" {
			out = en.AmountCents
		}
	}
	if out != 100 {
		t.Fatalf("partial OUT ledger amount: want 100, got %d", out)
	}
}

// ---- 9. 事件幂等：失败可重试，成功才标记 processed ----

func TestS2_Webhook_FailedProcessingIsRetriable(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	// 用户不存在 → 履约失败
	e.newOrder("ORD-S2-RETRY", 99999, 1, 999)
	body := s2PayBody("evt_retry", "ORD-S2-RETRY", 999, "USD")

	if rec := e.webhook(body); rec.Code < 500 {
		t.Fatalf("fulfillment failure must return 5xx so the provider retries, got %d", rec.Code)
	}
	var status string
	_ = e.payDB.db.QueryRow(`SELECT status FROM payment_events WHERE event_id = 'evt_retry'`).Scan(&status)
	if status == "processed" {
		t.Fatal("failed event must not be marked processed")
	}
	// 重投：入账已完成，事件此时才算处理完成
	if rec := e.webhook(body); rec.Code != http.StatusOK {
		t.Fatalf("redelivery: %d", rec.Code)
	}
	_ = e.payDB.db.QueryRow(`SELECT status FROM payment_events WHERE event_id = 'evt_retry'`).Scan(&status)
	if status != "processed" {
		t.Fatalf("event should be processed after a successful redelivery, got %q", status)
	}
	if _, total, _ := e.payDB.List(0, 10); total != 1 {
		t.Fatalf("redelivery must not double-book: %d entries", total)
	}
}

func TestS2_Webhook_CurrencyMismatchRejected(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	user, _ := e.user("cur_user", false)
	e.newOrder("ORD-S2-CUR", user.ID, 1, 999)
	if rec := e.webhook(s2PayBody("evt_cur", "ORD-S2-CUR", 999, "JPY")); rec.Code != http.StatusBadRequest {
		t.Fatalf("currency mismatch: want 400, got %d", rec.Code)
	}
	if st := e.incomeStatus("ORD-S2-CUR"); st != "pending" {
		t.Fatalf("order must stay pending, got %s", st)
	}
}

// ---- 建议项 ----

func TestS2_LedgerAppend_RetriesOnNumberCollision(t *testing.T) {
	e := newS2Env(t)
	for i := 0; i < 3; i++ {
		if _, err := e.payDB.Append(&LedgerEntry{LedgerNo: "LED-DUP-1", UserID: 1, AmountCents: 5, Direction: "IN", Channel: "x"}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	if _, total, _ := e.payDB.List(0, 10); total != 3 {
		t.Fatalf("want 3 entries, got %d", total)
	}
}

func TestS2_CreateSubscription_SlugCollisionDoesNotReplace(t *testing.T) {
	e := newS2Env(t)
	u1, _ := e.user("slug_u1", false)
	u2, _ := e.user("slug_u2", false)
	now := time.Now()
	mk := func(id string, uid uint64, token string) *Subscription {
		return &Subscription{SubID: id, UserID: uid, SubSlug: "same_slug", SubToken: token, SubTicketSeed: "s",
			ExpireAt: now.Add(time.Hour), Status: true, CreatedAt: now, UpdatedAt: now}
	}
	if err := e.aeroDB.CreateSubscription(mk("sub_one", u1.ID, "tok1")); err != nil {
		t.Fatal(err)
	}
	if err := e.aeroDB.CreateSubscription(mk("sub_two", u2.ID, "tok2")); err == nil {
		t.Fatal("slug collision must be an error, not a silent replace")
	}
	if got, err := e.aeroDB.GetSubscription("sub_one"); err != nil || got.SubToken != "tok1" {
		t.Fatalf("original subscription must survive: %v %+v", err, got)
	}
}

// resetLoginLimiter 清空进程级登录限速表（测试前后各一次）：-count>1 重跑或其他用例用过同一 IP+用户名时，
// 上一次留下的失败计数不得影响本用例。
func resetLoginLimiter(t *testing.T) {
	t.Helper()
	wipe := func() {
		loginLimiter.mu.Lock()
		loginLimiter.m = make(map[string]*loginAttempt)
		loginLimiter.mu.Unlock()
	}
	wipe()
	t.Cleanup(wipe)
}

func TestS2_Login_RateLimitedPerIPAndUser(t *testing.T) {
	resetLoginLimiter(t)
	e := newS2Env(t)
	e.user("rl_user", false)
	try := func(pw, addr string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login/", strings.NewReader(fmt.Sprintf(`{"username":"rl_user","password":%q}`, pw)))
		req.RemoteAddr = addr
		rec := httptest.NewRecorder()
		e.handler.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < loginMaxFails; i++ {
		if c := try("wrong-password", "203.0.113.7:5555"); c != http.StatusUnauthorized {
			t.Fatalf("attempt %d: want 401, got %d", i, c)
		}
	}
	if c := try("Password123#", "203.0.113.7:5555"); c != http.StatusTooManyRequests {
		t.Fatalf("locked out: want 429 even with the right password, got %d", c)
	}
	if c := try("Password123#", "198.51.100.9:4444"); c != http.StatusOK {
		t.Fatalf("other IP must not be affected, got %d", c)
	}
}

func TestS2_LoginLimiter_TableIsBounded(t *testing.T) {
	l := &loginRateLimiter{m: make(map[string]*loginAttempt)}
	now := time.Now()
	for i := 0; i < loginMaxEntries+500; i++ {
		l.fail(fmt.Sprintf("k%d", i), now.Add(time.Duration(i)*time.Millisecond))
	}
	if len(l.m) > loginMaxEntries {
		t.Fatalf("limiter table exceeded bound: %d", len(l.m))
	}
}
