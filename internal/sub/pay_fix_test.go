// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// 收付款模块修复的回归测试（LemonSqueezy 累计退款、Creem 线上格式、manual_review 去重、下单与结算）。
package sub

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const payFixLSSecret = "ls_fix_secret_123"

// configureLS 给 lemonsqueezy 通道配置 webhook 密钥。
func (e *s2Env) configureLS() {
	enc, _ := e.box.Encrypt(payFixLSSecret)
	if err := e.payDB.SavePayChannelConfig(&PayChannelConfig{Channel: "lemonsqueezy", DisplayName: "LS", WebhookSecret: enc, Enabled: true}); err != nil {
		e.t.Fatal(err)
	}
	_ = e.reg.Reload()
}

func (e *s2Env) newLSOrder(orderNo string, uid uint64, amount int64) {
	if err := e.aeroDB.CreateOrder(&Order{OrderNo: orderNo, UserID: uid, PlanID: 1, PlanName: "月度套餐",
		AmountCents: amount, PayChannel: "lemonsqueezy", Status: "pending", CreatedAt: time.Now()}); err != nil {
		e.t.Fatal(err)
	}
}

// lsWebhook 发一条签名正确的 LemonSqueezy 回调；eventIDHeader 为空时不带 X-Event-Id（与线上一致）。
func (e *s2Env) lsWebhook(body, eventIDHeader string) *httptest.ResponseRecorder {
	mac := hmac.New(sha256.New, []byte(payFixLSSecret))
	mac.Write([]byte(body))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/lemonsqueezy", strings.NewReader(body))
	req.Header.Set("X-Signature", hex.EncodeToString(mac.Sum(nil)))
	if eventIDHeader != "" {
		req.Header.Set("X-Event-Id", eventIDHeader)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

// lsOrderBody 构造 LemonSqueezy 订单事件（order_created / order_refunded），字段按官方 order 对象。
func lsOrderBody(event, orderNo, status string, subtotal, total, refundedAmount int64, refunded bool) string {
	return fmt.Sprintf(`{"meta":{"event_name":%q,"custom_data":{"order_no":%q}},
		"data":{"id":"ls_ord_%s","type":"orders","attributes":{"identifier":"idf-%s","subtotal":%d,"total":%d,
		"currency":"USD","status":%q,"refunded":%t,"refunded_amount":%d}}}`,
		event, orderNo, orderNo, orderNo, subtotal, total, status, refunded, refundedAmount)
}

func (e *s2Env) outTotal() int64 {
	e.t.Helper()
	var n int64
	if err := e.payDB.db.QueryRow(`SELECT COALESCE(SUM(amount_cents), 0) FROM double_entry_ledger WHERE direction = 'OUT'`).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// ---- LemonSqueezy：退款用累计已退额（refunded_amount），无 X-Event-Id 时多次部分退款不被当重复 ----

func TestPayFix_LS_CumulativePartialRefundsThenFull(t *testing.T) {
	e := newS2Env(t)
	e.configureLS()
	u, _ := e.user("payfix_ls1", false)
	const ord = "ORD-PF-LS1"
	e.newLSOrder(ord, u.ID, 2499)
	if rec := e.lsWebhook(lsOrderBody("order_created", ord, "paid", 2499, 2724, 0, false), ""); rec.Code != http.StatusOK {
		t.Fatalf("pay: %d %s", rec.Code, rec.Body.String())
	}

	// 第 1 次部分退款：累计 545（含税口径）→ 折算 545*2499/2724 = 499
	if rec := e.lsWebhook(lsOrderBody("order_refunded", ord, "partial_refund", 2499, 2724, 545, false), ""); rec.Code != http.StatusOK {
		t.Fatalf("refund1: %d %s", rec.Code, rec.Body.String())
	}
	if got, st := e.refundedCents(ord), e.incomeStatus(ord); got != 499 || st != "completed" {
		t.Fatalf("partial refund must book the refunded part only: refunded=%d status=%s", got, st)
	}
	// 第 2 次部分退款：累计 1090 → 折算 999，增量 500；不得被当成重复事件
	e.lsWebhook(lsOrderBody("order_refunded", ord, "partial_refund", 2499, 2724, 1090, false), "")
	if got := e.refundedCents(ord); got != 999 {
		t.Fatalf("second partial refund must add the delta: refunded=%d, want 999", got)
	}
	// 旧累计额被重放（换一个 X-Event-Id 头）：累计未增长，不记账
	e.lsWebhook(lsOrderBody("order_refunded", ord, "partial_refund", 2499, 2724, 545, false), "forged-new-id")
	if got := e.refundedCents(ord); got != 999 {
		t.Fatalf("stale cumulative amount must not book again: refunded=%d", got)
	}
	// 全额退款：status=refunded，累计 = total → 补足到实付额并吊销
	e.lsWebhook(lsOrderBody("order_refunded", ord, "refunded", 2499, 2724, 2724, true), "")
	if got, st := e.refundedCents(ord), e.incomeStatus(ord); got != 2499 || st != "refunded" {
		t.Fatalf("full refund: refunded=%d status=%s", got, st)
	}
	if out := e.outTotal(); out != 2499 {
		t.Fatalf("OUT entries must total the order amount, got %d", out)
	}
	subs, _ := e.aeroDB.ListSubscriptions(u.ID)
	if len(subs) != 1 || subs[0].Status {
		t.Fatal("full refund must revoke the subscription")
	}
}

// 提供方声明全额退款但没有金额字段：按全额处理（以前金额为 0 被当成“金额未知”，订阅保留）。
func TestPayFix_LS_FullRefundDeclaredWithoutAmount(t *testing.T) {
	e := newS2Env(t)
	e.configureLS()
	u, _ := e.user("payfix_ls2", false)
	const ord = "ORD-PF-LS2"
	e.newLSOrder(ord, u.ID, 999)
	e.lsWebhook(lsOrderBody("order_created", ord, "paid", 999, 999, 0, false), "")
	body := fmt.Sprintf(`{"meta":{"event_name":"order_refunded","custom_data":{"order_no":%q}},
		"data":{"id":"ls_ord_x","type":"orders","attributes":{"currency":"USD","status":"refunded","refunded":true}}}`, ord)
	if rec := e.lsWebhook(body, ""); rec.Code != http.StatusOK {
		t.Fatalf("refund: %d %s", rec.Code, rec.Body.String())
	}
	if got, st := e.refundedCents(ord), e.incomeStatus(ord); got != 999 || st != "refunded" {
		t.Fatalf("declared full refund must refund the order: refunded=%d status=%s", got, st)
	}
}

// subscription_created 只有订阅对象、没有金额与币种：不是到账事件，应直接确认（200），
// 不得被当成“币种不符”的到账事件返回 400、进人工队列并被提供方反复重投；随后的 order_created 正常开通。
func TestPayFix_LS_SubscriptionCreatedIsNotAPayment(t *testing.T) {
	e := newS2Env(t)
	e.configureLS()
	u, _ := e.user("payfix_ls3", false)
	const ord = "ORD-PF-LS3"
	e.newLSOrder(ord, u.ID, 999)
	sub := fmt.Sprintf(`{"meta":{"event_name":"subscription_created","custom_data":{"order_no":%q}},
		"data":{"id":"ls_sub_1","type":"subscriptions","attributes":{"status":"active"}}}`, ord)
	if rec := e.lsWebhook(sub, ""); rec.Code != http.StatusOK {
		t.Fatalf("subscription_created must be acknowledged, got %d %s", rec.Code, rec.Body.String())
	}
	var evStatus string
	_ = e.payDB.db.QueryRow(`SELECT status FROM payment_events WHERE event_id = 'ls_subscription_created_ls_sub_1'`).Scan(&evStatus)
	if evStatus != "processed" {
		t.Fatalf("subscription_created must not be left for manual review, got %q", evStatus)
	}
	if st := e.incomeStatus(ord); st != "pending" {
		t.Fatalf("subscription_created must not change the order, got %s", st)
	}
	e.lsWebhook(lsOrderBody("order_created", ord, "paid", 999, 999, 0, false), "")
	if st := e.incomeStatus(ord); st != "completed" {
		t.Fatalf("order_created after subscription_created must complete the order, got %s", st)
	}
}

// order_created 的 status 不是 paid（failed/fraudulent/pending）：不得履约。
func TestPayFix_LS_OrderCreatedNotPaidIsNotFulfilled(t *testing.T) {
	e := newS2Env(t)
	e.configureLS()
	u, _ := e.user("payfix_ls4", false)
	for i, status := range []string{"failed", "fraudulent", "pending"} {
		ord := fmt.Sprintf("ORD-PF-LS4-%d", i)
		e.newLSOrder(ord, u.ID, 999)
		e.lsWebhook(lsOrderBody("order_created", ord, status, 999, 999, 0, false), "")
		if st := e.incomeStatus(ord); st != "pending" {
			t.Fatalf("order_created with status %s must not complete the order, got %s", status, st)
		}
	}
}

// ---- Creem：按 openapi 的线上格式解析退款（object 即 RefundEntity，refund_amount 为单笔额） ----

func creemWireRefund(eventID, orderNo string, refundAmount int64, status string) string {
	return fmt.Sprintf(`{"id":%q,"eventType":"refund.created","created_at":1730000000,"object":{
		"id":"ref_%s","object":"refund","status":%q,"refund_amount":%d,"refund_currency":"USD","reason":"requested_by_customer",
		"transaction":{"id":"tran_1","object":"transaction","amount":999,"currency":"USD","status":"partialRefund","refunded_amount":%d},
		"checkout":{"id":"ch_1","object":"checkout","status":"completed","request_id":%q,"metadata":{"order_no":%q}},
		"order":{"id":"ord_1","object":"order","amount":999,"currency":"USD","status":"paid"},
		"customer":"cust_1"}}`, eventID, eventID, status, refundAmount, refundAmount, orderNo, orderNo)
}

func TestPayFix_Creem_WireRefundUsesRefundAmount(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("payfix_cr1", false)
	const ord = "ORD-PF-CR1"
	e.newOrder(ord, u.ID, 1, 999)
	e.webhook(s2PayBody("evt_pf_cr1", ord, 999, "USD"))

	if rec := e.webhook(creemWireRefund("evt_pf_cr1_r1", ord, 400, "succeeded")); rec.Code != http.StatusOK {
		t.Fatalf("refund1: %d %s", rec.Code, rec.Body.String())
	}
	if got, st := e.refundedCents(ord), e.incomeStatus(ord); got != 400 || st != "completed" {
		t.Fatalf("partial refund (refund_amount=400) must book 400 and keep the order: refunded=%d status=%s", got, st)
	}
	e.webhook(creemWireRefund("evt_pf_cr1_r2", ord, 599, "succeeded"))
	if got, st := e.refundedCents(ord), e.incomeStatus(ord); got != 999 || st != "refunded" {
		t.Fatalf("second refund reaches the order amount: refunded=%d status=%s", got, st)
	}
}

// 失败/取消的退款没有退钱：不记账、不吊销。
func TestPayFix_Creem_FailedRefundNotBooked(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("payfix_cr2", false)
	const ord = "ORD-PF-CR2"
	e.newOrder(ord, u.ID, 1, 999)
	e.webhook(s2PayBody("evt_pf_cr2", ord, 999, "USD"))
	body := fmt.Sprintf(`{"id":"evt_pf_cr2_r","eventType":"refund.created","data":{"id":"rf_x","status":"failed","currency":"USD","amount":999,"customFields":{"order_no":%q}}}`, ord)
	e.webhook(body)
	if got, st := e.refundedCents(ord), e.incomeStatus(ord); got != 0 || st != "completed" {
		t.Fatalf("failed refund must not be booked: refunded=%d status=%s", got, st)
	}
}

// 含税等原因退款额超过实付额：OUT 截断到实付额，账本不出现退多于收。
func TestPayFix_Creem_OverRefundCappedAtOrderAmount(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("payfix_cr3", false)
	const ord = "ORD-PF-CR3"
	e.newOrder(ord, u.ID, 1, 999)
	e.webhook(s2PayBody("evt_pf_cr3", ord, 999, "USD"))
	e.webhook(s2RefundBody("evt_pf_cr3_r", ord, 1099))
	if got, out := e.refundedCents(ord), e.outTotal(); got != 999 || out != 999 {
		t.Fatalf("refund above the paid amount must be capped: refunded=%d out=%d", got, out)
	}
	if st := e.incomeStatus(ord); st != "refunded" {
		t.Fatalf("want refunded, got %s", st)
	}
}

// subscription.paid 的 object 是订阅，金额在 last_transaction 里。
func TestPayFix_Creem_SubscriptionPaidUsesLastTransaction(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("payfix_cr4", false)
	const ord = "ORD-PF-CR4"
	e.newOrder(ord, u.ID, 1, 999)
	body := fmt.Sprintf(`{"id":"evt_pf_cr4","eventType":"subscription.paid","object":{"id":"sub_1","object":"subscription",
		"status":"active","metadata":{"order_no":%q},
		"last_transaction":{"id":"tran_9","object":"transaction","amount":999,"currency":"USD","status":"paid"}}}`, ord)
	if rec := e.webhook(body); rec.Code != http.StatusOK {
		t.Fatalf("subscription.paid: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.incomeStatus(ord); st != "completed" {
		t.Fatalf("subscription.paid with a paid last_transaction must complete the order, got %s", st)
	}
}

// 到账事件没带金额：订单保持 pending，不标欺诈；随后带金额的事件正常开通。
func TestPayFix_SuccessWithoutAmountDoesNotFlagFraud(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("payfix_cr5", false)
	const ord = "ORD-PF-CR5"
	e.newOrder(ord, u.ID, 1, 999)
	body := fmt.Sprintf(`{"id":"evt_pf_cr5_a","eventType":"subscription.paid","data":{"id":"sub_1","currency":"USD","metadata":{"order_no":%q}}}`, ord)
	e.webhook(body)
	if st := e.incomeStatus(ord); st != "pending" {
		t.Fatalf("success event without amount must leave the order pending, got %s", st)
	}
	e.webhook(s2PayBody("evt_pf_cr5_b", ord, 999, "USD"))
	if st := e.incomeStatus(ord); st != "completed" {
		t.Fatalf("later checkout.completed must complete the order, got %s", st)
	}
}

// 对象字段类型不符（金额是字符串）：如实报错，不再按零值继续（以前金额 0 → 订单被标欺诈）。
func TestPayFix_Creem_MalformedObjectRejected(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("payfix_cr6", false)
	const ord = "ORD-PF-CR6"
	e.newOrder(ord, u.ID, 1, 999)
	body := fmt.Sprintf(`{"id":"evt_pf_cr6","eventType":"checkout.completed","data":{"id":"ch_x","amount":"999","currency":"USD","customFields":{"order_no":%q}}}`, ord)
	if rec := e.webhook(body); rec.Code < 400 {
		t.Fatalf("malformed object must be rejected, got %d", rec.Code)
	}
	if st := e.incomeStatus(ord); st != "pending" {
		t.Fatalf("malformed event must not change the order, got %s", st)
	}
}

// creem-sdk 的旧签名允许 "sha256=" 前缀与大写十六进制。
func TestPayFix_Creem_SignatureNormalization(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("payfix_cr7", false)
	const ord = "ORD-PF-CR7"
	e.newOrder(ord, u.ID, 1, 999)
	body := s2PayBody("evt_pf_cr7", ord, 999, "USD")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/creem", strings.NewReader(body))
	req.Header.Set("creem-signature", "sha256="+strings.ToUpper(s2Sign(body)))
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || e.incomeStatus(ord) != "completed" {
		t.Fatalf("prefixed signature must verify: %d %s", rec.Code, rec.Body.String())
	}
}

// ---- manual_review 事件重投只告警一次 ----

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestPayFix_ManualReviewLoggedOnce(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("payfix_mr", false)
	const ord = "ORD-PF-MR"
	e.newOrder(ord, u.ID, 1, 999)

	buf := &lockedBuf{}
	prev := log.Writer()
	log.SetOutput(buf)
	defer log.SetOutput(prev)

	body := s2PayBody("evt_pf_mr", ord, 999, "EUR")
	for i := 0; i < 3; i++ {
		if rec := e.webhook(body); rec.Code != http.StatusBadRequest {
			t.Fatalf("delivery %d: want 400, got %d", i, rec.Code)
		}
	}
	if n := strings.Count(buf.String(), "currency mismatch on order "+ord); n != 1 {
		t.Fatalf("manual review alert must be logged once across redeliveries, got %d", n)
	}
	var st string
	_ = e.payDB.db.QueryRow(`SELECT status FROM payment_events WHERE event_id = 'evt_pf_mr'`).Scan(&st)
	if st != paymentEventManualReview {
		t.Fatalf("event must stay in manual review, got %q", st)
	}
}

// ---- 超时（PROJECT_RULES §8.1：HTTP/TLS 外部调用 10 秒） ----

func TestPayFix_GatewayHTTPTimeout(t *testing.T) {
	if got := NewCreemGateway("k", "s", true, nil).httpClient.Timeout; got != 10*time.Second {
		t.Fatalf("creem timeout %v, want 10s", got)
	}
	if got := NewLemonSqueezyGateway("k", "s", "1", true, nil).httpClient.Timeout; got != 10*time.Second {
		t.Fatalf("lemonsqueezy timeout %v, want 10s", got)
	}
}

// ---- 下单：通道不可用拒绝；收银台创建失败如实报错 ----

func TestPayFix_Checkout_UnavailableChannelRejected(t *testing.T) {
	e := newS2Env(t)
	u, tok := e.user("payfix_co1", false)
	rec := e.do(http.MethodPost, "/api/v1/orders/checkout/", "Bearer", tok, `{"plan_id":1,"channel":"paypal"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown channel: want 400, got %d %s", rec.Code, rec.Body.String())
	}
	if orders, _ := e.aeroDB.ListOrders(u.ID); len(orders) != 0 {
		t.Fatalf("no order may be created for an unavailable channel, got %d", len(orders))
	}
}

func TestPayFix_Checkout_GatewayFailureReported(t *testing.T) {
	e := newS2Env(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream down", http.StatusInternalServerError)
	}))
	defer srv.Close()
	gw := NewCreemGateway("live_key", "s", false, nil)
	gw.baseURL = srv.URL
	e.reg.mu.Lock()
	e.reg.gateways["creem"] = gw
	e.reg.mu.Unlock()

	_, tok := e.user("payfix_co2", false)
	rec := e.do(http.MethodPost, "/api/v1/orders/checkout/", "Bearer", tok, `{"plan_id":1,"channel":"creem"}`)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("gateway failure must be reported as 502, got %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "/payments/mock/") {
		t.Fatal("must not fall back to the sandbox checkout url")
	}
}

// ---- 结算：并发结算不重复归集 ----

func TestPayFix_SettleBatch_ConcurrentNoDoubleSettlement(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("payfix_st", false)
	for i := 0; i < 2; i++ {
		ord := fmt.Sprintf("ORD-PF-ST-%d", i)
		e.newOrder(ord, u.ID, 1, 999)
		e.webhook(s2PayBody("evt_pf_st_"+ord, ord, 999, "USD"))
	}
	configureSettlementTarget(t, e.payDB)

	// 先占住锁，让两次结算同时排队，放开后两者并发进入
	e.payDB.mu.Lock()
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := e.payDB.SettleBatch("pingpong", "acct", ""); err != nil {
				t.Errorf("settle: %v", err)
			}
		}()
	}
	time.Sleep(100 * time.Millisecond)
	e.payDB.mu.Unlock()
	wg.Wait()

	var n int
	var sum int64
	if err := e.payDB.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(amount_cents), 0) FROM expense WHERE expense_type = 'settlement'`).Scan(&n, &sum); err != nil {
		t.Fatal(err)
	}
	if n != 1 || sum != 1998 {
		t.Fatalf("concurrent settlements must settle each entry once: %d settlements totalling %d, want 1 / 1998", n, sum)
	}
}
