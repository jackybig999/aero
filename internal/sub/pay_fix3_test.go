// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// 收付款模块第三轮修复的回归测试：订阅续费按期独立入账并续期（含续费退款、乱序、重投、并发）、
// 结算账户不再写入占位值、对账覆盖全部订单。本文件只用第二轮已有的符号，可在改前代码上运行。
package sub

import (
	"database/sql"
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// lsInvoiceBody 构造 LemonSqueezy 订阅发票事件（subscription_payment_success / _refunded），字段按 lemonsqueezy-go SubscriptionInvoiceAttributes。
func lsInvoiceBody(event, orderNo, invoiceID, reason, status string, subtotal int64, refunded bool) string {
	return fmt.Sprintf(`{"meta":{"event_name":%q,"custom_data":{"order_no":%q}},
		"data":{"id":%q,"type":"subscription-invoices","attributes":{"subscription_id":77,"billing_reason":%q,
		"subtotal":%d,"total":%d,"currency":"USD","status":%q,"refunded":%t}}}`,
		event, orderNo, invoiceID, reason, subtotal, subtotal, status, refunded)
}

// creemCheckoutBody 是线上格式的 checkout.completed：金额在展开的 order 里，order.transaction 是首笔交易号。
func creemCheckoutBody(eventID, orderNo, txID string, amount int64) string {
	return fmt.Sprintf(`{"id":%q,"eventType":"checkout.completed","object":{"id":"ch_%s","object":"checkout","status":"completed",
		"request_id":%q,"order":{"id":"ord_%s","object":"order","amount":%d,"currency":"USD","status":"paid","transaction":%q},
		"subscription":"sub_cr","metadata":{"order_no":%q}}}`, eventID, eventID, orderNo, eventID, amount, txID, orderNo)
}

// creemSubPaidBody 是 subscription.paid：本期交易号在 last_transaction_id / last_transaction 里。
func creemSubPaidBody(eventID, orderNo, txID string, amount int64) string {
	return fmt.Sprintf(`{"id":%q,"eventType":"subscription.paid","object":{"id":"sub_cr","object":"subscription","status":"active",
		"metadata":{"order_no":%q},"last_transaction_id":%q,
		"last_transaction":{"id":%q,"object":"transaction","amount":%d,"currency":"USD","status":"paid"}}}`,
		eventID, orderNo, txID, txID, amount)
}

// creemTxRefundBody 是 refund.created：被退的交易在 transaction 里，订单号只能从展开的 subscription.metadata 取。
func creemTxRefundBody(eventID, orderNo, txID string, amount int64) string {
	return fmt.Sprintf(`{"id":%q,"eventType":"refund.created","object":{"id":"ref_%s","object":"refund","status":"succeeded",
		"refund_amount":%d,"refund_currency":"USD","transaction":{"id":%q,"object":"transaction","amount":%d,"currency":"USD","status":"refunded"},
		"subscription":{"id":"sub_cr","object":"subscription","metadata":{"order_no":%q}}}}`,
		eventID, eventID, amount, txID, amount, orderNo)
}

// subExpiry 返回用户有效订阅中最晚的到期时间（没有返回零值）。
func (e *s2Env) subExpiry(uid uint64) time.Time {
	e.t.Helper()
	subs, err := e.aeroDB.ListSubscriptions(uid)
	if err != nil {
		e.t.Fatal(err)
	}
	var latest time.Time
	for _, s := range subs {
		if s.Status && s.ExpireAt.After(latest) {
			latest = s.ExpireAt
		}
	}
	return latest
}

// assertMonthsAhead 断言到期时间约为 now 之后 months 个月（容差 2 天）。
func (e *s2Env) assertMonthsAhead(uid uint64, months int, msg string) {
	e.t.Helper()
	got := e.subExpiry(uid)
	want := time.Now().AddDate(0, months, 0)
	if d := got.Sub(want); d < -48*time.Hour || d > 48*time.Hour {
		e.t.Fatalf("%s: subscription expiry %s, want about %d month(s) ahead (%s)", msg, got.Format(time.RFC3339), months, want.Format(time.RFC3339))
	}
}

func (e *s2Env) ledgerSum(direction string) int64 {
	e.t.Helper()
	var n int64
	if err := e.payDB.db.QueryRow(`SELECT COALESCE(SUM(amount_cents), 0) FROM double_entry_ledger WHERE direction = ?`, direction).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *s2Env) incomeRows() int {
	e.t.Helper()
	var n int
	if err := e.payDB.db.QueryRow(`SELECT COUNT(*) FROM income`).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// ---- 续费：LemonSqueezy ----

// 首单到账后，renewal 发票按发票号独立入账并续期一个周期；首期发票（initial）与同一发票的重投、不同事件号的再次投递都不再续期。
func TestPayFix3_LS_RenewalExtendsSubscription(t *testing.T) {
	e := newS2Env(t)
	e.configureLS()
	u, _ := e.user("pf3_ls_rn", false)
	const ord = "ORD-PF3-LSRN"
	e.newLSOrder(ord, u.ID, 999)
	if rec := e.lsWebhook(lsOrderBody("order_created", ord, "paid", 999, 1089, 0, false), ""); rec.Code != http.StatusOK {
		t.Fatalf("pay: %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.lsWebhook(lsInvoiceBody("subscription_payment_success", ord, "inv_1", "initial", "paid", 999, false), ""); rec.Code != http.StatusOK {
		t.Fatalf("initial invoice: %d %s", rec.Code, rec.Body.String())
	}
	e.assertMonthsAhead(u.ID, 1, "first payment plus its initial invoice")

	renewal := lsInvoiceBody("subscription_payment_success", ord, "inv_2", "renewal", "paid", 999, false)
	if rec := e.lsWebhook(renewal, ""); rec.Code != http.StatusOK {
		t.Fatalf("renewal: %d %s", rec.Code, rec.Body.String())
	}
	e.assertMonthsAhead(u.ID, 2, "renewal must extend by one period")
	if in := e.ledgerSum("IN"); in != 1998 {
		t.Fatalf("renewal must be booked as its own income: IN=%d, want 1998", in)
	}
	// 重投（同一事件号）与同一发票的另一个事件（如 recovered，或带不同 X-Event-Id）都不得再续期、再入账
	e.lsWebhook(renewal, "")
	e.lsWebhook(renewal, "evt-other-id")
	e.lsWebhook(lsInvoiceBody("subscription_payment_recovered", ord, "inv_2", "renewal", "paid", 999, false), "")
	e.assertMonthsAhead(u.ID, 2, "redelivered renewal")
	if in := e.ledgerSum("IN"); in != 1998 {
		t.Fatalf("redelivered renewal must not be booked again: IN=%d", in)
	}
	if st := e.incomeStatus(ord); st != "completed" {
		t.Fatalf("first order must stay completed, got %s", st)
	}
}

// 续费事件先于首单到账被处理：返回 5xx 让提供方重投，不得把续费当首单到账；首单处理后重投即正常续期。
func TestPayFix3_LS_RenewalBeforeFirstPaymentRetried(t *testing.T) {
	e := newS2Env(t)
	e.configureLS()
	u, _ := e.user("pf3_ls_early", false)
	const ord = "ORD-PF3-LSEARLY"
	e.newLSOrder(ord, u.ID, 999)
	renewal := lsInvoiceBody("subscription_payment_success", ord, "inv_e2", "renewal", "paid", 999, false)
	if rec := e.lsWebhook(renewal, ""); rec.Code < 500 {
		t.Fatalf("renewal before the first payment must be retried later (5xx), got %d %s", rec.Code, rec.Body.String())
	}
	if st := e.incomeStatus(ord); st != "pending" {
		t.Fatalf("a renewal must not complete the first order, got %s", st)
	}
	e.lsWebhook(lsOrderBody("order_created", ord, "paid", 999, 999, 0, false), "")
	if rec := e.lsWebhook(renewal, ""); rec.Code != http.StatusOK {
		t.Fatalf("redelivered renewal: %d %s", rec.Code, rec.Body.String())
	}
	e.assertMonthsAhead(u.ID, 2, "first payment then renewal")
}

// 续费退款只扣回那一期：首单保持 completed，订阅回到一个周期；OUT 只记续费那一期。
func TestPayFix3_LS_RenewalRefundRevokesOnlyThatPeriod(t *testing.T) {
	e := newS2Env(t)
	e.configureLS()
	u, _ := e.user("pf3_ls_rf", false)
	const ord = "ORD-PF3-LSRF"
	e.newLSOrder(ord, u.ID, 999)
	e.lsWebhook(lsOrderBody("order_created", ord, "paid", 999, 999, 0, false), "")
	e.lsWebhook(lsInvoiceBody("subscription_payment_success", ord, "inv_r2", "renewal", "paid", 999, false), "")
	e.assertMonthsAhead(u.ID, 2, "after renewal")

	if rec := e.lsWebhook(lsInvoiceBody("subscription_payment_refunded", ord, "inv_r2", "renewal", "refunded", 999, true), ""); rec.Code != http.StatusOK {
		t.Fatalf("renewal refund: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.incomeStatus(ord); st != "completed" {
		t.Fatalf("refunding a renewal must not refund the first order, got %s", st)
	}
	if out := e.ledgerSum("OUT"); out != 999 {
		t.Fatalf("renewal refund must book one period: OUT=%d", out)
	}
	e.assertMonthsAhead(u.ID, 1, "renewal refund must take back exactly that period")
}

// 乱序：续费的退款先于续费到账事件到达——退款存下，续费入账时同一事务补记；全额退款的那一期不续期，首单不受影响。
func TestPayFix3_LS_RenewalRefundBeforeRenewalPayment(t *testing.T) {
	e := newS2Env(t)
	e.configureLS()
	u, _ := e.user("pf3_ls_ooo", false)
	const ord = "ORD-PF3-LSOOO"
	e.newLSOrder(ord, u.ID, 999)
	e.lsWebhook(lsOrderBody("order_created", ord, "paid", 999, 999, 0, false), "")
	if rec := e.lsWebhook(lsInvoiceBody("subscription_payment_refunded", ord, "inv_o2", "renewal", "refunded", 999, true), ""); rec.Code != http.StatusOK {
		t.Fatalf("early renewal refund: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.incomeStatus(ord); st != "completed" {
		t.Fatalf("an early renewal refund must not touch the first order, got %s", st)
	}
	e.lsWebhook(lsInvoiceBody("subscription_payment_success", ord, "inv_o2", "renewal", "paid", 999, false), "")
	if in, out := e.ledgerSum("IN"), e.ledgerSum("OUT"); in != 1998 || out != 999 {
		t.Fatalf("renewal and its early refund must both be booked once: IN=%d OUT=%d, want 1998/999", in, out)
	}
	e.assertMonthsAhead(u.ID, 1, "fully refunded renewal must not extend")
}

// 并发：同一期续费以不同事件号同时投递 8 次，只入账一次、只续期一次。
func TestPayFix3_LS_RenewalConcurrentDeliveries(t *testing.T) {
	e := newS2Env(t)
	e.configureLS()
	u, _ := e.user("pf3_ls_conc", false)
	const ord = "ORD-PF3-LSCONC"
	e.newLSOrder(ord, u.ID, 999)
	e.lsWebhook(lsOrderBody("order_created", ord, "paid", 999, 999, 0, false), "")
	body := lsInvoiceBody("subscription_payment_success", ord, "inv_c2", "renewal", "paid", 999, false)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			e.lsWebhook(body, fmt.Sprintf("evt-conc-%d", i))
		}(i)
	}
	wg.Wait()
	if in := e.ledgerSum("IN"); in != 1998 {
		t.Fatalf("concurrent deliveries of one renewal must book it once: IN=%d", in)
	}
	if n := e.incomeRows(); n != 2 {
		t.Fatalf("want first order + one renewal record, got %d income rows", n)
	}
	e.assertMonthsAhead(u.ID, 2, "concurrent renewal deliveries")
}

// 续期失败：返回 5xx，对账补齐续费（只续一次）。
func TestPayFix3_RenewalFulfillFailureReconciled(t *testing.T) {
	e := newS2Env(t)
	e.configureLS()
	fs := &failingStore{UserStore: e.aeroDB}
	e.wh.userStore = fs
	u, _ := e.user("pf3_rn_fail", false)
	const ord = "ORD-PF3-RNFAIL"
	e.newLSOrder(ord, u.ID, 999)
	e.lsWebhook(lsOrderBody("order_created", ord, "paid", 999, 999, 0, false), "")
	fs.failRenew.Store(1)
	if rec := e.lsWebhook(lsInvoiceBody("subscription_payment_success", ord, "inv_f2", "renewal", "paid", 999, false), ""); rec.Code != http.StatusInternalServerError {
		t.Fatalf("renewal fulfill failure must surface as 5xx, got %d %s", rec.Code, rec.Body.String())
	}
	e.assertMonthsAhead(u.ID, 1, "failed renewal")
	if _, err := e.wh.ReconcileUnfulfilledOrders(); err != nil {
		t.Fatal(err)
	}
	e.assertMonthsAhead(u.ID, 2, "reconcile must complete the renewal")
	if _, err := e.wh.ReconcileUnfulfilledOrders(); err != nil {
		t.Fatal(err)
	}
	e.assertMonthsAhead(u.ID, 2, "second reconcile must not renew again")
}

// ---- 续费：Creem ----

// checkout.completed 的首笔交易与 subscription.paid 的首期是同一交易：不续期；新交易号的 subscription.paid 续期一次。
func TestPayFix3_Creem_RenewalByTransaction(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("pf3_cr_rn", false)
	const ord = "ORD-PF3-CRRN"
	e.newOrder(ord, u.ID, 1, 999)
	if rec := e.webhook(creemCheckoutBody("evt_pf3_cr_co", ord, "tran_A", 999)); rec.Code != http.StatusOK {
		t.Fatalf("checkout: %d %s", rec.Code, rec.Body.String())
	}
	e.webhook(creemSubPaidBody("evt_pf3_cr_p1", ord, "tran_A", 999))
	e.assertMonthsAhead(u.ID, 1, "first period delivered twice")

	if rec := e.webhook(creemSubPaidBody("evt_pf3_cr_p2", ord, "tran_B", 999)); rec.Code != http.StatusOK {
		t.Fatalf("renewal: %d %s", rec.Code, rec.Body.String())
	}
	e.webhook(creemSubPaidBody("evt_pf3_cr_p2_again", ord, "tran_B", 999))
	e.assertMonthsAhead(u.ID, 2, "renewal by a new transaction")
	if in := e.ledgerSum("IN"); in != 1998 {
		t.Fatalf("IN=%d, want 1998", in)
	}
}

// subscription.paid（首期）先于 checkout.completed 到达：首期仍只开通一次，之后的续费照常续期。
func TestPayFix3_Creem_FirstPeriodOutOfOrder(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("pf3_cr_ooo", false)
	const ord = "ORD-PF3-CROOO"
	e.newOrder(ord, u.ID, 1, 999)
	e.webhook(creemSubPaidBody("evt_pf3_ooo_p1", ord, "tran_X", 999))
	e.webhook(creemCheckoutBody("evt_pf3_ooo_co", ord, "tran_X", 999))
	e.assertMonthsAhead(u.ID, 1, "first period seen by both events")
	e.webhook(creemSubPaidBody("evt_pf3_ooo_p2", ord, "tran_Y", 999))
	e.assertMonthsAhead(u.ID, 2, "renewal after an out-of-order first period")
}

// Creem 退款指向续费那笔交易：只退那一期，不得把首单整单退掉、吊销整条订阅。
func TestPayFix3_Creem_RenewalRefundDoesNotRefundFirstOrder(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u, _ := e.user("pf3_cr_rf", false)
	const ord = "ORD-PF3-CRRF"
	e.newOrder(ord, u.ID, 1, 999)
	e.webhook(creemCheckoutBody("evt_pf3_crrf_co", ord, "tran_A", 999))
	e.webhook(creemSubPaidBody("evt_pf3_crrf_p2", ord, "tran_B", 999))
	if rec := e.webhook(creemTxRefundBody("evt_pf3_crrf_ref", ord, "tran_B", 999)); rec.Code != http.StatusOK {
		t.Fatalf("refund: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.incomeStatus(ord); st != "completed" {
		t.Fatalf("refund of a renewal transaction must not refund the first order, got %s", st)
	}
	e.assertMonthsAhead(u.ID, 1, "renewal refund")
	// 再退首笔交易：首单退款、订阅全部收回
	e.webhook(creemTxRefundBody("evt_pf3_crrf_ref_a", ord, "tran_A", 999))
	if st := e.incomeStatus(ord); st != "refunded" {
		t.Fatalf("refund of the first transaction must refund the first order, got %s", st)
	}
	if out := e.ledgerSum("OUT"); out != 1998 {
		t.Fatalf("OUT=%d, want 1998", out)
	}
}

// ---- 结算账户：不再写入占位账户 ----

func TestPayFix3_NoPlaceholderSettlementTarget(t *testing.T) {
	// 新库：不再写入假账户；有未结算收入时结算明确报错，不归集到假账户。
	e := newS2Env(t)
	e.configureCreem()
	var n int
	if err := e.payDB.db.QueryRow(`SELECT COUNT(*) FROM settlement_target WHERE status = 1`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("no settlement target may be seeded, found %d", n)
	}
	u, _ := e.user("pf3_settle", false)
	e.newOrder("ORD-PF3-ST", u.ID, 1, 999)
	e.webhook(s2PayBody("evt_pf3_st", "ORD-PF3-ST", 999, "USD"))
	if _, _, err := e.payDB.SettleBatch("pingpong", "acct", ""); err == nil {
		t.Fatal("settlement without a configured target must fail")
	}
	NewLedgerHandler(e.payDB).RegisterRoutes(e.mux)
	_, admin := e.user("pf3_settle_admin", true)
	if rec := e.do(http.MethodPost, "/api/v1/ledger/settle/batch", "Bearer", admin, `{}`); rec.Code < 400 {
		t.Fatalf("settle endpoint must report the missing target, got %d %s", rec.Code, rec.Body.String())
	}

	// 老库：启动时写入的占位账户被停用。
	path := filepath.Join(t.TempDir(), "old.db")
	old, err := NewAeroPayDB(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Format(time.RFC3339)
	if _, err := old.db.Exec(`DELETE FROM settlement_target`); err != nil {
		t.Fatal(err)
	}
	if _, err := old.db.Exec(`INSERT INTO settlement_target (title, channel_type, payee_name, account_no_enc, bank_name, is_default, status, created_at, updated_at)
		VALUES ('默认银行账户归集', 'bank', 'AERO平台结算户', ?, '招商银行离岸中心', 1, 1, ?, ?)`, []byte("6222000088886666"), now, now); err != nil {
		t.Fatal(err)
	}
	_ = old.Close()
	reopened, err := NewAeroPayDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var active int
	if err := reopened.db.QueryRow(`SELECT COUNT(*) FROM settlement_target WHERE status = 1 OR is_default = 1`).Scan(&active); err != nil && err != sql.ErrNoRows {
		t.Fatal(err)
	}
	if active != 0 {
		t.Fatalf("placeholder settlement target must be disabled on startup, %d still active", active)
	}
}

// ---- 对账：覆盖最近 100 单以外的订单 ----

func TestPayFix3_Reconcile_CoversOlderOrders(t *testing.T) {
	e := newS2Env(t)
	u, _ := e.user("pf3_recon", false)
	const total = 120
	for i := 0; i < total; i++ {
		e.newOrder(fmt.Sprintf("ORD-PF3-RC-%03d", i), u.ID, 1, 999)
	}
	// 模拟“已入账未履约”：aeropay.db 已 completed，aero.db 订单仍 pending
	if _, err := e.payDB.db.Exec(`UPDATE income SET status = 'completed' WHERE order_no LIKE 'ORD-PF3-RC-%'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.wh.ReconcileUnfulfilledOrders(); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 1, total / 2, total - 1} {
		ord := fmt.Sprintf("ORD-PF3-RC-%03d", i)
		if st := e.orderStatus(ord); st != "completed" {
			t.Fatalf("reconcile must cover every unfulfilled order, %s is %s", ord, st)
		}
	}
}
