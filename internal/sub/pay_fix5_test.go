// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// 收付款模块第五轮修复（Opus 复核 tmp/review-pay-2026-12-03.md 末尾 R1、R2 与建议 S5'）的回归测试。
// 载荷沿用 pay_fix4_test.go 的官方样例原文（creem-sdk docs/code/webhooks.mdx），替换项写在调用旁。
// 本文件只用第四轮已有的符号，可在改前代码上编译运行。
package sub

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// creemDiscountRefund 是折扣单的退款：官方 refund.created 样例里，被退交易 amount 1000 不变，
// 替换为“折扣 200、免税”——amount_paid 1210→800、tax_amount 210→0 并补 discount_amount 200
// （openapi TransactionEntity 字段）；refund_amount 与交易累计退款额替换为 refund/refundedTotal，交易状态替换为 txStatus。
func creemDiscountRefund(eventID string, refund, refundedTotal int, txStatus string) string {
	return creemSample(creemSampleRefundCreated,
		"evt_61eTsJHUgInFw2BQKhTiPV", eventID,
		"ref_3DB9NQFvk18TJwSqd0N6bd", "ref_"+eventID,
		`"amount_paid": 1210`, `"amount_paid": 800`,
		`"tax_amount": 210`, `"tax_amount": 0, "discount_amount": 200`,
		`"refund_amount": 1210`, `"refund_amount": `+strconv.Itoa(refund),
		`"refunded_amount": 1210`, `"refunded_amount": `+strconv.Itoa(refundedTotal),
		`"status": "refunded"`, `"status": "`+txStatus+`"`)
}

// ---- R1：Creem 折扣单退款 ----

// 折扣单全额退款（实付 800 全退）：必须按全额处理并吊销，不能记成 800/1000 的部分退款。
func TestPayFix5_Creem_DiscountFullRefund(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u := e.creemFirstOrder("pf5_r1a")
	if rec := e.webhook(creemDiscountRefund("evt_pf5_r1a", 800, 800, "refunded")); rec.Code != http.StatusOK {
		t.Fatalf("refund: %d %s", rec.Code, rec.Body.String())
	}
	if got, st := e.refundedCents(pf4CreemOrderNo), e.incomeStatus(pf4CreemOrderNo); got != 1000 || st != "refunded" {
		t.Fatalf("full refund of a discounted order must refund the whole order: refunded=%d status=%s", got, st)
	}
	if n := e.activeSubs(u.ID); n != 0 {
		t.Fatalf("full refund must revoke, %d active", n)
	}
}

// 折扣单部分退款按 amount/amount_paid 折算（400/800 → 500/1000），订阅保留；再退 400 累计到实付额即全额。
func TestPayFix5_Creem_DiscountPartialRefundScaled(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u := e.creemFirstOrder("pf5_r1b")
	e.webhook(creemDiscountRefund("evt_pf5_r1b_1", 400, 400, "partialRefund"))
	if got, st := e.refundedCents(pf4CreemOrderNo), e.incomeStatus(pf4CreemOrderNo); got != 500 || st != "completed" {
		t.Fatalf("refund 400 of paid 800 must book 500 of 1000: refunded=%d status=%s", got, st)
	}
	if n := e.activeSubs(u.ID); n != 1 {
		t.Fatalf("partial refund must keep the subscription, %d active", n)
	}
	e.webhook(creemDiscountRefund("evt_pf5_r1b_2", 400, 800, "refunded"))
	if got, st := e.refundedCents(pf4CreemOrderNo), e.incomeStatus(pf4CreemOrderNo); got != 1000 || st != "refunded" {
		t.Fatalf("second refund reaching the paid amount: refunded=%d status=%s", got, st)
	}
	if n := e.activeSubs(u.ID); n != 0 {
		t.Fatalf("full refund must revoke, %d active", n)
	}
}

// 被退交易状态已是 refunded：即使金额折算后差一点（样例 refund_amount 1210→1200），也按全额处理。
func TestPayFix5_Creem_RefundedTransactionStatusIsFull(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	u := e.creemFirstOrder("pf5_r1c")
	body := creemSample(creemSampleRefundCreated, `"refund_amount": 1210`, `"refund_amount": 1200`)
	if rec := e.webhook(body); rec.Code != http.StatusOK {
		t.Fatalf("refund: %d %s", rec.Code, rec.Body.String())
	}
	if st := e.incomeStatus(pf4CreemOrderNo); st != "refunded" {
		t.Fatalf("transaction status refunded must refund the whole order, got %s (refunded=%d)", st, e.refundedCents(pf4CreemOrderNo))
	}
	if n := e.activeSubs(u.ID); n != 0 {
		t.Fatalf("full refund must revoke, %d active", n)
	}
}

// ---- R2：首单新开订阅后用户侧赋值失败，重试补齐 ----

// trafficFailStore 在 UpdateTraffic 上注入失败。
type trafficFailStore struct {
	UserStore
	failTraffic atomic.Int32
}

func (f *trafficFailStore) UpdateTraffic(id uint64, used, limit int64) error {
	if f.failTraffic.Add(-1) >= 0 {
		return errors.New("injected traffic failure")
	}
	return f.UserStore.UpdateTraffic(id, used, limit)
}

// pf5PlanTraffic 是测试里给套餐 1 设的流量（与默认 100GB 不同，才看得出是否按套餐写入）。
const pf5PlanTraffic int64 = 50 << 30

func (e *s2Env) setPlanTraffic() {
	e.t.Helper()
	traffic := pf5PlanTraffic
	if err := e.aeroDB.UpdatePlan(1, nil, nil, &traffic, nil, nil); err != nil {
		e.t.Fatal(err)
	}
}

// assertFirstOrderUserState 断言首单开通后用户侧的套餐、月数、价格、到期与流量上限都已写入。
func (e *s2Env) assertFirstOrderUserState(uid uint64, msg string) {
	e.t.Helper()
	u, err := e.aeroDB.GetUser(uid)
	if err != nil {
		e.t.Fatal(err)
	}
	if u.PlanMonths != 1 || u.PriceCents != 1000 {
		e.t.Fatalf("%s: user plan months/price not restored: months=%d price=%d", msg, u.PlanMonths, u.PriceCents)
	}
	if exp := e.subExpiry(uid); !u.ExpireAt.Equal(exp) {
		e.t.Fatalf("%s: user expiry %s, want subscription expiry %s", msg, u.ExpireAt, exp)
	}
	tr, err := e.aeroDB.GetTraffic(uid)
	if err != nil {
		e.t.Fatal(err)
	}
	if tr.LimitBytes != pf5PlanTraffic {
		e.t.Fatalf("%s: user traffic limit %d, want plan traffic %d", msg, tr.LimitBytes, pf5PlanTraffic)
	}
	e.assertMonthsAhead(uid, 1, msg)
}

// 新开订阅后 UpdateUser 失败：对账重试时订单已有“本订单新开”标记，必须重做套餐月数、价格、到期与流量赋值。
func TestPayFix5_CreateThenUserUpdateFailsReconciled(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	e.setPlanTraffic()
	fs := &updateFailStore{UserStore: e.aeroDB}
	e.wh.userStore = fs
	u, _ := e.user("pf5_r2a", false)
	e.newOrder(pf4CreemOrderNo, u.ID, 1, 1000)
	fs.failUpdate.Store(1)
	if rec := e.webhook(creemSample(creemSampleCheckoutCompleted)); rec.Code < 500 {
		t.Fatalf("fulfillment failure must surface as 5xx, got %d %s", rec.Code, rec.Body.String())
	}
	if n, err := e.wh.ReconcileUnfulfilledOrders(); err != nil || n != 1 {
		t.Fatalf("reconcile must fulfill the order: %d %v", n, err)
	}
	e.assertFirstOrderUserState(u.ID, "reconciled after UpdateUser failure")
}

// 新开订阅后 UpdateTraffic 失败：对账重试同样补齐流量上限，且不再新开或续期。
// （首单已 completed 后的重投只回“已完成”，补履约统一由对账循环负责，与第 2 轮起的设计一致。）
func TestPayFix5_CreateThenTrafficUpdateFailsReconciled(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	e.setPlanTraffic()
	fs := &trafficFailStore{UserStore: e.aeroDB}
	e.wh.userStore = fs
	u, _ := e.user("pf5_r2b", false)
	e.newOrder(pf4CreemOrderNo, u.ID, 1, 1000)
	fs.failTraffic.Store(1)
	if rec := e.webhook(creemSample(creemSampleCheckoutCompleted)); rec.Code < 500 {
		t.Fatalf("fulfillment failure must surface as 5xx, got %d %s", rec.Code, rec.Body.String())
	}
	if n, err := e.wh.ReconcileUnfulfilledOrders(); err != nil || n != 1 {
		t.Fatalf("reconcile must fulfill the order: %d %v", n, err)
	}
	e.assertFirstOrderUserState(u.ID, "reconciled after UpdateTraffic failure")
	if subs, _ := e.aeroDB.ListSubscriptions(u.ID); len(subs) != 1 {
		t.Fatalf("want exactly 1 subscription, got %d", len(subs))
	}
}

// ---- S5'：出款 OUT 不冲减收入通道 ----

// PayOutService.Settle 记的出账（settled=0 的 OUT）不是退款：收入通道结算只扣退款 OUT；
// 出款渠道（pingpong）不当成收入通道列出，不产生“净额为负”的告警。
func TestPayFix5_SettleIgnoresPayoutOut(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	configureSettlementTarget(t, e.payDB)
	NewLedgerHandler(e.payDB).RegisterRoutes(e.mux)
	_, admin := e.user("pf5_s5_admin", true)
	e.creemFirstOrder("pf5_s5")

	payout := NewPayOutService(NewLedgerService(e.payDB))
	if _, err := payout.Settle(SettlementRequest{Channel: "creem", AmountCents: 300}); err != nil {
		t.Fatal(err)
	}
	if _, err := payout.Settle(SettlementRequest{AmountCents: 200}); err != nil { // 缺省出款渠道 pingpong
		t.Fatal(err)
	}

	buf := &lockedBuf{}
	prev := log.Writer()
	log.SetOutput(buf)
	defer log.SetOutput(prev)

	rec := e.do(http.MethodPost, "/api/v1/ledger/settle/batch", "Bearer", admin, `{"channel":"PingPong","target_ref":"acct"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("settle: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"amount_cents":1000`) {
		t.Fatalf("creem settlement must be the full income 1000 (payout OUT is not a refund): %s", rec.Body.String())
	}
	if strings.Contains(buf.String(), "PAY_SETTLE_ALERT") {
		t.Fatalf("payout channel must not be settled as an income channel:\n%s", buf.String())
	}
}
