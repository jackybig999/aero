// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// AERO Webhook Processing Engine & Account Management Handler
package sub

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PayWebhookHandler handles incoming webhooks from Creem and Lemon Squeezy and provides Admin account management APIs.
type PayWebhookHandler struct {
	registry    *GatewayRegistry
	payDB       *AeroPayDB
	userStore   UserStore
	billing     *BillingService
	usersSvc    *UserService
	vpsSvc      *VPSService
	box         *SecretBox
	reconcileMu sync.Mutex
	// reconcileCursor 是对账分页的游标（上一轮检查到的 income.id），受 reconcileMu 保护。
	reconcileCursor int64
	revokeMu        sync.Mutex // 串行化履约与吊销（webhook 与对账循环）：防止同一订单重复扣减，且吊销不会抢在履约之前
	// unfulfilled 是对账时补开通失败的订单号（unfulfilledMu 保护）
	unfulfilledMu sync.Mutex
	unfulfilled   map[string]bool // 值为 true 表示已转人工、不再自动重试
}

// NewPayWebhookHandler constructs a new PayWebhookHandler.
const (
	paymentAlertMax = 20
	// reviewAlertWindow：转人工的事件只报这么久以内的。
	reviewAlertWindow = 7 * 24 * time.Hour
)

func NewPayWebhookHandler(registry *GatewayRegistry, payDB *AeroPayDB, userStore UserStore, billing *BillingService, usersSvc *UserService, vpsSvc *VPSService, box *SecretBox) *PayWebhookHandler {
	return &PayWebhookHandler{
		registry:  registry,
		payDB:     payDB,
		userStore: userStore,
		billing:   billing,
		usersSvc:  usersSvc,
		vpsSvc:    vpsSvc,
		box:       box,
	}
}

// RegisterRoutes registers webhook and payment management endpoints.
func (h *PayWebhookHandler) RegisterRoutes(mux *http.ServeMux) {
	// Webhook ingress endpoints (exempt from auth gate)
	mux.HandleFunc("POST /api/v1/webhooks/creem", h.HandleCreemWebhook)
	mux.HandleFunc("POST /api/v1/webhooks/creem/", h.HandleCreemWebhook)
	mux.HandleFunc("POST /api/v1/webhooks/lemonsqueezy", h.HandleLemonSqueezyWebhook)
	mux.HandleFunc("POST /api/v1/webhooks/lemonsqueezy/", h.HandleLemonSqueezyWebhook)

	// Admin-only Payment Channel Account Maintenance
	mux.HandleFunc("GET /api/v1/payment/accounts", h.ListAccounts)
	mux.HandleFunc("GET /api/v1/payment/accounts/", h.ListAccounts)
	mux.HandleFunc("POST /api/v1/payment/accounts", h.SaveAccount)
	mux.HandleFunc("POST /api/v1/payment/accounts/", h.SaveAccount)
	mux.HandleFunc("PATCH /api/v1/payment/accounts/{channel}", h.UpdateAccount)
	mux.HandleFunc("PATCH /api/v1/payment/accounts/{channel}/", h.UpdateAccount)
}

func (h *PayWebhookHandler) HandleCreemWebhook(w http.ResponseWriter, r *http.Request) {
	h.handleWebhook(w, r, "creem")
}

func (h *PayWebhookHandler) HandleLemonSqueezyWebhook(w http.ResponseWriter, r *http.Request) {
	h.handleWebhook(w, r, "lemonsqueezy")
}

func (h *PayWebhookHandler) handleWebhook(w http.ResponseWriter, r *http.Request, provider string) {
	gw, err := h.registry.Get(provider)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errResp(1002, "unsupported provider: "+err.Error()))
		return
	}

	event, err := gw.VerifyAndParseWebhook(r)
	if err != nil {
		if errors.Is(err, ErrWebhookSecretMissing) {
			// 通道未配置 webhook 密钥：fail-closed，拒绝一切回调并留日志，让管理员补配置。
			log.Printf("[PAY_WEBHOOK_REJECT] %s webhook rejected: signing secret not configured", provider)
			writeJSON(w, http.StatusServiceUnavailable, errResp(1006, "webhook secret not configured for "+provider))
			return
		}
		if errors.Is(err, ErrGatewayUpstream) {
			// 签名已通过，但需要向提供方补查的数据没取到（如 Creem 交易详情）：503 让提供方重投，不能当成无金额处理。
			log.Printf("[PAY_EVENT_ALERT] %s webhook needs a provider lookup that failed (will be redelivered): %v", provider, err)
			writeJSON(w, http.StatusServiceUnavailable, errResp(1006, "provider lookup failed; retry later"))
			return
		}
		log.Printf("[PAY_WEBHOOK_REJECT] %s signature/parse failed: %v", provider, err)
		writeJSON(w, http.StatusUnauthorized, errResp(1003, "webhook signature verification failed: "+err.Error()))
		return
	}

	if event.EventID == "" {
		writeJSON(w, http.StatusBadRequest, errResp(1002, "missing event id"))
		return
	}

	code, body := h.dispatchEvent(event)
	writeJSON(w, code, body)
}

// dispatchEvent 是 webhook 与沙盒共用的事件入口：登记 → 处理 → 处理成功后才标记 processed。
// 处理中途出错返回 5xx 且不标记，让 provider 重投；状态迁移是条件更新，重投不会重复履约。
func (h *PayWebhookHandler) dispatchEvent(event *WebhookEvent) (int, map[string]any) {
	// 事件没带本地订单号、只带收银台会话 ID（如 Creem 退款的 checkout 是 ID 字符串）：按下单时落库的 external_id 反查。
	// 查询出错返回 5xx 且不登记事件，让提供方重投；查不到则按“无订单号”继续。
	if event.OrderNo == "" && event.CheckoutRef != "" {
		orderNo, err := h.payDB.FindOrderNoByExternalID(event.Provider, event.CheckoutRef)
		switch {
		case err == nil:
			event.OrderNo = orderNo
		case !errors.Is(err, sql.ErrNoRows):
			log.Printf("[PAY_EVENT_ALERT] resolve order for %s event %s by checkout id: %v", event.Provider, event.EventID, err)
			return http.StatusInternalServerError, errResp(1006, "resolve order failed")
		}
	}
	// 订阅类事件不带本地订单号（如官方 subscription.paid 样例的 metadata 里没有 order_no）：按首单落库的提供方订阅号反查。
	if event.OrderNo == "" && event.SubscriptionRef != "" {
		orderNo, err := h.payDB.FindOrderNoByChannelSub(event.Provider, event.SubscriptionRef)
		switch {
		case err == nil:
			event.OrderNo = orderNo
		case !errors.Is(err, sql.ErrNoRows):
			log.Printf("[PAY_EVENT_ALERT] resolve order for %s event %s by subscription id: %v", event.Provider, event.EventID, err)
			return http.StatusInternalServerError, errResp(1006, "resolve order failed")
		}
	}
	if event.OrderNo == "" && event.EventType == "payment.refunded" {
		// 定位不到订单的退款不能悄悄忽略：订阅会在已退款的情况下继续可用。
		log.Printf("[PAY_REFUND_ALERT] %s refund event %s has no resolvable order (checkout=%q); manual action required", event.Provider, event.EventID, event.CheckoutRef)
	}
	needProcess, err := h.payDB.RecordPaymentEvent(event)
	if err != nil {
		return http.StatusInternalServerError, errResp(1006, "record event failed: "+err.Error())
	}
	if !needProcess {
		return http.StatusOK, map[string]any{"code": 0, "message": "event already processed (idempotent)"}
	}
	code, body, done := h.processEvent(event)
	if done {
		if err := h.payDB.MarkPaymentEventProcessed(event.Provider, event.EventID); err != nil {
			log.Printf("[PAY_EVENT_ALERT] mark event %s/%s processed: %v", event.Provider, event.EventID, err)
		}
	}
	return code, body
}

// processEvent 按状态机 pending→completed→refunded 处理事件。
// done=false 表示处理失败、事件应保持未处理以便重试。
func (h *PayWebhookHandler) processEvent(event *WebhookEvent) (code int, body map[string]any, done bool) {
	okResp := func(msg string) (int, map[string]any, bool) {
		return http.StatusOK, map[string]any{"code": 0, "message": msg}, true
	}
	fail := func(msg string, err error) (int, map[string]any, bool) {
		log.Printf("[PAY_EVENT_ALERT] %s event %s order %s: %s: %v", event.Provider, event.EventID, event.OrderNo, msg, err)
		return http.StatusInternalServerError, errResp(1006, msg), false
	}

	// 到账事件定位不到本地订单：钱已收到却无法开通，不能静默忽略——告警并转人工（M5）。
	if event.OrderNo == "" {
		if event.EventType == "payment.success" {
			return h.manualReview(event, "PAY_EVENT_ALERT", "payment event has no resolvable order")
		}
		return okResp("event ignored: no order_no")
	}
	income, err := h.payDB.GetIncomeByOrderNo(event.OrderNo)
	if errors.Is(err, sql.ErrNoRows) {
		if event.EventType == "payment.success" {
			return h.manualReview(event, "PAY_EVENT_ALERT", "payment event refers to an unknown order")
		}
		return okResp("order not found locally")
	}
	if err != nil || income == nil {
		return fail("load income failed", err)
	}
	if income.PayChannel != "" && income.PayChannel != event.Provider {
		log.Printf("[PAY_EVENT_ALERT] channel mismatch: order %s is %s but event from %s", income.OrderNo, income.PayChannel, event.Provider)
		return http.StatusBadRequest, errResp(1002, "channel mismatch"), true
	}
	// 记下首单在提供方的订阅号（LS subscription_created，或首单完成之后才带出订阅号的事件），供之后缺订单号的订阅事件反查。
	if event.SubscriptionRef != "" && income.RenewalOf == "" && income.ChannelSubID == "" {
		if err := h.payDB.SetIncomeChannelSubID(income.OrderNo, event.SubscriptionRef); err != nil {
			return fail("record channel subscription id failed", err)
		}
	}

	switch event.EventType {
	case "payment.success":
		return h.handlePaymentSuccess(event, income)
	case "payment.refunded":
		return h.handlePaymentRefunded(event, income)
	}
	return okResp("event acknowledged")
}

// manualReview 把事件转人工（payment_events.status=manual_review，dispatchEvent 不再标 processed），只在首次标记时告警。
// 返回 200：提供方不必重投，事件留在人工队列（重投时仍按同一路径判定，不重复告警）。
func (h *PayWebhookHandler) manualReview(event *WebhookEvent, tag, reason string) (int, map[string]any, bool) {
	if h.markManualReview(event) {
		log.Printf("[%s] %s event %s (order %q, period %q): %s; marked for manual review",
			tag, event.Provider, event.EventID, event.OrderNo, event.PeriodRef, reason)
	}
	return http.StatusOK, map[string]any{"code": 0, "result": "manual_review", "message": reason + "; manual review required"}, false
}

func (h *PayWebhookHandler) handlePaymentSuccess(event *WebhookEvent, income *IncomeRecord) (int, map[string]any, bool) {
	if event.PeriodKind == periodOther {
		// 非周期扣款（如改套餐补差价）：没有对应的套餐时长，不入账、不续期，转人工核对。
		return h.manualReview(event, "PAY_EVENT_ALERT", "non-period charge is not booked")
	}
	switch income.Status {
	case "pending":
		if event.PeriodKind == periodRenewal {
			// 续费扣款先于首单到账被处理（首单事件仍在重投）：首单未完成前不能续期，返回 5xx 让提供方稍后重投。
			log.Printf("[PAY_EVENT_ALERT] renewal event %s for order %s arrived before the first payment was processed; retry later", event.EventID, income.OrderNo)
			return http.StatusServiceUnavailable, errResp(1006, "first payment not processed yet; retry later"), false
		}
	case "completed":
		if event.PeriodRef != "" {
			return h.handleRenewalPayment(event, income)
		}
		return http.StatusOK, map[string]any{"code": 0, "message": "order already completed"}, true
	default:
		// refunded / fraud_alert 等终态：成功事件不得让订单“复活”重新开通。
		// 首单已终结后又收到另一期扣款（不是首期的重投）：收了钱却不续期，转人工核对。
		if event.PeriodRef != "" && event.PeriodRef != income.PeriodRef {
			return h.manualReview(event, "PAY_EVENT_ALERT", "period payment received for an order that is "+income.Status)
		}
		log.Printf("[PAY_EVENT_ALERT] success event %s ignored: order %s is %s", event.EventID, income.OrderNo, income.Status)
		return http.StatusOK, map[string]any{"code": 0, "message": "order is " + income.Status + "; success event ignored"}, true
	}

	// 事件没带金额（解析不到，而不是金额偏低，如订阅类事件只有订阅对象）：无法核对，不履约，
	// 订单保持 pending 等带金额的到账事件；不得标欺诈——fraud_alert 是终态，随后真正的到账事件会被忽略。
	if event.AmountCents <= 0 {
		log.Printf("[PAY_EVENT_ALERT] success event %s for order %s carries no amount; order left pending", event.EventID, income.OrderNo)
		return http.StatusOK, map[string]any{"code": 0, "message": "success event without amount ignored; order left pending"}, true
	}
	// 币种必须明确且与订单一致：缺失币种时金额无法比较，同样拒绝（fail-closed，转人工核对）。
	if !strings.EqualFold(event.Currency, orderCurrency) {
		if h.markManualReview(event) {
			log.Printf("[PAY_EVENT_ALERT] currency mismatch on order %s: expected %s, got %q; event marked for manual review", income.OrderNo, orderCurrency, event.Currency)
		}
		return http.StatusBadRequest, errResp(1002, fmt.Sprintf("currency mismatch: expected %s, got %q", orderCurrency, event.Currency)), false
	}
	// 金额校验：防 1 分钱欺诈
	if event.AmountCents < income.AmountCents {
		if err := h.payDB.FlagIncomeFraud(event.OrderNo, event.ChannelTradeNo); err != nil {
			log.Printf("[PAY_EVENT_ALERT] flag fraud for %s: %v", event.OrderNo, err)
			return http.StatusInternalServerError, errResp(1006, "flag fraud failed"), false
		}
		return http.StatusBadRequest, errResp(1002, fmt.Sprintf("amount mismatch: expected %d, got %d", income.AmountCents, event.AmountCents)), true
	}

	// 条件更新抢占 pending→completed（同事务写 IN 账本）；输的一方不履约。
	// 同一事务补记到账前就到达的退款（提前退款）。
	// 首期扣款的期号同一事务认领给首单，之后同一期号的事件不会被当成续费。
	won, early, err := h.payDB.CompleteIncome(event.OrderNo, completionRefs{TradeNo: event.ChannelTradeNo, PeriodRef: event.PeriodRef,
		ChannelOrderID: event.ChannelOrderRef, ChannelSubID: event.SubscriptionRef}, time.Now())
	if err != nil {
		log.Printf("[PAY_EVENT_ALERT] complete income %s: %v", event.OrderNo, err)
		return http.StatusInternalServerError, errResp(1006, "complete income failed"), false
	}
	if !won {
		// 并发的另一事件抢先完成了首单：带期号的事件仍要判断自己是不是续费（RecordRenewal 在锁内判定）。
		if event.PeriodRef != "" {
			cur, err := h.payDB.GetIncomeByOrderNo(event.OrderNo)
			if err != nil {
				return http.StatusInternalServerError, errResp(1006, "reload income failed"), false
			}
			if cur.Status == "completed" {
				return h.handleRenewalPayment(event, cur)
			}
		}
		return http.StatusOK, map[string]any{"code": 0, "message": "order already completed"}, true
	}
	if early == refundFull {
		// 钱在到账前已全额退回：不开通。订单状态同步失败只影响 aero.db 的展示，记告警不重试（income 已是终态）。
		log.Printf("[PAY_REFUND_ALERT] order %s was fully refunded before its payment event was processed; not fulfilled", income.OrderNo)
		if h.userStore != nil {
			if err := h.userStore.UpdateOrderStatus(income.OrderNo, "refunded"); err != nil {
				log.Printf("[PAY_REFUND_ALERT] mark order %s refunded: %v", income.OrderNo, err)
			}
		}
		return http.StatusOK, map[string]any{"code": 0, "message": "payment already fully refunded; not fulfilled"}, true
	}
	if early == refundPartial {
		log.Printf("[PAY_EVENT_ALERT] order %s had a partial refund before its payment event; fulfilling, refund recorded", income.OrderNo)
	}
	fulfilled, err := h.fulfillOrder(income.OrderNo)
	if errors.Is(err, errOrderNeedsReview) { // 入账已提交；没有套餐快照无法自动开通：转人工，不让 provider 与对账无限重试
		return h.manualReview(event, "PAY_EVENT_ALERT", "paid order has no usable plan snapshot")
	}
	if err != nil {
		// 入账已提交；履约失败由对账循环补齐，同时返回 5xx 让 provider 重投。
		log.Printf("[PAY_EVENT_ALERT] fulfill order %s failed (reconcile will retry): %v", income.OrderNo, err)
		return http.StatusInternalServerError, errResp(1006, "fulfill failed, will be reconciled"), false
	}
	if !fulfilled {
		return http.StatusOK, map[string]any{"code": 0, "message": "order refunded before fulfillment; not fulfilled"}, true
	}
	return http.StatusOK, map[string]any{"code": 0, "message": "payment fulfilled successfully"}, true
}

// handleRenewalPayment 处理首单已 completed 时带期号的到账事件（订阅续费扣款）：
// 按期号生成独立的续费入账记录（同一期号只入账一次），再走与首单相同的履约函数 fulfillOrder 续期。
// 首期本身（期号已归属首单，或首期事件晚到）不续费。
func (h *PayWebhookHandler) handleRenewalPayment(event *WebhookEvent, base *IncomeRecord) (int, map[string]any, bool) {
	if event.AmountCents <= 0 {
		return h.manualReview(event, "PAY_EVENT_ALERT", "period payment carries no amount")
	}
	if !strings.EqualFold(event.Currency, orderCurrency) {
		if h.markManualReview(event) {
			log.Printf("[PAY_EVENT_ALERT] renewal currency mismatch on order %s: expected %s, got %q; event marked for manual review", base.OrderNo, orderCurrency, event.Currency)
		}
		return http.StatusBadRequest, errResp(1002, fmt.Sprintf("currency mismatch: expected %s, got %q", orderCurrency, event.Currency)), false
	}
	// 续费金额低于首单金额：不续期，转人工（首单已完成，不能标欺诈）。
	if event.AmountCents < base.AmountCents {
		if h.markManualReview(event) {
			log.Printf("[PAY_EVENT_ALERT] renewal amount on order %s below order amount: expected %d, got %d; event marked for manual review", base.OrderNo, base.AmountCents, event.AmountCents)
		}
		return http.StatusBadRequest, errResp(1002, fmt.Sprintf("renewal amount mismatch: expected %d, got %d", base.AmountCents, event.AmountCents)), false
	}

	// 续费入账金额取本期实付（不含税，与校验同口径），提供方调价后 IN 账与实收一致，累计退款也不会提前判成全额。
	out, renewalNo, early, err := h.payDB.RecordRenewal(base.OrderNo, renewalPayment{PeriodRef: event.PeriodRef, Kind: event.PeriodKind,
		PeriodOrder: event.ChannelOrderRef, TradeNo: event.ChannelTradeNo, AmountCents: event.AmountCents, PaidAt: time.Now()})
	if err != nil {
		log.Printf("[PAY_EVENT_ALERT] record renewal %s period %s: %v", base.OrderNo, event.PeriodRef, err)
		return http.StatusInternalServerError, errResp(1006, "record renewal failed"), false
	}
	switch out {
	case renewalFirstPeriod:
		return http.StatusOK, map[string]any{"code": 0, "message": "order already completed"}, true
	case renewalBaseNotCompleted:
		return h.manualReview(event, "PAY_EVENT_ALERT", "renewal received but the order is no longer completed")
	}
	if early == refundFull {
		log.Printf("[PAY_REFUND_ALERT] renewal %s was fully refunded before its payment event was processed; not fulfilled", renewalNo)
		return http.StatusOK, map[string]any{"code": 0, "message": "renewal already fully refunded; not fulfilled"}, true
	}
	// 续费与首单共用同一履约函数（含续期、到期同步与之后在履约成功处追加的处理）。
	fulfilled, err := h.fulfillOrder(renewalNo)
	if errors.Is(err, errOrderNeedsReview) {
		return h.manualReview(event, "PAY_EVENT_ALERT", "renewal's order has no usable plan snapshot")
	}
	if err != nil {
		log.Printf("[PAY_EVENT_ALERT] fulfill renewal %s failed (reconcile will retry): %v", renewalNo, err)
		return http.StatusInternalServerError, errResp(1006, "fulfill failed, will be reconciled"), false
	}
	if !fulfilled {
		return http.StatusOK, map[string]any{"code": 0, "message": "renewal refunded before fulfillment; not fulfilled"}, true
	}
	return http.StatusOK, map[string]any{"code": 0, "message": "renewal fulfilled successfully", "renewal_order_no": renewalNo}, true
}

func (h *PayWebhookHandler) handlePaymentRefunded(event *WebhookEvent, income *IncomeRecord) (int, map[string]any, bool) {
	if event.RefundPending {
		// 退款尚未完成（可能随后失败，Creem 没有退款状态更新事件）：不记账、不吊销，转人工确认结果。
		return h.manualReview(event, "PAY_REFUND_ALERT", "refund is still pending")
	}
	if event.PeriodRef != "" {
		return h.handlePeriodRefund(event, income)
	}
	switch income.Status {
	case "completed":
	case "pending":
		// 退款先于到账事件到达（例如到账事件因我方 5xx 仍在重投）：不能丢，RecordRefund 会把它存为提前退款，
		// 到账时在同一事务补记；状态在 RecordRefund 的事务里重读，与并发的到账处理不会交错。
	case "refunded":
		// 订单已退款：上次吊销若失败（只留了待办），重投事件时顺带补做；补做失败返回 5xx 让 provider 继续重投。
		if err := h.finishRevocation(income.OrderNo); err != nil {
			return http.StatusInternalServerError, errResp(1006, "revoke failed, will be retried"), false
		}
		return http.StatusOK, map[string]any{"code": 0, "message": "order already refunded"}, true
	default:
		log.Printf("[PAY_EVENT_ALERT] refund event %s ignored: order %s is %s", event.EventID, income.OrderNo, income.Status)
		return http.StatusOK, map[string]any{"code": 0, "message": "refund ignored: order is " + income.Status}, true
	}

	if code, body, done, ok := h.checkRefundEvent(event, income); !ok {
		return code, body, done
	}
	// 按本次增量记一条 OUT 账并累加；累计退款额达到实付额时按全额退款处理（订单转 refunded、吊销订阅）。
	outcome, err := h.payDB.RecordRefund(event.OrderNo, event.ChannelTradeNo, event.EventID, eventRefundAmount(event))
	if err != nil {
		log.Printf("[PAY_EVENT_ALERT] record refund %s: %v", income.OrderNo, err)
		return http.StatusInternalServerError, errResp(1006, "record refund failed"), false
	}
	if outcome == refundNotApplied {
		return http.StatusOK, map[string]any{"code": 0, "message": "refund already recorded or order already refunded"}, true
	}
	return h.refundResult(event, income.OrderNo, outcome)
}

// handlePeriodRefund 处理指向某一期扣款的退款（事件带期号）：RecordPeriodRefund 在锁内判定这一期归属首单还是某条续费记录
// （续费尚未入账时存为提前退款），之后按承担退款的那条记录吊销——续费退款只扣回那一期的时长。
func (h *PayWebhookHandler) handlePeriodRefund(event *WebhookEvent, base *IncomeRecord) (int, map[string]any, bool) {
	if event.PeriodKind == periodOther {
		return h.manualReview(event, "PAY_REFUND_ALERT", "refund of a non-period charge is not booked")
	}
	if code, body, done, ok := h.checkRefundEvent(event, base); !ok {
		return code, body, done
	}
	target, outcome, err := h.payDB.RecordPeriodRefund(base.OrderNo, periodRefund{PeriodRef: event.PeriodRef, Kind: event.PeriodKind,
		PeriodOrder: event.ChannelOrderRef, TradeNo: event.ChannelTradeNo, EventID: event.EventID, Amount: eventRefundAmount(event)})
	if err != nil {
		log.Printf("[PAY_EVENT_ALERT] record refund %s period %s: %v", base.OrderNo, event.PeriodRef, err)
		return http.StatusInternalServerError, errResp(1006, "record refund failed"), false
	}
	if outcome == refundNotApplied {
		// 重复事件或那一期已退款：上次吊销若只留了待办，顺带补做；补做失败返回 5xx 让提供方继续重投。
		if target != "" {
			if err := h.finishRevocation(target); err != nil {
				return http.StatusInternalServerError, errResp(1006, "revoke failed, will be retried"), false
			}
		}
		return http.StatusOK, map[string]any{"code": 0, "message": "refund already recorded or period already refunded"}, true
	}
	return h.refundResult(event, target, outcome)
}

// checkRefundEvent 校验退款事件的币种与金额；ok=false 时按返回值应答。
func (h *PayWebhookHandler) checkRefundEvent(event *WebhookEvent, income *IncomeRecord) (code int, body map[string]any, done, ok bool) {
	if !strings.EqualFold(event.Currency, orderCurrency) {
		// 退款币种与订单不一致（或缺失）：金额无法与实付额比较，不记账、不吊销，转人工核对。
		if h.markManualReview(event) {
			log.Printf("[PAY_REFUND_ALERT] refund currency mismatch on order %s: expected %s, got %q; event marked for manual review", income.OrderNo, orderCurrency, event.Currency)
		}
		return http.StatusBadRequest, errResp(1002, fmt.Sprintf("refund currency mismatch: expected %s, got %q", orderCurrency, event.Currency)), false, false
	}
	// 金额未知且提供方没有声明全额退款：无法判断退了多少，保留订阅、转人工。
	// 声明了全额退款（如 LemonSqueezy status=refunded）时即使缺金额也按全额处理。
	if event.AmountCents <= 0 && !event.RefundFull {
		log.Printf("[PAY_EVENT_ALERT] refund without amount on order %s; subscription kept, manual check needed", income.OrderNo)
		return http.StatusOK, map[string]any{"code": 0, "result": "partial_refund_recorded",
			"message": "refund amount unknown; subscription kept"}, true, false
	}
	return 0, nil, false, true
}

func eventRefundAmount(event *WebhookEvent) refundAmount {
	return refundAmount{Cents: max(event.AmountCents, 0), Cumulative: event.RefundCumulative, Full: event.RefundFull}
}

// refundResult 按退款入账结果应答；全额退款时吊销承担退款的那条记录（orderNo）对应的订阅时长。
func (h *PayWebhookHandler) refundResult(event *WebhookEvent, orderNo string, outcome refundOutcome) (int, map[string]any, bool) {
	switch outcome {
	case refundDeferred:
		log.Printf("[PAY_REFUND_ALERT] refund event %s arrived before payment of order %s; stored, applied when payment is processed", event.EventID, orderNo)
		return http.StatusOK, map[string]any{"code": 0, "result": "refund_deferred",
			"message": "refund recorded before payment; it will be applied when the payment is processed"}, true
	case refundPartial:
		log.Printf("[PAY_EVENT_ALERT] partial refund on order %s: refund %d (cumulative=%t); subscription kept",
			orderNo, event.AmountCents, event.RefundCumulative)
		return http.StatusOK, map[string]any{"code": 0, "result": "partial_refund_recorded",
			"message": "partial refund recorded; cumulative refund below order amount, subscription kept"}, true
	}
	if err := h.finishRevocation(orderNo); err != nil {
		return http.StatusInternalServerError, errResp(1006, "revoke failed, will be retried"), false
	}
	return http.StatusOK, map[string]any{"code": 0, "message": "refund processed and subscription revoked"}, true
}

// markManualReview 把事件留作待人工处理（payment_events.status=manual_review）；
// 调用方返回 done=false，dispatchEvent 不会再把它改成 processed。
// 返回 true 表示首次标记（或标记失败），调用方只在此时打告警日志，重投同一事件不再重复刷日志。
func (h *PayWebhookHandler) markManualReview(event *WebhookEvent) bool {
	changed, err := h.payDB.MarkPaymentEventStatus(event.Provider, event.EventID, paymentEventManualReview)
	if err != nil {
		log.Printf("[PAY_EVENT_ALERT] mark event %s/%s for manual review: %v", event.Provider, event.EventID, err)
		return true
	}
	return changed
}

// fulfillOrder 在 revokeMu 内重读订单后履约，与吊销（finishRevocation）串行：
// 以前履约在锁外进行，退款若落在“入账成功”与“开通订阅”之间，吊销先跑、找不到订阅（sub_id 尚未记录）就记为完成，
// 随后履约照样开通，已全额退款的用户拿到有效订阅。现在：订单已不是 completed（已退款）就不开通；
// 履约完成（sub_id 已记录）后吊销才能拿到锁，能找到要回收的订阅。
// 已记 sub_id 的订单只差 aero.db 的订单状态（对账场景）：补标即可，避免重复续期。
// 首单与续费入账记录（income.renewal_of 非空）都走这里：续费记录同样以 sub_id 是否已记录判断是否已履约，
// 同一期重投或并发只续期一次。
// fulfilled=false 表示订单已不是 completed，没有履约。
func (h *PayWebhookHandler) fulfillOrder(orderNo string) (fulfilled bool, err error) {
	h.revokeMu.Lock()
	defer h.revokeMu.Unlock()
	inc, err := h.payDB.GetIncomeByOrderNo(orderNo)
	if err != nil {
		return false, fmt.Errorf("load income: %w", err)
	}
	if inc.Status != "completed" {
		log.Printf("[PAY_REFUND_ALERT] order %s is %s before fulfillment; not fulfilled", orderNo, inc.Status)
		return false, nil
	}
	if inc.SubID != "" {
		if h.userStore == nil || inc.RenewalOf != "" {
			return true, nil // 续费记录在 aero.db 没有订单行，sub_id 已记即履约完成
		}
		if err := h.userStore.UpdateOrderStatus(orderNo, "completed"); err != nil {
			return false, fmt.Errorf("mark order completed: %w", err)
		}
		return true, nil
	}
	if err := h.fulfillSubscription(inc); err != nil {
		if errors.Is(err, errOrderNeedsReview) {
			h.markOrderNeedsReview(inc, err)
		}
		return false, err
	}
	return true, nil
}

// revokeMaxAttempts 是单个订单吊销的失败次数上限：超过后置 gave_up 并告警，转人工处理，不再自动重试。
const revokeMaxAttempts = 100

// finishRevocation 执行（或续做）订单的吊销待办。webhook 与对账循环都走这里；
// revokeMu 串行化并在锁内重读状态，保证同一订单的订阅到期只回收一次。
func (h *PayWebhookHandler) finishRevocation(orderNo string) error {
	h.revokeMu.Lock()
	defer h.revokeMu.Unlock()

	state, _, err := h.payDB.GetRevokeState(orderNo)
	if err != nil {
		log.Printf("[PAY_REFUND_ALERT] load revoke state for %s: %v", orderNo, err)
		return err
	}
	if state != revokePending {
		return nil
	}
	income, err := h.payDB.GetIncomeByOrderNo(orderNo)
	if err == nil {
		err = h.revokeSubscription(income)
	}
	if err == nil {
		if err = h.payDB.SetRevokeState(orderNo, revokeDone); err == nil {
			return nil
		}
	}
	log.Printf("[PAY_REFUND_ALERT] revoke subscription for refunded order %s failed (will retry): %v", orderNo, err)
	n, aerr := h.payDB.AddRevokeAttempt(orderNo)
	if aerr != nil {
		log.Printf("[PAY_REFUND_ALERT] record revoke attempt for %s: %v", orderNo, aerr)
	} else if n >= revokeMaxAttempts {
		if serr := h.payDB.SetRevokeState(orderNo, revokeGaveUp); serr != nil {
			log.Printf("[PAY_REFUND_ALERT] mark revoke gave_up for %s: %v", orderNo, serr)
		}
		log.Printf("[PAY_REFUND_ALERT] order %s: revoke failed %d times, automatic retry stopped; manual action required", orderNo, n)
	}
	return err
}

// ReconcilePendingRevocations 补做退款后未完成的吊销（每轮最多 100 单），返回本轮完成数。
func (h *PayWebhookHandler) ReconcilePendingRevocations() (int, error) {
	if h.payDB == nil || h.userStore == nil {
		return 0, nil
	}
	pending, err := h.payDB.ListPendingRevocations(100)
	if err != nil {
		return 0, fmt.Errorf("list pending revocations: %w", err)
	}
	done := 0
	for _, orderNo := range pending {
		if err := h.finishRevocation(orderNo); err == nil {
			done++
		}
	}
	return done, nil
}

// orderCurrency 是本平台订单的唯一计价币种。
const orderCurrency = "USD"

// fulfillSubscription activates or renews the user's subscription; nodes pick the change up through the C4 feed.
// 成功后把订阅号记到 income.sub_id（退款只吊销该订阅），最后才把订单标为 completed。
func (h *PayWebhookHandler) fulfillSubscription(income *IncomeRecord) error {
	if h.userStore == nil {
		return nil
	}

	// 按下单时的套餐快照履约（续费取首单快照），不依赖套餐当前是否存在或被改过（审核 M3）；
	// 快照缺失或非法返回 errOrderNeedsReview（fulfillOrder 转人工）；读库失败如实返回（对账循环重试）。
	plan, err := orderPlanSnapshot(h.userStore, income)
	if err != nil {
		return err
	}
	durationMonths, planName, trafficBytes := plan.DurationMonths, plan.Name, plan.TrafficBytes

	u, err := h.userStore.GetUser(income.UserID)
	if err != nil || u == nil {
		return fmt.Errorf("load user %d: %v", income.UserID, err)
	}

	// 下单时选的节点：先固定到账户，再写到期与订阅，节点第一次拿到的就是对的。
	// 自动续费（RenewalOf）不带选择：沿用首单的选择会把之后换过的节点改回去。
	if income.RenewalOf == "" {
		order, err := h.userStore.GetOrderByOrderNo(income.OrderNo)
		if err != nil {
			return fmt.Errorf("load order %s: %w", income.OrderNo, err)
		}
		if err := h.vpsSvc.applyOrderNode(income.UserID, order); err != nil {
			return err
		}
	}

	now := time.Now()
	// 账户周期配额（ADR-0022）：按订单幂等地开始新周期；放在不可重放的续期写入之前，失败整单重试不会重复续期
	if err := h.usersSvc.ResetTrafficForOrder(income.UserID, income.OrderNo, plan, now); err != nil {
		return err
	}
	var targetSub *Subscription

	// Check if user has an existing subscription to renew
	// 读订阅或续期失败都如实返回（对账循环重试）：以前吞掉后会当成“没有可续期订阅”再新开一条，
	// 用户手里多出一条订阅，原订阅也没续上。
	subs, err := h.userStore.ListSubscriptions(income.UserID)
	if err != nil {
		return fmt.Errorf("list subscriptions: %w", err)
	}
	// 续费记录优先续首单开通的那条订阅（仍有效时）；否则与首单相同，续用户第一条有效订阅。
	var preferSub string
	if income.RenewalOf != "" {
		base, err := h.payDB.GetIncomeByOrderNo(income.RenewalOf)
		if err != nil {
			return fmt.Errorf("load base order %s: %w", income.RenewalOf, err)
		}
		preferSub = base.SubID
	}
	// 一账户一链接：有订阅记录就续那一条（过期的、退款停用的也续，旧链接继续可用）。
	renewTarget := renewableSubscription(subs, preferSub, u.SubSlug, now)
	// 续期与新开都按订单号幂等（M6）：同一订单已续期/开通过（例如上次履约在 SetIncomeSubID 前失败、
	// 对账循环重试）时不再续一次，直接沿用当初那条订阅；res.Kind 记着当初是新开还是续期。
	var res OrderFulfillment
	if renewTarget != nil {
		if res, err = h.userStore.RenewSubscriptionForOrder(income.OrderNo, renewTarget.SubID, durationMonths, income.AmountCents, planName, u.ExpireAt); err != nil {
			return fmt.Errorf("renew subscription %s: %w", renewTarget.SubID, err)
		}
		targetSub = res.Sub
	}

	if targetSub == nil {
		baseExp := laterOf(now, u.ExpireAt).AddDate(0, int(durationMonths), 0) // 账户还没用完的时间不能丢
		var createErr error
		// slug/sub_id 撞唯一约束时换 slug 重试，不再静默覆盖别人的订阅行
		for attempt := 0; attempt < 5; attempt++ {
			newSlug, err := GenerateUserSlug(u.Username)
			if err != nil {
				return err
			}
			subToken, err := GenerateUserToken()
			if err != nil {
				return err
			}
			seed, err := GenerateTicketSeed()
			if err != nil {
				return err
			}
			// 首条订阅用账户自己的链接与凭据（账户链接和订阅链接是同一个）；撞库时换新的重试
			if attempt == 0 && u.SubSlug != "" && u.SubToken != "" && u.SubTicketSeed != "" {
				newSlug, subToken, seed = u.SubSlug, u.SubToken, u.SubTicketSeed
			}
			newSub := &Subscription{
				SubID:         fmt.Sprintf("sub_%s", newSlug),
				UserID:        u.ID,
				UserUUID:      u.UUID,
				SubSlug:       newSlug,
				SubToken:      subToken,
				SubTicketSeed: seed,
				PlanName:      planName,
				AssignedNodes: u.AssignedNodes,
				LimitBytes:    trafficBytes,
				UsedBytes:     0,
				ExpireAt:      baseExp,
				SwitchStatus:  "on",
				Status:        true,
				CreatedAt:     now,
				UpdatedAt:     now,
			}
			if res, createErr = h.userStore.CreateSubscriptionForOrder(income.OrderNo, newSub); createErr == nil {
				targetSub = res.Sub
				break
			}
		}
		if targetSub == nil {
			return fmt.Errorf("create subscription: %w", createErr)
		}
	}
	// 本订单新开的订阅（含上次新开后、用户侧赋值失败的重试，此时上面走的是“已有标记”分支）：
	// 用户侧套餐、月数、价格、到期都是幂等赋值，每次都按这条订阅重做（R2）。
	// 流量上限不在这里写：由上面按订单幂等的 ResetTrafficForOrder 负责（续期写入之前，重试不二次清零）。
	// 续费起算点已含账户现有到期（notBefore），账户到期只延不缩
	if res.Kind == FulfillCreate {
		if err := h.userStore.UpdateUser(u.ID, UpdateUserParams{
			PlanName:   &planName,
			PlanMonths: &durationMonths,
			PriceCents: &income.AmountCents,
		}); err != nil {
			return fmt.Errorf("update user plan: %w", err)
		}
	} else if targetSub.ExpireAt.After(u.ExpireAt) {
		if err := h.userStore.UpdateUser(u.ID, UpdateUserParams{PlanName: &planName}); err != nil {
			return fmt.Errorf("update user plan: %w", err)
		}
	}
	if err := h.userStore.ExtendExpiry(u.ID, targetSub.ExpireAt); err != nil {
		return fmt.Errorf("update user expiry: %w", err)
	}

	if err := h.payDB.SetIncomeSubID(income.OrderNo, targetSub.SubID); err != nil {
		return fmt.Errorf("record income sub_id: %w", err)
	}
	if income.RenewalOf == "" { // 续费记录在 aero.db 没有订单行
		if err := h.userStore.UpdateOrderStatus(income.OrderNo, "completed"); err != nil {
			return fmt.Errorf("update order status: %w", err)
		}
	}

	return nil
}

// renewableSubscription 挑续费要续的订阅：首单开通的那条、账户链接那条、其余里到期最晚的；生效中的优先于失效的。
func renewableSubscription(subs []*Subscription, preferSub, accountSlug string, now time.Time) *Subscription {
	rank := func(s *Subscription) int {
		r := 0
		if s.Status && s.ExpireAt.After(now) {
			r += 4
		}
		if s.SubID == preferSub {
			r += 2
		}
		if accountSlug != "" && s.SubSlug == accountSlug {
			r++
		}
		return r
	}
	var best *Subscription
	for _, s := range subs {
		if best == nil || rank(s) > rank(best) || (rank(s) == rank(best) && s.ExpireAt.After(best.ExpireAt)) {
			best = s
		}
	}
	return best
}

// planFor 容忍 billing 未注入的场景。
func (h *PayWebhookHandler) planFor(planID uint64) (*BillingPlan, error) {
	if h.billing == nil {
		return nil, errPlanNotFound // 未注入 billing 视同套餐不存在，按默认时长处理
	}
	return h.billing.GetPlan(int32(planID))
}

// revokeSubscription 退款后只回收本订单对应的订阅（按套餐时长扣减到期时间，扣到过期即停用），
// 并把用户侧到期时间同步为其余有效订阅的最晚到期，使 ServePrivateSub 与边缘同步不再放行。
// 不再用整行覆盖写入，保留 plan_id、created_at 等列。
// 每一步都可重试：订阅到期的扣减与“本订单已扣”标记在 aero.db 同一事务里（RevokeSubscriptionForOrder），
// 之后的步骤失败重来时不会再扣一次。
func (h *PayWebhookHandler) revokeSubscription(income *IncomeRecord) error {
	if h.userStore == nil {
		return nil
	}
	now := time.Now()
	subs, err := h.userStore.ListSubscriptions(income.UserID)
	if err != nil {
		return fmt.Errorf("list subscriptions: %w", err)
	}

	var target *Subscription
	if income.SubID != "" {
		for _, s := range subs {
			if s.SubID == income.SubID {
				target = s
				break
			}
		}
	} else if income.RenewalOf == "" {
		// 老订单没记 sub_id：只有用户恰好一条有效订阅时才能确定是它。
		// （续费记录没记 sub_id 说明还没续期——履约与吊销由 revokeMu 串行——没有可扣回的时长，不能猜。）
		var active []*Subscription
		for _, s := range subs {
			if s.Status && s.ExpireAt.After(now) {
				active = append(active, s)
			}
		}
		if len(active) == 1 {
			target = active[0]
		}
	}

	if target == nil && income.RenewalOf != "" && income.SubID == "" {
		log.Printf("[PAY_REFUND_ALERT] renewal %s refunded before it was fulfilled; nothing to revoke", income.OrderNo)
	} else if target == nil {
		log.Printf("[PAY_REFUND_ALERT] order %s refunded but no matching subscription found (sub_id=%q); manual check needed", income.OrderNo, income.SubID)
	} else {
		// 读套餐失败如实返回（吊销待办会重试）：以前按 1 个月扣，季度/年度套餐退款后用户仍保留其余时长。
		// 扣回的月数与履约一致，按订单的套餐快照；没有快照（旧订单）时沿用按当前套餐、默认 1 个月的取法。
		months := int32(1)
		if snap, err := orderPlanSnapshot(h.userStore, income); err == nil {
			months = snap.DurationMonths
		} else if !errors.Is(err, errOrderNeedsReview) {
			return err
		} else {
			plan, err := h.planFor(income.PlanID)
			if err != nil && !errors.Is(err, errPlanNotFound) {
				return fmt.Errorf("load plan %d: %w", income.PlanID, err)
			}
			if plan != nil && plan.DurationMonths > 0 {
				months = plan.DurationMonths
			}
		}
		if _, err := h.userStore.RevokeSubscriptionForOrder(income.OrderNo, target.SubID, months, now); err != nil {
			return fmt.Errorf("revoke subscription %s: %w", target.SubID, err)
		}
		// 重新读取，用库中的最新到期计算用户侧到期
		if subs, err = h.userStore.ListSubscriptions(income.UserID); err != nil {
			return fmt.Errorf("reload subscriptions: %w", err)
		}
	}

	// 用户侧到期 = 其余仍有效订阅的最晚到期，没有则立即到期
	latest := now
	for _, s := range subs {
		if s.Status && s.SwitchStatus != "off" && s.ExpireAt.After(latest) {
			latest = s.ExpireAt
		}
	}
	if err := h.userStore.UpdateUser(income.UserID, UpdateUserParams{ExpireAt: &latest}); err != nil {
		return fmt.Errorf("sync user expiry: %w", err)
	}
	if income.RenewalOf == "" { // 续费记录在 aero.db 没有订单行
		if err := h.userStore.UpdateOrderStatus(income.OrderNo, "refunded"); err != nil {
			return fmt.Errorf("update order status: %w", err)
		}
	}

	return nil
}

// 对账每轮的上限：每页条数、每轮最多检查的入账记录数与耗时。超出部分由下一轮从游标处继续，
// 若干轮内覆盖全部 completed 入账记录（以前每轮只看最近 100 单，更早的已收款未开通订单永远不会被补齐）。
var (
	reconcilePageSize   = 200
	reconcileMaxPerRun  = 5000
	reconcileRunTimeout = 2 * time.Minute
)

// ReconcileUnfulfilledOrders 补齐“aeropay.db 已入账（completed）但未履约”的订单（webhook 处理中途崩溃、超时等）：
// 首单看 aero.db 订单是否已 completed；续费入账记录（aero.db 没有订单行）看是否已记 sub_id。
// 按 id 升序分页，从上一轮停下的游标继续，到表尾后回到开头；每轮受 reconcileMaxPerRun 与 reconcileRunTimeout 限制。
// 返回本轮补齐的订单数；读取入账记录失败时返回错误（游标停在已处理处，下轮续上）。
func (h *PayWebhookHandler) ReconcileUnfulfilledOrders() (int, error) {
	if h.payDB == nil || h.userStore == nil {
		return 0, nil
	}

	h.reconcileMu.Lock()
	defer h.reconcileMu.Unlock()

	deadline := time.Now().Add(reconcileRunTimeout)
	start := h.reconcileCursor
	cursor, wrapped := start, start == 0
	reconciled, scanned := 0, 0
	defer func() { h.reconcileCursor = cursor }()

	for scanned < reconcileMaxPerRun {
		if time.Now().After(deadline) {
			log.Printf("[RECONCILE] run stopped at time limit after %d records; continuing from id %d next run", scanned, cursor)
			return reconciled, nil
		}
		page, err := h.payDB.ListCompletedIncomeAfter(cursor, min(reconcilePageSize, reconcileMaxPerRun-scanned))
		if err != nil {
			return reconciled, fmt.Errorf("list completed income for reconcile: %w", err)
		}
		if len(page) == 0 {
			if wrapped {
				cursor = 0 // 整表已走完一遍：下一轮从头开始
				return reconciled, nil
			}
			cursor, wrapped = 0, true
			continue
		}
		for _, inc := range page {
			if wrapped && start > 0 && inc.ID > start {
				cursor = start // 回绕后追上本轮起点：本轮已覆盖全表
				return reconciled, nil
			}
			if h.reconcileOne(inc) {
				reconciled++
			}
			cursor = inc.ID
			scanned++
			if time.Now().After(deadline) {
				break
			}
		}
	}
	return reconciled, nil
}

// reconcileOne 检查一条 completed 入账记录，未履约则补履约；返回是否补齐。
func (h *PayWebhookHandler) reconcileOne(inc IncomeRecord) bool {
	if inc.RenewalOf != "" {
		if inc.SubID != "" {
			h.clearUnfulfilled(inc.OrderNo)
			return false
		}
	} else {
		ord, err := h.userStore.GetOrderByOrderNo(inc.OrderNo)
		if err != nil {
			// 订单读不到时跳过本单，但要留告警（以前静默跳过，已收款未开通的订单不会被发现）。
			log.Printf("[RECONCILE_ALERT] load order %s: %v", inc.OrderNo, err)
			return false
		}
		if ord.Status == "completed" {
			h.clearUnfulfilled(inc.OrderNo)
			return false
		}
		if ord.Status == orderStatusManualReview { // 转人工的订单不再自动重试（M3）
			// 没有清除入口：只报近期的，老单不能长期占着名额、每次重启重发
			if time.Since(ord.CreatedAt) <= reviewAlertWindow {
				h.noteUnfulfilled(inc.OrderNo, true)
			} else {
				h.clearUnfulfilled(inc.OrderNo)
			}
			return false
		}
	}
	log.Printf("[RECONCILE] Recovering unfulfilled order %s (user %d, plan %d, amount %d cents)",
		inc.OrderNo, inc.UserID, inc.PlanID, inc.AmountCents)
	fulfilled, err := h.fulfillOrder(inc.OrderNo)
	if err != nil {
		log.Printf("[RECONCILE_ALERT] fulfill order %s: %v", inc.OrderNo, err)
		h.noteUnfulfilled(inc.OrderNo, errors.Is(err, errOrderNeedsReview))
		return false
	}
	h.clearUnfulfilled(inc.OrderNo)
	return fulfilled
}

// noteUnfulfilled 记下对账时补开通没成功的订单，供告警用；manual 表示已转人工。
// 两类各自限量，转人工的旧单占满名额也不会挤掉新的失败单。
func (h *PayWebhookHandler) noteUnfulfilled(orderNo string, manual bool) {
	h.unfulfilledMu.Lock()
	defer h.unfulfilledMu.Unlock()
	if h.unfulfilled == nil {
		h.unfulfilled = map[string]bool{}
	}
	if _, ok := h.unfulfilled[orderNo]; !ok {
		same := 0
		for _, m := range h.unfulfilled {
			if m == manual {
				same++
			}
		}
		if same >= paymentAlertMax {
			return
		}
	}
	h.unfulfilled[orderNo] = manual
}

func (h *PayWebhookHandler) clearUnfulfilled(orderNo string) {
	h.unfulfilledMu.Lock()
	defer h.unfulfilledMu.Unlock()
	delete(h.unfulfilled, orderNo)
}

// unfulfilledOrder 是一笔已收款、没开通的订单。
type unfulfilledOrder struct {
	OrderNo string
	Manual  bool
}

// Unfulfilled 返回仍未开通的订单。对账之后它们可能已经由 webhook 开通或退款，这里按现状复核。
func (h *PayWebhookHandler) Unfulfilled() []unfulfilledOrder {
	h.unfulfilledMu.Lock()
	noted := maps.Clone(h.unfulfilled)
	h.unfulfilledMu.Unlock()
	var out []unfulfilledOrder
	for _, no := range slices.Sorted(maps.Keys(noted)) {
		if h.settled(no) {
			h.clearUnfulfilled(no)
			continue
		}
		out = append(out, unfulfilledOrder{OrderNo: no, Manual: noted[no]})
	}
	return out
}

// settled 报告订单是否已不需要开通（已退款、续费已履约或订单已完成）；读不到时按仍未开通。
func (h *PayWebhookHandler) settled(orderNo string) bool {
	if h.payDB == nil || h.userStore == nil {
		return false
	}
	inc, err := h.payDB.GetIncomeByOrderNo(orderNo)
	if err != nil || inc == nil {
		return false
	}
	if inc.Status != "completed" {
		return true
	}
	if inc.RenewalOf != "" {
		return inc.SubID != ""
	}
	ord, err := h.userStore.GetOrderByOrderNo(orderNo)
	return err == nil && ord.Status == "completed"
}

const (
	staleEventAge       = 6 * time.Hour // 登记后超过这么久仍是 received，视为滞留
	staleEventAlertMax  = 50            // 每轮最多检查的滞留事件数
	staleEventLogDetail = 10            // 每轮逐条打印的上限，其余只计数
)

// AlertStaleEvents 对长时间停留在 received 的支付事件告警（S2）：这类事件处理一直失败，
// 提供方重投耗尽后不会再来，不告警就无人知道。返回本轮发现的条数。
func (h *PayWebhookHandler) AlertStaleEvents(now time.Time) (int, error) {
	if h.payDB == nil {
		return 0, nil
	}
	events, err := h.payDB.ListStaleReceivedEvents(now.Add(-staleEventAge), staleEventAlertMax)
	if err != nil {
		return 0, fmt.Errorf("list stale payment events: %w", err)
	}
	for i, e := range events {
		if i >= staleEventLogDetail {
			break
		}
		log.Printf("[PAY_EVENT_ALERT] event %s/%s (%s, order %q) received at %s still unprocessed; manual review required",
			e.Channel, e.EventID, e.EventType, e.OrderNo, e.CreatedAt)
	}
	if len(events) > staleEventLogDetail {
		log.Printf("[PAY_EVENT_ALERT] %d more stale payment events not listed", len(events)-staleEventLogDetail)
	}
	return len(events), nil
}

// StartReconciliationLoop 启动后台对账协程（单个协程，ctx 结束即退出）：按 interval 补齐未履约订单，
// 重试退款后未完成的吊销（每轮有条数上限，单订单有失败次数上限），并对滞留的支付事件告警。
func (h *PayWebhookHandler) StartReconciliationLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	safeGo("pay-reconcile-loop", func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if n, err := h.ReconcileUnfulfilledOrders(); err != nil {
					log.Printf("[RECONCILE_ALERT] periodic reconciliation error: %v", err)
				} else if n > 0 {
					log.Printf("[RECONCILE] periodic loop successfully healed %d orders", n)
				}
				if n, err := h.ReconcilePendingRevocations(); err != nil {
					log.Printf("[PAY_REFUND_ALERT] periodic revocation retry error: %v", err)
				} else if n > 0 {
					log.Printf("[RECONCILE] periodic loop completed %d pending revocations", n)
				}
				if _, err := h.AlertStaleEvents(time.Now()); err != nil {
					log.Printf("[PAY_EVENT_ALERT] stale event check error: %v", err)
				}
			}
		}
	})
}

// ----------------------------------------------------------------------
// Sandbox / Mock Test Simulation Helpers（默认不注册，见 RegisterMockRoutes）
// ----------------------------------------------------------------------

// RegisterMockRoutes 注册沙盒收银台。生产默认不调用；由 cmd/sub 在 AERO_PAY_MOCK=1 时显式开启。
func (h *PayWebhookHandler) RegisterMockRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/payments/mock/checkout", h.HandleMockCheckoutPage)
	mux.HandleFunc("POST /api/v1/payments/mock/complete", h.HandleMockComplete)
}

func (h *PayWebhookHandler) HandleMockCheckoutPage(w http.ResponseWriter, r *http.Request) {
	orderNo := r.URL.Query().Get("order_no")
	amountStr := r.URL.Query().Get("amount")
	provider := r.URL.Query().Get("provider")
	amountCents, _ := strconv.ParseInt(amountStr, 10, 64)

	// 反射内容必须按上下文转义：HTML 文本用 html.EscapeString，脚本里用 JSON 字符串（Go 的编码器会转义 < > &）。
	jsOrder, _ := json.Marshal(orderNo)
	jsProvider, _ := json.Marshal(provider)

	page := fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>AERO 支付沙盒测试收银台</title>
<style>
body { font-family: sans-serif; background: #0b0f19; color: #f1f5f9; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
.card { background: #131b2e; border: 1px solid #1e293b; border-radius: 12px; padding: 32px; max-width: 480px; width: 100%%; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }
h2 { margin-top: 0; color: #38bdf8; }
.info { margin: 16px 0; font-size: 14px; line-height: 1.6; }
.btn { display: inline-block; width: 100%%; box-sizing: border-box; padding: 12px; margin-top: 12px; border-radius: 6px; font-weight: bold; cursor: pointer; text-align: center; text-decoration: none; border: none; }
.btn-pay { background: #22c55e; color: #fff; }
.btn-refund { background: #ef4444; color: #fff; }
.btn-back { background: #334155; color: #cbd5e1; }
input { width: 100%%; box-sizing: border-box; padding: 8px; margin-top: 8px; }
</style>
</head>
<body>
<div class="card">
  <h2>AERO 托管收银台 (测试沙盒模式)</h2>
  <div class="info">
    <p><b>当前通道:</b> %s (MoR 托管)</p>
    <p><b>测试订单:</b> <code>%s</code></p>
    <p><b>应付金额:</b> $%.2f USD</p>
    <p style="color:#94a3b8;font-size:12px;">沙盒仅限管理员：请粘贴管理员会话令牌后再触发回调履约测试。</p>
    <input id="tok" type="password" placeholder="管理员会话令牌" autocomplete="off">
  </div>
  <button class="btn btn-pay" onclick="simulate('pay')">模拟支付成功 (触发 Webhook)</button>
  <button class="btn btn-refund" onclick="simulate('refund')">模拟退款 (触发熔断测试)</button>
  <a class="btn btn-back" href="/">返回控制台</a>
</div>
<script>
var ORDER_NO = %s, PROVIDER = %s, AMOUNT = %d;
function simulate(action) {
  fetch('/api/v1/payments/mock/complete', {
    method: 'POST',
    headers: {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + document.getElementById('tok').value},
    body: JSON.stringify({order_no: ORDER_NO, provider: PROVIDER, amount_cents: AMOUNT, action: action})
  }).then(function (res) { return res.json(); }).then(function (data) {
    alert(data.message || '操作成功');
  }).catch(function (err) { alert('错误: ' + err); });
}
</script>
</body>
</html>`, html.EscapeString(provider), html.EscapeString(orderNo), float64(amountCents)/100.0, jsOrder, jsProvider, amountCents)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(page))
}

// HandleMockComplete 在沙盒里模拟支付/退款：必须是管理员，且金额与通道必须与订单一致，
// 之后走与真实 webhook 完全相同的状态机（dispatchEvent）。
func (h *PayWebhookHandler) HandleMockComplete(w http.ResponseWriter, r *http.Request) {
	if _, staff := ctxUser(r); !staff {
		writeJSON(w, http.StatusForbidden, errResp(1003, "admin privilege required"))
		return
	}
	var req struct {
		OrderNo     string `json:"order_no"`
		Provider    string `json:"provider"`
		AmountCents int64  `json:"amount_cents"`
		Action      string `json:"action"` // "pay" or "refund"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errResp(1002, "invalid json body: "+err.Error()))
		return
	}
	if req.Action != "pay" && req.Action != "refund" {
		writeJSON(w, http.StatusBadRequest, errResp(1002, "action must be pay or refund"))
		return
	}
	income, err := h.payDB.GetIncomeByOrderNo(req.OrderNo)
	if err != nil || income == nil {
		writeJSON(w, http.StatusBadRequest, errResp(1001, "order not found"))
		return
	}
	if req.Provider != income.PayChannel {
		writeJSON(w, http.StatusBadRequest, errResp(1002, "provider does not match order channel"))
		return
	}
	if req.AmountCents != income.AmountCents {
		writeJSON(w, http.StatusBadRequest, errResp(1002, fmt.Sprintf("amount mismatch: order is %d cents", income.AmountCents)))
		return
	}

	eventType := "payment.success"
	if req.Action == "refund" {
		eventType = "payment.refunded"
	}
	rb, err := randomBytes(8)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	event := &WebhookEvent{
		EventID:        "mock_evt_" + hex.EncodeToString(rb),
		Provider:       income.PayChannel,
		EventType:      eventType,
		OrderNo:        income.OrderNo,
		AmountCents:    income.AmountCents,
		Currency:       orderCurrency,
		ChannelTradeNo: "MOCK-TRD-" + hex.EncodeToString(rb[:4]),
		RawPayload:     "mock_payload",
	}
	code, body := h.dispatchEvent(event)
	writeJSON(w, code, body)
}

// ----------------------------------------------------------------------
// Admin Account Management Handlers (Under /api/v1/payment/accounts)
// ----------------------------------------------------------------------

func (h *PayWebhookHandler) ListAccounts(w http.ResponseWriter, r *http.Request) {
	configs, err := h.payDB.ListPayChannelConfigs()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}

	var maskedList []PayChannelConfig
	for _, c := range configs {
		maskedList = append(maskedList, c.Masked())
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"code": 0,
		"data": map[string]any{
			"accounts": maskedList,
			"results":  maskedList,
		},
	})
}

func (h *PayWebhookHandler) SaveAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Channel       string            `json:"channel"`
		DisplayName   string            `json:"display_name"`
		Icon          string            `json:"icon"`
		APIKey        string            `json:"api_key"`
		WebhookSecret string            `json:"webhook_secret"`
		StoreID       string            `json:"store_id"`
		PlanMapping   map[uint64]string `json:"plan_mapping"`
		IsTest        bool              `json:"is_test"`
		Priority      int               `json:"priority"`
		Enabled       bool              `json:"enabled"`
	}

	if err := decodeStrictJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errResp(1002, "invalid json body: "+err.Error()))
		return
	}

	req.Channel = strings.ToLower(strings.TrimSpace(req.Channel))
	if req.Channel != "creem" && req.Channel != "lemonsqueezy" {
		writeJSON(w, http.StatusBadRequest, errResp(1002, "unsupported channel: must be creem or lemonsqueezy"))
		return
	}

	existing, err := h.payDB.GetPayChannelConfig(req.Channel)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, "load account: "+err.Error()))
		return
	}

	// 密钥只以密文入库（留空或带 **** 时沿用已有密文）；没有 SecretBox 或加密失败一律拒绝，绝不明文落库。
	sealSecret := func(plain, existingEnc string) (string, error) {
		if strings.Contains(plain, "****") || plain == "" {
			return existingEnc, nil
		}
		if h.box == nil {
			return "", errors.New("secret box not configured")
		}
		return h.box.Encrypt(plain)
	}
	existingAPIKey, existingWebhook := "", ""
	if existing != nil {
		existingAPIKey, existingWebhook = existing.APIKey, existing.WebhookSecret
	}
	apiKeyEnc, err := sealSecret(req.APIKey, existingAPIKey)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1500, "cannot encrypt api key: "+err.Error()))
		return
	}
	webhookSecretEnc, err := sealSecret(req.WebhookSecret, existingWebhook)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1500, "cannot encrypt webhook secret: "+err.Error()))
		return
	}

	if req.DisplayName == "" && existing != nil {
		req.DisplayName = existing.DisplayName
	}
	if req.Icon == "" && existing != nil {
		req.Icon = existing.Icon
	}
	if req.StoreID == "" && existing != nil {
		req.StoreID = existing.StoreID
	}

	cfg := &PayChannelConfig{
		Channel:       req.Channel,
		DisplayName:   req.DisplayName,
		Icon:          req.Icon,
		APIKey:        apiKeyEnc,
		WebhookSecret: webhookSecretEnc,
		StoreID:       req.StoreID,
		PlanMapping:   req.PlanMapping,
		IsTest:        req.IsTest,
		Priority:      req.Priority,
		Enabled:       req.Enabled,
		UpdatedAt:     time.Now(),
	}

	if err := cfg.ValidateAndNormalize(); err != nil {
		writeJSON(w, http.StatusBadRequest, errResp(1002, "invalid channel config: "+err.Error()))
		return
	}

	if err := h.payDB.SavePayChannelConfig(cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, "save account: "+err.Error()))
		return
	}

	// 重新加载内存中的网关；失败时配置已落库但未生效，如实报错（以前吞掉后报“保存成功”，回调仍用旧密钥验签）。
	if err := h.registry.Reload(); err != nil {
		log.Printf("[PAY_CONFIG_ALERT] reload gateways after saving %s: %v", req.Channel, err)
		writeJSON(w, http.StatusInternalServerError, errResp(1006, "account saved but gateway reload failed: "+err.Error()))
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"code":    0,
		"message": "支付账户与通道配置保存成功",
		"data":    cfg.Masked(),
	})
}

func (h *PayWebhookHandler) UpdateAccount(w http.ResponseWriter, r *http.Request) {
	h.SaveAccount(w, r)
}
