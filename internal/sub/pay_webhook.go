// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// AERO Webhook Processing Engine & Account Management Handler
package sub

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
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
}

// NewPayWebhookHandler constructs a new PayWebhookHandler.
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

	if event.OrderNo == "" {
		return okResp("event ignored: no order_no")
	}
	income, err := h.payDB.GetIncomeByOrderNo(event.OrderNo)
	if errors.Is(err, sql.ErrNoRows) {
		return okResp("order not found locally")
	}
	if err != nil || income == nil {
		return fail("load income failed", err)
	}
	if income.PayChannel != "" && income.PayChannel != event.Provider {
		log.Printf("[PAY_EVENT_ALERT] channel mismatch: order %s is %s but event from %s", income.OrderNo, income.PayChannel, event.Provider)
		return http.StatusBadRequest, errResp(1002, "channel mismatch"), true
	}

	switch event.EventType {
	case "payment.success":
		return h.handlePaymentSuccess(event, income)
	case "payment.refunded":
		return h.handlePaymentRefunded(event, income)
	}
	return okResp("event acknowledged")
}

func (h *PayWebhookHandler) handlePaymentSuccess(event *WebhookEvent, income *IncomeRecord) (int, map[string]any, bool) {
	switch income.Status {
	case "pending":
	case "completed":
		return http.StatusOK, map[string]any{"code": 0, "message": "order already completed"}, true
	default:
		// refunded / fraud_alert 等终态：成功事件不得让订单“复活”重新开通。
		log.Printf("[PAY_EVENT_ALERT] success event %s ignored: order %s is %s", event.EventID, income.OrderNo, income.Status)
		return http.StatusOK, map[string]any{"code": 0, "message": "order is " + income.Status + "; success event ignored"}, true
	}

	if event.Currency != "" && !strings.EqualFold(event.Currency, orderCurrency) {
		log.Printf("[PAY_EVENT_ALERT] currency mismatch on order %s: expected %s, got %s", income.OrderNo, orderCurrency, event.Currency)
		return http.StatusBadRequest, errResp(1002, fmt.Sprintf("currency mismatch: expected %s, got %s", orderCurrency, event.Currency)), true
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
	won, err := h.payDB.CompleteIncome(event.OrderNo, event.ChannelTradeNo, time.Now())
	if err != nil {
		log.Printf("[PAY_EVENT_ALERT] complete income %s: %v", event.OrderNo, err)
		return http.StatusInternalServerError, errResp(1006, "complete income failed"), false
	}
	if !won {
		return http.StatusOK, map[string]any{"code": 0, "message": "order already completed"}, true
	}
	if err := h.fulfillSubscription(income); err != nil {
		// 入账已提交；履约失败由对账循环补齐，同时返回 5xx 让 provider 重投。
		log.Printf("[PAY_EVENT_ALERT] fulfill order %s failed (reconcile will retry): %v", income.OrderNo, err)
		return http.StatusInternalServerError, errResp(1006, "fulfill failed, will be reconciled"), false
	}
	return http.StatusOK, map[string]any{"code": 0, "message": "payment fulfilled successfully"}, true
}

func (h *PayWebhookHandler) handlePaymentRefunded(event *WebhookEvent, income *IncomeRecord) (int, map[string]any, bool) {
	switch income.Status {
	case "completed":
	case "refunded":
		return http.StatusOK, map[string]any{"code": 0, "message": "order already refunded"}, true
	default:
		log.Printf("[PAY_EVENT_ALERT] refund event %s ignored: order %s is %s", event.EventID, income.OrderNo, income.Status)
		return http.StatusOK, map[string]any{"code": 0, "message": "refund ignored: order is " + income.Status}, true
	}

	// 退款金额与订单金额不符（部分退款/未给金额）：只记 OUT 账，不吊销订阅，返回可识别结果。
	if event.AmountCents != income.AmountCents {
		if event.AmountCents > 0 {
			if err := h.payDB.RecordPartialRefund(income, event.AmountCents, event.EventID); err != nil {
				log.Printf("[PAY_EVENT_ALERT] record partial refund %s: %v", income.OrderNo, err)
				return http.StatusInternalServerError, errResp(1006, "record partial refund failed"), false
			}
		}
		log.Printf("[PAY_EVENT_ALERT] partial/unknown refund on order %s: refund %d vs order %d; subscription kept", income.OrderNo, event.AmountCents, income.AmountCents)
		return http.StatusOK, map[string]any{"code": 0, "result": "partial_refund_recorded",
			"message": "refund amount differs from order amount; ledger recorded, subscription kept"}, true
	}

	won, err := h.payDB.RefundIncome(event.OrderNo, event.ChannelTradeNo)
	if err != nil {
		log.Printf("[PAY_EVENT_ALERT] refund income %s: %v", event.OrderNo, err)
		return http.StatusInternalServerError, errResp(1006, "refund income failed"), false
	}
	if !won {
		return http.StatusOK, map[string]any{"code": 0, "message": "order already refunded"}, true
	}
	if err := h.revokeSubscription(income); err != nil {
		log.Printf("[PAY_EVENT_ALERT] revoke subscription for %s failed: %v", income.OrderNo, err)
		return http.StatusInternalServerError, errResp(1006, "revoke failed"), false
	}
	return http.StatusOK, map[string]any{"code": 0, "message": "refund processed and subscription revoked"}, true
}

// orderCurrency 是本平台订单的唯一计价币种。
const orderCurrency = "USD"

// fulfillSubscription activates or renews the user's subscription and syncs to edge VPS.
// 成功后把订阅号记到 income.sub_id（退款只吊销该订阅），最后才把订单标为 completed。
func (h *PayWebhookHandler) fulfillSubscription(income *IncomeRecord) error {
	if h.userStore == nil {
		return nil
	}

	plan, _ := h.planFor(income.PlanID)
	durationMonths := int32(1)
	planName := income.PlanName
	var trafficBytes int64 = 100 * 1024 * 1024 * 1024
	if plan != nil {
		durationMonths = plan.DurationMonths
		planName = plan.Name
		if plan.TrafficBytes > 0 {
			trafficBytes = plan.TrafficBytes
		}
	}

	u, err := h.userStore.GetUser(income.UserID)
	if err != nil || u == nil {
		return fmt.Errorf("load user %d: %v", income.UserID, err)
	}

	now := time.Now()
	var targetSub *Subscription

	// Check if user has an existing subscription to renew
	subs, _ := h.userStore.ListSubscriptions(income.UserID)
	for _, s := range subs {
		if s.Status && s.ExpireAt.After(now) {
			if renewed, err := h.userStore.RenewSubscription(s.SubID, durationMonths, income.AmountCents, planName); err == nil {
				targetSub = renewed
				break
			}
		}
	}

	if targetSub == nil {
		baseExp := now.AddDate(0, int(durationMonths), 0)
		var createErr error
		// slug/sub_id 撞唯一约束时换 slug 重试，不再静默覆盖别人的订阅行
		for attempt := 0; attempt < 5; attempt++ {
			newSlug := GenerateUserSlug(u.Username)
			seedRaw := make([]byte, 24)
			_, _ = rand.Read(seedRaw)
			tokRaw := make([]byte, 16)
			_, _ = rand.Read(tokRaw)
			newSub := &Subscription{
				SubID:         fmt.Sprintf("sub_%s", newSlug),
				UserID:        u.ID,
				UserUUID:      u.UUID,
				SubSlug:       newSlug,
				SubToken:      hex.EncodeToString(tokRaw),
				SubTicketSeed: "sec_" + hex.EncodeToString(seedRaw),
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
			if createErr = h.userStore.CreateSubscription(newSub); createErr == nil {
				targetSub = newSub
				break
			}
		}
		if targetSub == nil {
			return fmt.Errorf("create subscription: %w", createErr)
		}
		if err := h.userStore.UpdateUser(u.ID, UpdateUserParams{
			PlanName:   &planName,
			PlanMonths: &durationMonths,
			PriceCents: &income.AmountCents,
			ExpireAt:   &baseExp,
		}); err != nil {
			return fmt.Errorf("update user plan: %w", err)
		}
		if err := h.userStore.UpdateTraffic(u.ID, -1, trafficBytes); err != nil {
			return fmt.Errorf("update traffic: %w", err)
		}
	} else if targetSub.ExpireAt.After(u.ExpireAt) {
		// 续期路径同样要把用户侧到期时间推后，ServePrivateSub/边缘同步才认
		exp := targetSub.ExpireAt
		if err := h.userStore.UpdateUser(u.ID, UpdateUserParams{PlanName: &planName, ExpireAt: &exp}); err != nil {
			return fmt.Errorf("update user expiry: %w", err)
		}
	}

	if err := h.payDB.SetIncomeSubID(income.OrderNo, targetSub.SubID); err != nil {
		return fmt.Errorf("record income sub_id: %w", err)
	}
	if err := h.userStore.UpdateOrderStatus(income.OrderNo, "completed"); err != nil {
		return fmt.Errorf("update order status: %w", err)
	}

	h.syncUserToEdges("webhook-vps-sync-fulfill", "VPS_SYNC_ALERT", targetSub.UserID, targetSub.AssignedNodes)
	return nil
}

// planFor 容忍 billing 未注入的场景。
func (h *PayWebhookHandler) planFor(planID uint64) (*BillingPlan, error) {
	if h.billing == nil {
		return nil, errors.New("billing service unavailable")
	}
	return h.billing.GetPlan(int32(planID))
}

// syncUserToEdges 异步把用户推送到匹配的边缘节点（assigned 为空表示全部已安装节点）。
func (h *PayWebhookHandler) syncUserToEdges(name, alertTag string, userID uint64, assigned []string) {
	if h.vpsSvc == nil || h.userStore == nil {
		return
	}
	safeGo(name, func() {
		usr, err := h.userStore.GetUser(userID)
		if err != nil || usr == nil {
			log.Printf("[%s] cannot load user %d: %v", alertTag, userID, err)
			return
		}
		if h.vpsSvc.eps == nil {
			return
		}
		for _, ep := range h.vpsSvc.eps.List() {
			if !ep.Installed || ep.Host == "" {
				continue
			}
			matched := len(assigned) == 0
			for _, nodeName := range assigned {
				if ep.Name == nodeName || ep.Host == nodeName {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			var syncErr error
			for attempt := 0; attempt < 3; attempt++ {
				if syncErr = h.vpsSvc.SyncUsersToEdge(ep.VPSID, []*User{usr}); syncErr == nil {
					break
				}
				time.Sleep(time.Duration(1<<attempt) * 200 * time.Millisecond)
			}
			if syncErr != nil {
				log.Printf("[%s] Failed to sync user %s to edge VPS %s (%s) after 3 attempts: %v",
					alertTag, usr.Username, ep.Name, ep.Host, syncErr)
			}
		}
	})
}

// revokeSubscription 退款后只回收本订单对应的订阅（按套餐时长扣减到期时间，扣到过期即停用），
// 并把用户侧到期时间同步为其余有效订阅的最晚到期，使 ServePrivateSub 与边缘同步不再放行。
// 不再用整行覆盖写入，保留 plan_id、created_at 等列。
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
	} else {
		// 老订单没记 sub_id：只有用户恰好一条有效订阅时才能确定是它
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

	if target == nil {
		log.Printf("[PAY_REFUND_ALERT] order %s refunded but no matching subscription found (sub_id=%q); manual check needed", income.OrderNo, income.SubID)
	} else {
		months := int32(1)
		if plan, _ := h.planFor(income.PlanID); plan != nil && plan.DurationMonths > 0 {
			months = plan.DurationMonths
		}
		newExp := target.ExpireAt.AddDate(0, -int(months), 0)
		active := newExp.After(now)
		if !active {
			newExp = now
		}
		if err := h.userStore.UpdateSubscriptionExpiry(target.SubID, active, newExp); err != nil {
			return fmt.Errorf("update subscription %s: %w", target.SubID, err)
		}
		target.Status, target.ExpireAt = active, newExp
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
	if err := h.userStore.UpdateOrderStatus(income.OrderNo, "refunded"); err != nil {
		return fmt.Errorf("update order status: %w", err)
	}

	h.syncUserToEdges("webhook-vps-sync-revoke", "VPS_REVOKE_ALERT", income.UserID, nil)
	return nil
}

// ReconcileUnfulfilledOrders inspects recent completed income in aeropay.db
// against aero.db orders. If an income record is completed in aeropay.db but the
// corresponding order in aero.db is still pending or unfulfilled (e.g. due to crash
// or network timeout during webhook handling), it automatically fulfills the order
// and subscription, healing cross-database state without data loss.
func (h *PayWebhookHandler) ReconcileUnfulfilledOrders() (int, error) {
	if h.payDB == nil || h.userStore == nil {
		return 0, nil
	}

	h.reconcileMu.Lock()
	defer h.reconcileMu.Unlock()

	recent, err := h.payDB.ListRecentCompletedIncome(100)
	if err != nil {
		return 0, fmt.Errorf("list completed income for reconcile: %w", err)
	}

	reconciled := 0
	for _, inc := range recent {
		ord, err := h.userStore.GetOrderByOrderNo(inc.OrderNo)
		if err != nil {
			// Order might not exist or failed to query
			continue
		}
		if ord.Status != "completed" {
			log.Printf("[RECONCILE] Recovering unfulfilled order %s (user %d, plan %d, amount %d cents)",
				inc.OrderNo, inc.UserID, inc.PlanID, inc.AmountCents)
			if inc.SubID != "" {
				// 订阅已开通/续期并记了 sub_id，只差订单状态：补标即可，避免重复续期
				if err := h.userStore.UpdateOrderStatus(inc.OrderNo, "completed"); err != nil {
					log.Printf("[RECONCILE_ALERT] mark order %s completed: %v", inc.OrderNo, err)
					continue
				}
				reconciled++
				continue
			}
			incomeCopy := inc
			if err := h.fulfillSubscription(&incomeCopy); err != nil {
				log.Printf("[RECONCILE_ALERT] fulfill order %s: %v", inc.OrderNo, err)
				continue
			}
			reconciled++
		}
	}
	return reconciled, nil
}

// StartReconciliationLoop begins a background periodic reconciliation routine.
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
	var rb [8]byte
	_, _ = rand.Read(rb[:])
	event := &WebhookEvent{
		EventID:        "mock_evt_" + hex.EncodeToString(rb[:]),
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

	existing, _ := h.payDB.GetPayChannelConfig(req.Channel)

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

	// Reload active gateway memory
	_ = h.registry.Reload()

	writeJSON(w, http.StatusOK, map[string]any{
		"code":    0,
		"message": "支付账户与通道配置保存成功",
		"data":    cfg.Masked(),
	})
}

func (h *PayWebhookHandler) UpdateAccount(w http.ResponseWriter, r *http.Request) {
	h.SaveAccount(w, r)
}
