// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// AERO Pure Go Creem Payment Gateway Driver (Zero External Dependencies)
package sub

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// CreemGateway implements PaymentGateway for Creem.io via pure Go net/http.
type CreemGateway struct {
	apiKey        string
	webhookSecret string
	isTest        bool
	baseURL       string
	httpClient    *http.Client
	planMapping   map[uint64]string
}

// NewCreemGateway creates a new CreemGateway instance.
func NewCreemGateway(apiKey, webhookSecret string, isTest bool, planMapping map[uint64]string) *CreemGateway {
	baseURL := "https://api.creem.io/v1"
	if isTest {
		baseURL = "https://test-api.creem.io/v1"
	}
	if planMapping == nil {
		planMapping = make(map[uint64]string)
	}
	return &CreemGateway{
		apiKey:        apiKey,
		webhookSecret: webhookSecret,
		isTest:        isTest,
		baseURL:       baseURL,
		httpClient:    &http.Client{Timeout: gatewayHTTPTimeout},
		planMapping:   planMapping,
	}
}

func (g *CreemGateway) ProviderName() string {
	return "creem"
}

// CreateCheckout creates a checkout session using Creem REST API.
func (g *CreemGateway) CreateCheckout(ctx context.Context, req CheckoutSessionReq) (*CheckoutSessionResp, error) {
	if err := req.ValidateAndNormalize(); err != nil {
		return nil, fmt.Errorf("creem checkout invalid request: %w", err)
	}
	productID := g.planMapping[req.PlanID]
	if productID == "" {
		productID = fmt.Sprintf("prod_plan_%d", req.PlanID)
	}

	// If no API key configured yet (e.g. merchant account in application phase), provide sandbox mock checkout
	if g.apiKey == "" {
		mockURL := fmt.Sprintf("/api/v1/payments/mock/checkout?provider=creem&order_no=%s&amount=%d&plan_id=%d",
			req.OrderNo, req.AmountCents, req.PlanID)
		return &CheckoutSessionResp{
			CheckoutURL: mockURL,
			ExternalID:  "ch_sandbox_" + req.OrderNo,
		}, nil
	}

	bodyMap := map[string]any{
		"product_id":  productID,
		"request_id":  req.OrderNo,
		"success_url": req.SuccessURL,
		"metadata": map[string]string{
			"order_no": req.OrderNo,
			"user_id":  strconv.FormatUint(req.UserID, 10),
			"plan_id":  strconv.FormatUint(req.PlanID, 10),
		},
	}
	if req.UserEmail != "" {
		bodyMap["customer"] = map[string]string{
			"email": req.UserEmail,
		}
	}

	payload, err := json.Marshal(bodyMap)
	if err != nil {
		return nil, fmt.Errorf("marshal creem checkout request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, g.baseURL+"/checkouts", bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("create creem http request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-api-key", g.apiKey)

	resp, err := g.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("execute creem checkout request: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read creem checkout response: %w", err)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("creem checkout api returned %d: %s", resp.StatusCode, string(respBytes))
	}

	var result struct {
		ID          string `json:"id"`
		CheckoutURL string `json:"checkout_url"`
		Status      string `json:"status"`
	}
	if err := json.Unmarshal(respBytes, &result); err != nil {
		return nil, fmt.Errorf("unmarshal creem checkout response: %w", err)
	}
	if result.CheckoutURL == "" {
		return nil, fmt.Errorf("creem checkout response missing checkout_url")
	}

	return &CheckoutSessionResp{
		CheckoutURL: result.CheckoutURL,
		ExternalID:  result.ID,
	}, nil
}

// VerifyAndParseWebhook verifies the HMAC-SHA256 signature and parses a Creem webhook payload.
// 字段以 creem-sdk 的 openapi.json 为准：事件 {id, eventType, created_at, object}；
// refund.created 的 object 是 RefundEntity（refund_amount 为本次单笔退款额，refund_currency，
// checkout/order/subscription 可能是 ID 字符串或展开对象）；checkout.completed 的 object 是 CheckoutEntity。
func (g *CreemGateway) VerifyAndParseWebhook(r *http.Request) (*WebhookEvent, error) {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // 1MB limit
	if err != nil {
		return nil, fmt.Errorf("read creem webhook body: %w", err)
	}

	// 密钥为空 fail-closed：未配置密钥的通道不接受任何回调（否则任何人都能伪造支付成功）。
	if g.webhookSecret == "" {
		return nil, ErrWebhookSecretMissing
	}
	// 与 creem-sdk verifyWebhookSignature（packages/sdk/src/webhooks.ts:208-220）一致：
	// 三个 standard-webhooks 头齐全时按新格式校验（失败即拒绝，不回落旧格式）；否则按旧的 creem-signature 校验。
	webhookID := r.Header.Get("webhook-id")
	stdTS, stdSig := r.Header.Get("webhook-timestamp"), r.Header.Get("webhook-signature")
	if webhookID != "" && stdTS != "" && stdSig != "" {
		if err := verifyCreemStandardSignature(g.webhookSecret, webhookID, stdTS, stdSig, rawBody, time.Now()); err != nil {
			return nil, err
		}
	} else {
		webhookID = ""
		if err := verifyCreemLegacySignature(g.webhookSecret, r.Header, rawBody); err != nil {
			return nil, err
		}
	}

	var creemEvent struct {
		ID        string          `json:"id"`
		EventID   string          `json:"event_id"`
		EventType string          `json:"eventType"`
		EventName string          `json:"event_name"`
		Type      string          `json:"type"`
		CreatedAt int64           `json:"created_at"`
		Data      json.RawMessage `json:"data"`
		Object    json.RawMessage `json:"object"`
	}

	if err := json.Unmarshal(rawBody, &creemEvent); err != nil {
		return nil, fmt.Errorf("unmarshal creem event: %w", err)
	}

	// 事件号优先用载荷里的事件 id（已签名，且新旧两种签名格式下相同）；载荷没有时才用 webhook-id。
	// 若改用 webhook-id 作主键，同一事件分别以新旧格式投递会得到两个事件号，单笔语义的退款会被记两次。
	eventID := firstNonEmpty(creemEvent.ID, creemEvent.EventID, webhookID)

	eventType := creemEvent.EventType
	if eventType == "" {
		eventType = creemEvent.EventName
	}
	if eventType == "" {
		eventType = creemEvent.Type
	}

	dataRaw := creemEvent.Data
	if len(dataRaw) == 0 {
		dataRaw = creemEvent.Object
	}

	var inner struct {
		ID             string `json:"id"`
		RequestID      string `json:"request_id"`
		RequestId      string `json:"requestId"`
		Status         string `json:"status"`
		Amount         int64  `json:"amount"`
		Currency       string `json:"currency"`
		RefundAmount   int64  `json:"refund_amount"`
		RefundCurrency string `json:"refund_currency"`
		// 以下字段在 openapi 中是“ID 字符串或展开对象”，先留原文，再按对象解码。
		Order           json.RawMessage `json:"order"`
		Checkout        json.RawMessage `json:"checkout"`
		Subscription    json.RawMessage `json:"subscription"`
		LastTransaction json.RawMessage `json:"last_transaction"`
		// 退款/争议对象的 transaction（被退的那笔交易），订阅对象的 last_transaction_id（本期交易号）。
		Transaction       json.RawMessage `json:"transaction"`
		LastTransactionID string          `json:"last_transaction_id"`
		// 旧格式：退款信息嵌在 refund 子对象里。
		Refund *struct {
			ID             string `json:"id"`
			RefundAmount   int64  `json:"refund_amount"`
			Amount         int64  `json:"amount"`
			RefundCurrency string `json:"refund_currency"`
			Currency       string `json:"currency"`
		} `json:"refund"`
		CustomFields map[string]any `json:"customFields"`
		Metadata     map[string]any `json:"metadata"`
		CustomData   map[string]any `json:"custom_data"`
	}
	// 载荷已验签，解码失败说明格式与预期不符：如实返回错误，不再吞掉后按零值继续（零金额会被误判为欺诈或漏记退款）。
	if len(dataRaw) > 0 {
		if err := json.Unmarshal(dataRaw, &inner); err != nil {
			return nil, fmt.Errorf("unmarshal creem event object: %w", err)
		}
	}

	type creemOrder struct {
		ID          string          `json:"id"`
		Amount      int64           `json:"amount"`
		Currency    string          `json:"currency"`
		Status      string          `json:"status"`
		Transaction json.RawMessage `json:"transaction"` // 首笔交易号（webhook-types entities.ts OrderEntity.transaction）
	}
	type creemCheckout struct {
		ID        string         `json:"id"`
		RequestID string         `json:"request_id"`
		Metadata  map[string]any `json:"metadata"`
	}
	type creemSubscription struct {
		ID       string         `json:"id"`
		Metadata map[string]any `json:"metadata"`
	}
	var order creemOrder
	var checkout creemCheckout
	var subscription creemSubscription
	var lastTx, refundTx creemTransaction
	hasOrder, err := decodeExpandedObject(inner.Order, &order)
	if err != nil {
		return nil, fmt.Errorf("unmarshal creem order: %w", err)
	}
	hasCheckout, err := decodeExpandedObject(inner.Checkout, &checkout)
	if err != nil {
		return nil, fmt.Errorf("unmarshal creem checkout: %w", err)
	}
	// 收银台会话 ID：展开对象取其 id，ID 字符串直接用；checkout.completed 的 object 本身就是收银台。
	var checkoutRef string
	if hasCheckout {
		checkoutRef = checkout.ID
	} else if len(inner.Checkout) > 0 {
		if err := json.Unmarshal(inner.Checkout, &checkoutRef); err != nil {
			checkoutRef = "" // null 或其他非字符串：没有可用的收银台 ID
		}
	}
	if checkoutRef == "" && eventType == "checkout.completed" {
		checkoutRef = inner.ID
	}
	if _, err := decodeExpandedObject(inner.Subscription, &subscription); err != nil {
		return nil, fmt.Errorf("unmarshal creem subscription: %w", err)
	}
	subscriptionID, err := expandedID(inner.Subscription)
	if err != nil {
		return nil, fmt.Errorf("unmarshal creem subscription id: %w", err)
	}
	if strings.HasPrefix(eventType, "subscription.") {
		subscriptionID = inner.ID // subscription.* 的 object 本身就是订阅
	}
	hasLastTx, err := decodeExpandedObject(inner.LastTransaction, &lastTx)
	if err != nil {
		return nil, fmt.Errorf("unmarshal creem last_transaction: %w", err)
	}
	// 官方 subscription.paid 样例（creem-sdk docs/code/webhooks.mdx:418-470）只有 last_transaction_id、没有展开的
	// last_transaction（openapi 中它也不是必填）：此时在锁外按交易号查询 Creem API（10 秒超时）取金额、状态与所属订单。
	// 取不到返回 ErrGatewayUpstream（回调 503，提供方重投），不能当成“无金额”静默处理。
	if lastTxID := inner.LastTransactionID; eventType == "subscription.paid" && !hasLastTx && lastTxID != "" {
		tx, err := g.fetchTransaction(r.Context(), lastTxID)
		if err != nil {
			return nil, fmt.Errorf("%w: creem transaction %s: %v", ErrGatewayUpstream, lastTxID, err)
		}
		lastTx, hasLastTx = *tx, true
	}
	hasRefundTx, err := decodeExpandedObject(inner.Transaction, &refundTx)
	if err != nil {
		return nil, fmt.Errorf("unmarshal creem transaction: %w", err)
	}
	orderTxID, err := expandedID(order.Transaction)
	if err != nil {
		return nil, fmt.Errorf("unmarshal creem order transaction: %w", err)
	}
	refundTxID, err := expandedID(inner.Transaction)
	if err != nil {
		return nil, fmt.Errorf("unmarshal creem transaction: %w", err)
	}
	lastTxOrder, err := expandedID(lastTx.Order)
	if err != nil {
		return nil, fmt.Errorf("unmarshal creem last_transaction order: %w", err)
	}
	refundTxOrder, err := expandedID(refundTx.Order)
	if err != nil {
		return nil, fmt.Errorf("unmarshal creem transaction order: %w", err)
	}

	// 本地订单号：下单时以 request_id 与 metadata.order_no 两处传出。退款/争议对象本身不带它们，
	// 要从展开的 checkout（request_id、metadata）或 subscription.metadata 里取。
	orderNo := firstNonEmpty(inner.RequestID, inner.RequestId,
		mapString(inner.CustomFields, "order_no"), mapString(inner.Metadata, "order_no"),
		mapString(inner.CustomData, "order_no"),
		checkout.RequestID, mapString(checkout.Metadata, "order_no"),
		mapString(subscription.Metadata, "order_no"))

	var amountCents int64
	var currency, tradeNo string
	// 每期扣款的唯一号是 Creem 的 transaction id（webhook-types entities.ts TransactionEntity）：
	// checkout.completed 取订单的首笔交易（首期）；subscription.paid 取本期交易（SDK 文档注明它“包括首期与续费”，
	// 性质留空，由入账逻辑按首单是否已认领该交易判断）；退款/争议取被退的那笔交易。
	// 提供方订单号（M2）：checkout.completed 取 order.id（首单完成时落库）；subscription.paid / 退款取该期交易的 order，
	// 与首单的提供方订单号相同才是首期（退款样例 webhooks.mdx:790-801 中首期交易的 order 即收银台订单 ord_…）。
	var periodRef, periodKind, channelOrderRef string
	var refundPending, refundFull bool
	normalizedType := "payment.unknown"
	switch eventType {
	case "checkout.completed", "subscription.paid":
		normalizedType = "payment.success"
		amountCents, currency, tradeNo = inner.Amount, inner.Currency, inner.ID
		if eventType == "checkout.completed" {
			periodRef, periodKind = orderTxID, periodInitial
			channelOrderRef = order.ID
		} else {
			periodRef = firstNonEmpty(inner.LastTransactionID, lastTx.ID)
			tradeNo = firstNonEmpty(periodRef, tradeNo)
			channelOrderRef = lastTxOrder
		}
		if eventType == "subscription.paid" && hasLastTx {
			// subscription.paid 的 object 是订阅，本身没有金额：金额取本期已付交易。
			if lastTx.Status != "" && lastTx.Status != "paid" {
				normalizedType = "payment.unknown"
			}
			if amountCents == 0 {
				amountCents = lastTx.Amount
			}
			if currency == "" {
				currency = lastTx.Currency
			}
		}
		if hasOrder {
			if amountCents == 0 {
				amountCents = order.Amount
			}
			if currency == "" {
				currency = order.Currency
			}
			if tradeNo == "" {
				tradeNo = order.ID
			}
		}
	case "refund.created", "dispute.created":
		normalizedType = "payment.refunded"
		periodRef = refundTxID
		// 单笔语义：refund_amount 是本次退款额（多次部分退款各推一次 refund.created，各有独立事件号），
		// dispute 的 amount 是本次争议额。退款额缺失时不再拿订单总额顶替（那会把部分退款当成全额）。
		amountCents = inner.RefundAmount
		currency = inner.RefundCurrency
		tradeNo = inner.ID
		if inner.Refund != nil {
			if amountCents == 0 {
				amountCents = inner.Refund.RefundAmount
			}
			if amountCents == 0 {
				amountCents = inner.Refund.Amount
			}
			if currency == "" {
				currency = firstNonEmpty(inner.Refund.RefundCurrency, inner.Refund.Currency)
			}
			if inner.Refund.ID != "" {
				tradeNo = inner.Refund.ID
			}
		}
		if amountCents == 0 {
			amountCents = inner.Amount // dispute.created 及旧格式
		}
		if currency == "" {
			currency = inner.Currency
		}
		channelOrderRef = refundTxOrder
		// 退款额与争议额是实付口径（样例 refund_amount=1210，transaction.amount=1000、amount_paid=1210），
		// 本地订单金额对应交易的 amount：按 amount/amount_paid 折算并封顶到 amount。含税单（实付高于 amount）
		// 部分退款不会被当成全额，折扣单（实付低于 amount）全额退款也不会被当成部分退款（与 LemonSqueezy 同口径）。
		if hasRefundTx && refundTx.AmountPaid > 0 && refundTx.Amount > 0 {
			amountCents = netRefundCents(amountCents, refundTx.Amount, refundTx.AmountPaid)
		}
		// 被退交易已是全额退款/拒付终态（openapi TransactionStatus 的 refunded、chargedBack；争议样例 webhooks.mdx 写作
		// chargeback）：按全额处理，不依赖金额折算（折扣、取整都可能让金额差一点）。
		switch refundTx.Status {
		case "refunded", "chargedBack", "chargeback":
			refundFull = hasRefundTx
		}
		// 失败或已取消的退款没有发生资金退回，不得记账或吊销；pending / requiresAction 尚未完成
		// （openapi RefundStatus 注明二者是非终态，Creem 没有退款状态更新事件），转人工核对。
		if eventType == "refund.created" && (inner.Status == "failed" || inner.Status == "canceled") {
			normalizedType = "payment.unknown"
		}
		refundPending = eventType == "refund.created" && (inner.Status == "pending" || inner.Status == "requiresAction")
	case "subscription.canceled", "subscription.expired":
		normalizedType = "subscription.cancelled"
	}

	return &WebhookEvent{
		EventID:         eventID,
		Provider:        "creem",
		EventType:       normalizedType,
		OrderNo:         orderNo,
		AmountCents:     amountCents,
		Currency:        currency,
		ChannelTradeNo:  tradeNo,
		RawPayload:      string(rawBody),
		CheckoutRef:     checkoutRef,
		PeriodRef:       periodRef,
		PeriodKind:      periodKind,
		ChannelOrderRef: channelOrderRef,
		SubscriptionRef: subscriptionID,
		RefundPending:   refundPending,
		RefundFull:      refundFull,
	}, nil
}

// creemTransaction 是 Creem 的交易对象（openapi.json TransactionEntity；webhook-types entities.ts:92-117）。
type creemTransaction struct {
	ID         string          `json:"id"`
	Amount     int64           `json:"amount"`      // 不含税金额（分）
	AmountPaid int64           `json:"amount_paid"` // 客户实付（含税，分）
	Currency   string          `json:"currency"`
	Status     string          `json:"status"`
	Order      json.RawMessage `json:"order"` // 所属订单（ID 字符串）
}

// fetchTransaction 按交易号查询 Creem 交易（GET /v1/transactions?transaction_id=，openapi.json getTransactionById），
// 10 秒超时；没有 API 密钥、非 200 或解析失败都返回错误。
func (g *CreemGateway) fetchTransaction(ctx context.Context, id string) (*creemTransaction, error) {
	if g.apiKey == "" {
		return nil, errors.New("creem api key not configured")
	}
	ctx, cancel := context.WithTimeout(ctx, gatewayHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.baseURL+"/transactions?transaction_id="+url.QueryEscape(id), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("x-api-key", g.apiKey)
	resp, err := g.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("creem transactions api returned %d", resp.StatusCode)
	}
	var tx creemTransaction
	if err := json.Unmarshal(body, &tx); err != nil {
		return nil, fmt.Errorf("unmarshal transaction: %w", err)
	}
	if tx.ID != id {
		return nil, fmt.Errorf("creem transactions api returned transaction %q for %q", tx.ID, id)
	}
	return &tx, nil
}

// creemWebhookTolerance 是 standard-webhooks 时间戳允许的偏差（PLAN ③ 300 秒窗口，同 creem-sdk 默认值）。
const creemWebhookTolerance = 300 * time.Second

// verifyCreemStandardSignature 按 standard-webhooks 规范校验（对照 creem-sdk webhooks.ts:164-191）：
// 时间戳与当前时间相差不超过 300 秒（过旧、过新都拒绝）；密钥去掉 "whsec_" 前缀后按 base64 解码；
// 签名 = base64(HMAC-SHA256(密钥, "<id>.<timestamp>.<body>"))；头里以空格分隔多个 "v1,<签名>"，任一匹配即通过。
func verifyCreemStandardSignature(secret, id, tsHeader, sigHeader string, body []byte, now time.Time) error {
	ts, err := strconv.ParseInt(strings.TrimSpace(tsHeader), 10, 64)
	if err != nil {
		return errors.New("invalid creem webhook timestamp")
	}
	sent := time.Unix(ts, 0)
	if now.Sub(sent) > creemWebhookTolerance {
		return errors.New("creem webhook timestamp too old")
	}
	if sent.Sub(now) > creemWebhookTolerance {
		return errors.New("creem webhook timestamp too new")
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil {
		return errors.New("creem webhook secret is not a standard-webhooks (base64) secret")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + strconv.FormatInt(ts, 10) + "."))
	mac.Write(body)
	expected := []byte(base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	for _, vs := range strings.Fields(sigHeader) {
		version, sig, ok := strings.Cut(vs, ",")
		if ok && version == "v1" && subtle.ConstantTimeCompare([]byte(sig), expected) == 1 {
			return nil
		}
	}
	return errors.New("invalid creem webhook signature")
}

// verifyCreemLegacySignature 校验旧格式（对照 creem-sdk webhooks.ts:193-206）：creem-signature（或 x-creem-signature）
// = hex(HMAC-SHA256(密钥原文, body))；与 normalizeLegacySignature 一致，去空白、去可选 "sha256=" 前缀、转小写。
func verifyCreemLegacySignature(secret string, h http.Header, body []byte) error {
	sig := h.Get("creem-signature")
	if sig == "" {
		sig = h.Get("x-creem-signature")
	}
	sig = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(sig), "sha256="))
	if sig == "" {
		return errors.New("missing creem-signature header")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(expected), []byte(sig)) != 1 {
		return errors.New("invalid creem webhook signature")
	}
	return nil
}

// decodeExpandedObject 解码“ID 字符串或展开对象”字段：是 JSON 对象才解码（返回 true），
// 字符串、null 或缺失返回 false；对象解码失败如实返回错误。
func decodeExpandedObject(raw json.RawMessage, dst any) (bool, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return false, nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return false, err
	}
	return true, nil
}

// expandedID 取“ID 字符串或展开对象”字段的 ID；字段缺失或为 null 时返回空串。
func expandedID(raw json.RawMessage) (string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return "", nil
	}
	if raw[0] == '{' {
		var obj struct {
			ID string `json:"id"`
		}
		err := json.Unmarshal(raw, &obj)
		return obj.ID, err
	}
	var id string
	err := json.Unmarshal(raw, &id)
	return id, err
}

// mapString 取 map 中的字符串值，缺失或类型不符返回空串。
func mapString(m map[string]any, key string) string {
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

// firstNonEmpty 返回第一个非空字符串。
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
