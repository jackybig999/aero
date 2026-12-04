// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// AERO Pure Go Lemon Squeezy Payment Gateway Driver (Zero External Dependencies)
package sub

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
)

// LemonSqueezyGateway implements PaymentGateway for Lemon Squeezy via pure Go net/http.
type LemonSqueezyGateway struct {
	apiKey        string
	webhookSecret string
	storeID       string
	isTest        bool
	baseURL       string
	httpClient    *http.Client
	planMapping   map[uint64]string // PlanID -> variant_id
}

// NewLemonSqueezyGateway creates a new LemonSqueezyGateway instance.
func NewLemonSqueezyGateway(apiKey, webhookSecret, storeID string, isTest bool, planMapping map[uint64]string) *LemonSqueezyGateway {
	if planMapping == nil {
		planMapping = make(map[uint64]string)
	}
	return &LemonSqueezyGateway{
		apiKey:        apiKey,
		webhookSecret: webhookSecret,
		storeID:       storeID,
		isTest:        isTest,
		baseURL:       "https://api.lemonsqueezy.com/v1",
		httpClient:    &http.Client{Timeout: gatewayHTTPTimeout},
		planMapping:   planMapping,
	}
}

func (g *LemonSqueezyGateway) ProviderName() string {
	return "lemonsqueezy"
}

// CreateCheckout creates a checkout session using Lemon Squeezy JSON:API.
func (g *LemonSqueezyGateway) CreateCheckout(ctx context.Context, req CheckoutSessionReq) (*CheckoutSessionResp, error) {
	if err := req.ValidateAndNormalize(); err != nil {
		return nil, fmt.Errorf("lemonsqueezy checkout invalid request: %w", err)
	}
	variantID := g.planMapping[req.PlanID]
	if variantID == "" {
		variantID = fmt.Sprintf("%d", 1000+req.PlanID)
	}

	// If no API key configured yet (e.g. merchant account in application phase), provide sandbox mock checkout
	if g.apiKey == "" {
		mockURL := fmt.Sprintf("/api/v1/payments/mock/checkout?provider=lemonsqueezy&order_no=%s&amount=%d&plan_id=%d",
			req.OrderNo, req.AmountCents, req.PlanID)
		return &CheckoutSessionResp{
			CheckoutURL: mockURL,
			ExternalID:  "ls_sandbox_" + req.OrderNo,
		}, nil
	}

	storeID := g.storeID
	if storeID == "" {
		storeID = "1"
	}

	bodyMap := map[string]any{
		"data": map[string]any{
			"type": "checkouts",
			"attributes": map[string]any{
				"checkout_data": map[string]any{
					"email": req.UserEmail,
					"custom": map[string]any{
						"order_no": req.OrderNo,
						"user_id":  req.UserID,
						"plan_id":  req.PlanID,
					},
				},
				"product_options": map[string]any{
					"redirect_url": req.SuccessURL,
				},
			},
			"relationships": map[string]any{
				"store": map[string]any{
					"data": map[string]any{
						"type": "stores",
						"id":   storeID,
					},
				},
				"variant": map[string]any{
					"data": map[string]any{
						"type": "variants",
						"id":   variantID,
					},
				},
			},
		},
	}

	payload, err := json.Marshal(bodyMap)
	if err != nil {
		return nil, fmt.Errorf("marshal ls checkout request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, g.baseURL+"/checkouts", bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("create ls http request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+g.apiKey)
	httpReq.Header.Set("Content-Type", "application/vnd.api+json")
	httpReq.Header.Set("Accept", "application/vnd.api+json")

	resp, err := g.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("execute ls checkout request: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read ls checkout response: %w", err)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("ls checkout api returned %d: %s", resp.StatusCode, string(respBytes))
	}

	var result struct {
		Data struct {
			ID         string `json:"id"`
			Attributes struct {
				URL string `json:"url"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBytes, &result); err != nil {
		return nil, fmt.Errorf("unmarshal ls checkout response: %w", err)
	}
	if result.Data.Attributes.URL == "" {
		return nil, fmt.Errorf("ls checkout response missing url")
	}

	return &CheckoutSessionResp{
		CheckoutURL: result.Data.Attributes.URL,
		ExternalID:  result.Data.ID,
	}, nil
}

// VerifyAndParseWebhook verifies the HMAC-SHA256 signature and parses a Lemon Squeezy webhook payload.
func (g *LemonSqueezyGateway) VerifyAndParseWebhook(r *http.Request) (*WebhookEvent, error) {
	sigHeader := r.Header.Get("x-signature")
	if sigHeader == "" {
		sigHeader = r.Header.Get("X-Signature")
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // 1MB limit
	if err != nil {
		return nil, fmt.Errorf("read ls webhook body: %w", err)
	}

	// 密钥为空 fail-closed：未配置密钥的通道不接受任何回调（否则任何人都能伪造支付成功）。
	if g.webhookSecret == "" {
		return nil, ErrWebhookSecretMissing
	}
	{
		if sigHeader == "" {
			return nil, fmt.Errorf("missing x-signature header")
		}
		mac := hmac.New(sha256.New, []byte(g.webhookSecret))
		mac.Write(rawBody)
		expectedSig := hex.EncodeToString(mac.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(expectedSig), []byte(sigHeader)) != 1 {
			return nil, fmt.Errorf("invalid ls webhook signature")
		}
	}

	var lsEvent struct {
		Meta struct {
			EventName  string         `json:"event_name"`
			CustomData map[string]any `json:"custom_data"`
		} `json:"meta"`
		Data struct {
			ID         string `json:"id"`
			Type       string `json:"type"`
			Attributes struct {
				Identifier     string `json:"identifier"`
				Total          int64  `json:"total"`
				Subtotal       int64  `json:"subtotal"`
				Currency       string `json:"currency"`
				Status         string `json:"status"`
				Refunded       bool   `json:"refunded"`
				RefundedAmount int64  `json:"refunded_amount"`
				RefundedAt     string `json:"refunded_at"`
				// 订阅发票（subscription-invoices）特有：initial / renewal / updated（lemonsqueezy-go subscription_invoice.go:10）
				BillingReason string `json:"billing_reason"`
				// 订阅发票所属订阅（subscription_invoice.go:9）；订阅对象的 subscription_id 同名字段不用（订阅号取 data.id）。
				SubscriptionID int64 `json:"subscription_id"`
			} `json:"attributes"`
		} `json:"data"`
	}

	if err := json.Unmarshal(rawBody, &lsEvent); err != nil {
		return nil, fmt.Errorf("unmarshal ls event: %w", err)
	}
	attrs := lsEvent.Data.Attributes

	var orderNo string
	if lsEvent.Meta.CustomData != nil {
		if ord, ok := lsEvent.Meta.CustomData["order_no"].(string); ok {
			orderNo = ord
		}
	}

	// Prefer subtotal to exclude VAT/Sales Tax, fallback to total
	amountCents := attrs.Subtotal
	if amountCents <= 0 {
		amountCents = attrs.Total
	}

	tradeNo := attrs.Identifier
	if tradeNo == "" {
		tradeNo = lsEvent.Data.ID
	}

	normalizedType := "payment.unknown"
	var refundCumulative, refundFull bool
	var periodRef, periodKind, subscriptionRef string
	invoiceSubscription := func() string {
		if attrs.SubscriptionID > 0 {
			return strconv.FormatInt(attrs.SubscriptionID, 10)
		}
		return ""
	}
	switch lsEvent.Meta.EventName {
	case "order_created":
		// 只有 status=paid 才算到账：订单的 pending/failed/fraudulent 等都不得履约。
		if attrs.Status == "paid" {
			normalizedType = "payment.success"
		}
	case "subscription_created":
		// 载荷是订阅对象，没有金额与币种（见 lemonsqueezy-go 的 Subscription），不是到账事件（到账以 order_created 为准）。
		// 用它把订阅号（data.id）记到首单上：之后的发票事件若缺 custom_data.order_no，可按 subscription_id 反查首单。
		normalizedType = "subscription.created"
		subscriptionRef = lsEvent.Data.ID
	case "subscription_payment_success", "subscription_payment_recovered":
		// data 是订阅发票（lemonsqueezy-go webhook_request.go:10 WebhookRequestSubscriptionInvoice）：
		// data.id 是每期唯一的发票号，billing_reason 区分首期（initial）与续费（renewal）。
		// recovered 是扣款失败后补扣成功，与 success 是同一张发票，按发票号去重不会重复续期。
		// 只有发票 status=paid 才算到账（pending/void/refunded 等都不得履约）。
		if attrs.Status == "paid" {
			normalizedType = "payment.success"
		}
		periodRef, periodKind = lsEvent.Data.ID, lsPeriodKind(attrs.BillingReason)
		subscriptionRef = invoiceSubscription()
	case "subscription_payment_refunded":
		// 某一期发票被退款：按发票号定位到那一期（首单或对应的续费入账记录）。金额语义同 order_refunded：
		// refunded_amount 为累计已退额（SDK 的发票结构没有该字段，官方 API 文档有；缺失时只能依赖状态判全额）。
		normalizedType = "payment.refunded"
		refundCumulative = true
		refundFull = lsRefundFull(attrs.Status, attrs.Refunded, attrs.RefundedAmount, attrs.Total)
		amountCents = netRefundCents(attrs.RefundedAmount, attrs.Subtotal, attrs.Total)
		periodRef, periodKind = lsEvent.Data.ID, lsPeriodKind(attrs.BillingReason)
		subscriptionRef = invoiceSubscription()
	case "order_refunded":
		normalizedType = "payment.refunded"
		// refunded_amount 是订单累计已退额（订单币种，与 total 同口径）；按 subtotal/total 折算到
		// 本地订单金额口径（本地订单金额对应 subtotal）。全额退款时 refunded_amount==total，折算后恰为 subtotal。
		refundCumulative = true
		refundFull = lsRefundFull(attrs.Status, attrs.Refunded, attrs.RefundedAmount, attrs.Total)
		amountCents = netRefundCents(attrs.RefundedAmount, attrs.Subtotal, attrs.Total)
	case "subscription_cancelled", "subscription_expired":
		normalizedType = "subscription.cancelled"
	}

	eventID := r.Header.Get("X-Event-Id")
	if eventID == "" {
		eventID = fmt.Sprintf("ls_%s_%s", lsEvent.Meta.EventName, lsEvent.Data.ID)
		if normalizedType == "payment.refunded" {
			// 同一订单可以多次部分退款，每次推送的 data.id 都是订单 ID：事件号必须带上累计已退额，
			// 否则第二次部分退款会被当成重复事件丢掉。同一累计额的重投仍得到同一事件号。
			eventID = fmt.Sprintf("%s_%d", eventID, attrs.RefundedAmount)
			if refundFull {
				eventID += "_full"
			}
		}
	}

	return &WebhookEvent{
		EventID:          eventID,
		Provider:         "lemonsqueezy",
		EventType:        normalizedType,
		OrderNo:          orderNo,
		AmountCents:      amountCents,
		Currency:         attrs.Currency,
		ChannelTradeNo:   tradeNo,
		RawPayload:       string(rawBody),
		RefundCumulative: refundCumulative,
		RefundFull:       refundFull,
		PeriodRef:        periodRef,
		PeriodKind:       periodKind,
		SubscriptionRef:  subscriptionRef,
	}, nil
}

// lsRefundFull 判断订单/发票是否已全额退款。LemonSqueezy 的订单与发票都有独立的状态 partial_refund，
// 部分退款时 refunded 布尔的取值未经核实：状态存在时只认 status=="refunded" 或累计已退额达到 total；
// 只有状态缺失时才看 refunded 布尔。
func lsRefundFull(status string, refunded bool, refundedAmount, total int64) bool {
	reachedTotal := total > 0 && refundedAmount >= total
	if status != "" {
		return status == "refunded" || reachedTotal
	}
	return refunded || reachedTotal
}

// lsPeriodKind 把订阅发票的 billing_reason 映射为扣款性质：initial 首期、renewal 续费；
// 其他已知取值（updated：改套餐补差价）不是周期扣款；缺失时返回空，由入账逻辑按首单是否已认领该期判断。
func lsPeriodKind(billingReason string) string {
	switch billingReason {
	case "initial":
		return periodInitial
	case "renewal":
		return periodRenewal
	case "":
		return ""
	}
	return periodOther
}
