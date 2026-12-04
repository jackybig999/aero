// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// AERO Payment Gateway Domain & Abstraction Layer
package sub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/bits"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ErrWebhookSecretMissing 表示通道没有配置 webhook 密钥；此时一律拒绝回调（fail-closed）。
var ErrWebhookSecretMissing = errors.New("webhook secret not configured")

// CheckoutSessionReq represents an authoritative request to create a payment checkout session.
type CheckoutSessionReq struct {
	OrderNo     string // Authoritative local order number: ORD-20261005-XXXXXX
	PlanID      uint64 // Internal BillingPlan ID
	PlanName    string // Display name of the plan
	AmountCents int64  // Authoritative price in cents (e.g. 999 = $9.99)
	UserID      uint64 // User ID initiating payment
	UserEmail   string // User Email for pre-filling checkout
	SuccessURL  string // HTTPS redirect URL after success
	CancelURL   string // HTTPS redirect URL if cancelled
}

// ValidateAndNormalize validates essential invariants on the checkout session request
// and trims whitespace from string fields.
func (r *CheckoutSessionReq) ValidateAndNormalize() error {
	r.OrderNo = strings.TrimSpace(r.OrderNo)
	r.PlanName = strings.TrimSpace(r.PlanName)
	r.UserEmail = strings.TrimSpace(strings.ToLower(r.UserEmail))
	r.SuccessURL = strings.TrimSpace(r.SuccessURL)
	r.CancelURL = strings.TrimSpace(r.CancelURL)

	if r.OrderNo == "" {
		return errors.New("order_no cannot be empty")
	}
	if r.AmountCents <= 0 {
		return fmt.Errorf("amount_cents must be positive, got %d", r.AmountCents)
	}
	if r.UserID == 0 {
		return errors.New("user_id must be greater than zero")
	}
	return nil
}

// CheckoutSessionResp contains the checkout redirection details from the MoR gateway.
type CheckoutSessionResp struct {
	CheckoutURL string `json:"checkout_url"` // Full checkout URL to redirect the user
	ExternalID  string `json:"external_id"`  // Gateway session/order ID (e.g. ch_xxx)
}

// WebhookEvent represents a normalized, immutable payment or refund event.
type WebhookEvent struct {
	EventID        string // Unique event ID from provider (used for DB idempotency)
	Provider       string // "creem" or "lemonsqueezy"
	EventType      string // "payment.success", "payment.refunded", "dispute.created"
	OrderNo        string // Local order number extracted from metadata/custom_data
	AmountCents    int64  // Amount in integer cents
	Currency       string // USD, EUR, etc.
	ChannelTradeNo string // External trade/transaction number
	RawPayload     string // Raw payload for immutable audit trail

	// 退款事件的金额语义（仅 payment.refunded 有意义）：
	// RefundCumulative=true 表示 AmountCents 是该订单累计已退额（已折算到订单金额口径，如 LemonSqueezy 的 refunded_amount），
	// 入账时按“累计 - 已记”求本次增量；false 表示 AmountCents 是本次单笔退款额（如 Creem 的 refund_amount）。
	RefundCumulative bool
	// RefundFull 表示提供方明确声明订单已全额退款（如 LemonSqueezy status=refunded）；此时金额可以缺失，
	// 入账时补足到实付额。
	RefundFull bool
	// CheckoutRef 是事件引用的收银台会话 ID（下单时落库为 income.external_id）；OrderNo 缺失时据此反查订单。
	CheckoutRef string

	// PeriodRef 是订阅某一期扣款的唯一号（LemonSqueezy 的 subscription-invoice id、Creem 的 transaction id）。
	// 到账事件据此为每一期续费生成独立入账记录（同一期号只入账一次）；退款事件据此定位退的是哪一期。
	PeriodRef string
	// PeriodKind 是这一期扣款的性质（见 periodInitial 等常量）；空表示提供方没有说明，按首单是否已认领该期判断。
	PeriodKind string
	// ChannelOrderRef 是提供方的订单号：Creem checkout.completed 为 order.id，subscription.paid / 退款为该期交易的 order。
	// 首单完成时落库；判断某期交易是否首期时与首单的提供方订单号比较。
	ChannelOrderRef string
	// SubscriptionRef 是提供方的订阅号（Creem subscription.id、LemonSqueezy subscription id）；
	// 事件不带本地订单号时据此反查首单（订阅号在首单完成或 LS subscription_created 时落库）。
	SubscriptionRef string
	// RefundPending 表示退款尚未完成（Creem refund status=pending）：不记账、不吊销，转人工核对。
	RefundPending bool
}

// ErrGatewayUpstream 表示校验通过的回调需要向提供方补查数据（如 Creem 交易详情）但没取到：
// 回调返回 503 让提供方重投，不登记事件。
var ErrGatewayUpstream = errors.New("payment provider lookup failed")

// 订阅扣款的性质（WebhookEvent.PeriodKind）。
const (
	periodInitial = "initial" // 首期扣款，对应首单本身
	periodRenewal = "renewal" // 续费扣款，独立入账并续期
	periodOther   = "other"   // 非周期扣款（如 LemonSqueezy 改套餐的补差价发票）：不入账、不续期，转人工核对
)

// netRefundCents 把实付口径的退款额（与 gross 同口径）按 net/gross 折算到本地订单金额口径（net）。
// 实付可能高于 net（含税），也可能低于 net（折扣单）：两种情况都按比例折算，达到 gross 即按 net（全额）。
// 负数按 0；net 或 gross 缺失时无从折算，原样返回。乘法用 128 位中间值，不会溢出。
func netRefundCents(refund, net, gross int64) int64 {
	if refund <= 0 {
		return 0
	}
	if gross <= 0 || net <= 0 {
		return refund
	}
	if refund >= gross {
		return net
	}
	hi, lo := bits.Mul64(uint64(refund), uint64(net))
	q, _ := bits.Div64(hi, lo, uint64(gross)) // refund < gross 且 net < 2^63，故 hi < gross，Div64 不会 panic；商 < net
	return int64(q)
}

// gatewayHTTPTimeout 是调用支付提供方 API 的超时（PROJECT_RULES §8.1“HTTP/TLS 外部调用 10 秒”）。
const gatewayHTTPTimeout = 10 * time.Second

// PaymentGateway defines the contract for an authoritative payment provider.
type PaymentGateway interface {
	ProviderName() string
	CreateCheckout(ctx context.Context, req CheckoutSessionReq) (*CheckoutSessionResp, error)
	VerifyAndParseWebhook(r *http.Request) (*WebhookEvent, error)
}

// PayChannelConfig represents a payment account configuration in aeropay.db.
type PayChannelConfig struct {
	ID            int64             `json:"id"`
	Channel       string            `json:"channel"`           // "creem" | "lemonsqueezy"
	DisplayName   string            `json:"display_name"`      // User-facing title
	Icon          string            `json:"icon"`              // "card" | "paypal"
	APIKey        string            `json:"api_key,omitempty"` // Masked when serializing to UI
	WebhookSecret string            `json:"webhook_secret,omitempty"`
	StoreID       string            `json:"store_id,omitempty"` // For Lemon Squeezy
	PlanMapping   map[uint64]string `json:"plan_mapping"`       // PlanID -> External Product/Variant ID
	IsTest        bool              `json:"is_test"`            // Sandbox/Test mode flag
	Priority      int               `json:"priority"`           // Display order (1 is highest priority)
	Enabled       bool              `json:"enabled"`            // Active status
	UpdatedAt     time.Time         `json:"updated_at"`
}

// Masked returns a safe copy of the config suitable for UI display.
func (c *PayChannelConfig) Masked() PayChannelConfig {
	cp := *c
	if len(cp.APIKey) > 8 {
		cp.APIKey = cp.APIKey[:4] + "****" + cp.APIKey[len(cp.APIKey)-4:]
	} else if cp.APIKey != "" {
		cp.APIKey = "****"
	}
	if len(cp.WebhookSecret) > 8 {
		cp.WebhookSecret = cp.WebhookSecret[:4] + "****" + cp.WebhookSecret[len(cp.WebhookSecret)-4:]
	} else if cp.WebhookSecret != "" {
		cp.WebhookSecret = "****"
	}
	return cp
}

// GetPlanMapping returns the mapped external product/variant ID for an internal plan ID.
func (c *PayChannelConfig) GetPlanMapping(planID uint64) string {
	if c.PlanMapping != nil {
		return c.PlanMapping[planID]
	}
	return ""
}

// ValidateAndNormalize validates channel configuration integrity and normalizes string fields.
func (c *PayChannelConfig) ValidateAndNormalize() error {
	c.Channel = strings.TrimSpace(strings.ToLower(c.Channel))
	c.DisplayName = strings.TrimSpace(c.DisplayName)
	c.Icon = strings.TrimSpace(strings.ToLower(c.Icon))
	c.APIKey = strings.TrimSpace(c.APIKey)
	c.WebhookSecret = strings.TrimSpace(c.WebhookSecret)
	c.StoreID = strings.TrimSpace(c.StoreID)

	if c.Channel == "" {
		return errors.New("channel cannot be empty")
	}
	if c.Channel != "creem" && c.Channel != "lemonsqueezy" {
		return fmt.Errorf("unsupported pay channel: %q (only creem or lemonsqueezy allowed)", c.Channel)
	}
	if c.Priority <= 0 {
		c.Priority = 1
	}
	if c.PlanMapping == nil {
		c.PlanMapping = make(map[uint64]string)
	}
	return nil
}

// GatewayRegistry manages all active PaymentGateway instances in thread-safe memory.
type GatewayRegistry struct {
	mu       sync.RWMutex
	gateways map[string]PaymentGateway
	box      *SecretBox
	payDB    *AeroPayDB
}

// NewGatewayRegistry constructs a new GatewayRegistry.
func NewGatewayRegistry(payDB *AeroPayDB, box *SecretBox) *GatewayRegistry {
	r := &GatewayRegistry{
		gateways: make(map[string]PaymentGateway),
		box:      box,
		payDB:    payDB,
	}
	// 构造函数不改签名（调用方很多）；加载失败必须留告警：此时没有任何网关，所有回调都会被拒。
	if err := r.Reload(); err != nil {
		log.Printf("[PAY_CONFIG_ALERT] load payment gateways: %v", err)
	}
	return r
}

// Get returns the gateway by provider name.
func (r *GatewayRegistry) Get(provider string) (PaymentGateway, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	g, ok := r.gateways[provider]
	if !ok {
		return nil, fmt.Errorf("payment provider %q not configured or active", provider)
	}
	return g, nil
}

// Reload queries pay_channel_config from aeropay.db and instantiates Creem and Lemon Squeezy gateways.
func (r *GatewayRegistry) Reload() error {
	if r.payDB == nil {
		return nil
	}
	configs, err := r.payDB.ListPayChannelConfigs()
	if err != nil {
		return fmt.Errorf("list channel configs: %w", err)
	}

	newGateways := make(map[string]PaymentGateway)
	for _, cfg := range configs {
		if !cfg.Enabled {
			continue
		}

		apiKey := cfg.APIKey
		webhookSecret := cfg.WebhookSecret
		if r.box != nil {
			// 解不开时沿用原值（兼容历史明文配置），但必须留日志，免得把无法解密的密文当密钥用而无人知晓。
			if dec, err := r.box.Decrypt(apiKey); err == nil && dec != "" {
				apiKey = dec
			} else if err != nil {
				log.Printf("[PAY] %s 的 API 密钥无法解密，按明文使用（历史明文，或密钥与旧版不一致）: %v", cfg.Channel, err)
			}
			if dec, err := r.box.Decrypt(webhookSecret); err == nil && dec != "" {
				webhookSecret = dec
			} else if err != nil {
				log.Printf("[PAY] %s 的 Webhook 密钥无法解密，按明文使用（历史明文，或密钥与旧版不一致）: %v", cfg.Channel, err)
			}
		}

		switch cfg.Channel {
		case "creem":
			gw := NewCreemGateway(apiKey, webhookSecret, cfg.IsTest, cfg.PlanMapping)
			newGateways["creem"] = gw
		case "lemonsqueezy":
			gw := NewLemonSqueezyGateway(apiKey, webhookSecret, cfg.StoreID, cfg.IsTest, cfg.PlanMapping)
			newGateways["lemonsqueezy"] = gw
		}
	}

	// If no configs in DB, setup default fallback gateways (in Test Mode)
	if len(newGateways) == 0 {
		defaultPlans := map[uint64]string{
			1: "prod_monthly",
			2: "prod_quarterly",
			3: "prod_annual",
			4: "prod_unlimited",
		}
		newGateways["creem"] = NewCreemGateway("", "", true, defaultPlans)
		newGateways["lemonsqueezy"] = NewLemonSqueezyGateway("", "", "1000", true, defaultPlans)
	}

	r.mu.Lock()
	r.gateways = newGateways
	r.mu.Unlock()
	return nil
}

// MarshalPlanMapping converts a plan mapping map to a JSON string.
func MarshalPlanMapping(m map[uint64]string) string {
	b, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// UnmarshalPlanMapping parses a JSON string into a plan mapping map.
func UnmarshalPlanMapping(s string) map[uint64]string {
	out := make(map[uint64]string)
	if s == "" {
		return out
	}
	var raw map[string]string
	if err := json.Unmarshal([]byte(s), &raw); err == nil {
		for k, v := range raw {
			var id uint64
			if n, perr := fmt.Sscanf(k, "%d", &id); perr == nil && n == 1 {
				out[id] = v
			}
		}
	}
	return out
}
