package pay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// 收款渠道是可替换模块（ADR-0035）：账务核心只认下面的接口与归一化事件。
// 新增渠道 = 一个实现 Channel 的文件 + factories 里一行。

// Kind 是归一化事件类型。
type Kind string

const (
	EventPaid              Kind = "paid"
	EventFailed            Kind = "failed"
	EventRefunded          Kind = "refunded"
	EventDisputed          Kind = "disputed"
	EventDisputeWon        Kind = "dispute_won"
	EventAgreementCanceled Kind = "agreement_canceled"
)

// Event 是渠道回调、查询、扣款、流水的唯一结构。AmountCents/Currency 是订单币种、不含税的应付额。
type Event struct {
	ID           string // 同一渠道内唯一
	Kind         Kind
	OrderNo      string
	CheckoutRef  string
	PaymentRef   string
	MovementRef  string // 一笔资金变动一个号；空则取 PaymentRef
	AgreementRef string
	PeriodEnd    time.Time // 渠道给出的本期截止，可空
	AmountCents  int64
	Currency     string
	PaidAmount   string // 实收额（十进制文本）与币种
	PaidCurrency string
	TaxCents     int64
	FeeCents     int64
	FeeCurrency  string // 空 = 订单币种
	At           time.Time
}

// Checkout 是一张结账单。
type Checkout struct {
	Ref       string
	Info      string    // 付款链接或说明
	ExpiresAt time.Time // 零值 = 不过期
}

// Request、Response 是回调的原始输入与应给渠道的应答。
type Request struct {
	Method string
	Query  url.Values
	Header http.Header
	Body   []byte
}

type Response struct {
	Status int
	Body   []byte
}

// Channel 是所有渠道的最小能力。其余能力按需实现下面的接口。
type Channel interface {
	Name() string
	Checkout(ctx context.Context, o Order) (Checkout, error)
}

// CallbackChannel 验签并归一化回调；验签失败必须返回错误。
type CallbackChannel interface {
	ParseCallback(ctx context.Context, r Request) ([]Event, Response, error)
}

// Querier 按订单查询渠道状态，用于回调丢失时补单。
type Querier interface {
	Query(ctx context.Context, o Order) ([]Event, error)
}

// Refunder 原路退款；key 是幂等键。
type Refunder interface {
	Refund(ctx context.Context, o Order, amountCents int64, key string) (Event, error)
}

// Canceler 终止自动扣款。实现它表示支持自动扣款。取消已取消的授权必须返回 nil。
type Canceler interface {
	Cancel(ctx context.Context, agreementRef string) error
}

// Charger 是“中台发起”型扣款。同一个 key 重复调用只能扣一次。
type Charger interface {
	Canceler
	Charge(ctx context.Context, agreementRef string, o Order, key string) ([]Event, error)
}

// Lister 列出时间段内的资金流水，用于逐笔对账。
type Lister interface {
	Transactions(ctx context.Context, from, to time.Time) ([]Event, error)
}

// Factory 用加密存库的渠道配置构造渠道。
type Factory func(config []byte) (Channel, error)

// factories 是随程序发布的渠道。接入正式渠道：加一个实现文件，在这里加一行。
var factories = map[string]Factory{
	manualName: newManual,
}

const (
	manualName      = "manual"
	maxInstructions = 2000
)

// manual 是兜底渠道：用户线下付款，管理员核对后确认（Service.ConfirmManual）。
type manual struct{ instructions string }

// manualConfig 是人工渠道的配置：给付款人看的收款方式说明。
type manualConfig struct {
	Instructions string `json:"instructions"`
}

func newManual(config []byte) (Channel, error) {
	var c manualConfig
	if len(bytes.TrimSpace(config)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(config))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return nil, fmt.Errorf("%w: manual config: %w", ErrInvalid, err)
		}
	}
	if len(c.Instructions) > maxInstructions {
		return nil, fmt.Errorf("%w: instructions too long", ErrInvalid)
	}
	return manual{instructions: c.Instructions}, nil
}

func (manual) Name() string { return manualName }

// lead 是付款说明里订单号之前的部分。
func (m manual) lead() string {
	text := m.instructions
	if text == "" {
		text = "请联系管理员付款"
	}
	return text + "\n付款时请备注订单号 "
}

func (m manual) Checkout(_ context.Context, o Order) (Checkout, error) {
	return Checkout{Ref: o.No, Info: m.lead() + o.No}, nil
}
