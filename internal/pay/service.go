package pay

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"
)

// channelTimeout 是一次渠道调用的上限（L0 §8.1）。
const channelTimeout = 10 * time.Second

// Service 把账务核心与收款渠道接起来。publish 在权益变化提交后调用（可为 nil）。
type Service struct {
	*Store
	publish func(uid string)

	mu        sync.RWMutex
	channels  map[string]Channel
	factories map[string]Factory

	reconciled time.Time // 上次定时对账；只有 Maintain 读写
}

// NewService 按库里的渠道配置构造渠道；人工确认渠道总在。配置了但没有实现的渠道报错。
func NewService(ctx context.Context, store *Store, publish func(uid string)) (svc *Service, err error) {
	svc = &Service{Store: store, publish: publish, channels: map[string]Channel{manualName: manual{}},
		factories: maps.Clone(factories)}
	rows, err := store.db.QueryContext(ctx, "SELECT channel,secrets_enc FROM channels")
	if err != nil {
		return nil, fmt.Errorf("load channels: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var name string
		var sealed []byte
		if err := rows.Scan(&name, &sealed); err != nil {
			return nil, fmt.Errorf("load channels: %w", err)
		}
		config, err := store.keys.decrypt(sealed, "channel:"+name)
		if err != nil {
			return nil, err
		}
		if err := svc.build(name, []byte(config)); err != nil {
			return nil, err
		}
	}
	return svc, rows.Err()
}

func (v *Service) build(name string, config []byte) error {
	v.mu.RLock()
	factory, ok := v.factories[name]
	v.mu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: channel %q has no implementation", ErrInvalid, name)
	}
	c, err := factory(config)
	if err != nil {
		return fmt.Errorf("channel %s: %w", name, err)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.channels[name] = c
	return nil
}

// AddChannel 在本实例上加一种渠道实现，之后由 SaveChannel 配置启用。
// 随程序发布的渠道写在 factories 里；这个入口给测试里的模拟渠道用。
func (v *Service) AddChannel(name string, factory Factory) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.factories[name] = factory
}

// ChannelInfo 是一个渠道对外可见的状态；配置里的密钥不回显。
type ChannelInfo struct {
	Name         string
	Enabled      bool
	AutoRenew    bool   // 支持自动扣款
	Instructions string // 仅人工渠道：收款方式说明
}

// Channels 列出全部渠道实现及其启用状态。
func (v *Service) Channels(ctx context.Context) ([]ChannelInfo, error) {
	enabled, err := v.strings(ctx, "SELECT channel FROM channels WHERE enabled=1")
	if err != nil {
		return nil, fmt.Errorf("list channels: %w", err)
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	out := make([]ChannelInfo, 0, len(v.factories))
	for _, name := range slices.Sorted(maps.Keys(v.factories)) {
		info := ChannelInfo{Name: name, Enabled: slices.Contains(enabled, name)}
		if c, ok := v.channels[name]; ok {
			_, info.AutoRenew = c.(Canceler)
			if m, ok := c.(manual); ok {
				info.Instructions = m.instructions
			}
		}
		out = append(out, info)
	}
	return out, nil
}

// SaveChannel 保存渠道配置（加密）并启停。停用只停止新下单。
// config 为 nil 表示沿用已存的配置：密钥不回显，启停时不必重填。
func (v *Service) SaveChannel(ctx context.Context, actor, name string, config []byte, enabled bool) error {
	if actor == "" {
		return fmt.Errorf("%w: actor", ErrInvalid)
	}
	if config == nil {
		var sealed []byte
		err := v.db.QueryRowContext(ctx, "SELECT secrets_enc FROM channels WHERE channel=?", name).Scan(&sealed)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			config = []byte("{}")
		case err != nil:
			return fmt.Errorf("save channel: %w", err)
		default:
			old, err := v.keys.decrypt(sealed, "channel:"+name)
			if err != nil {
				return err
			}
			config = []byte(old)
		}
	}
	if err := v.build(name, config); err != nil {
		return err
	}
	sealed, err := v.keys.encrypt(string(config), "channel:"+name)
	if err != nil {
		return err
	}
	return v.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO channels(channel,secrets_enc,enabled) VALUES(?,?,?)
			 ON CONFLICT(channel) DO UPDATE SET secrets_enc=excluded.secrets_enc, enabled=excluded.enabled`,
			name, sealed, enabled); err != nil {
			return fmt.Errorf("save channel: %w", err)
		}
		// 收款方式改了，未付的人工单不能再指着旧账户。
		if c, err := v.channel(name); err == nil {
			if m, ok := c.(manual); ok {
				if _, err := tx.ExecContext(ctx,
					"UPDATE orders SET checkout_info=? || order_no WHERE channel=? AND status=? AND checkout_ref IS NOT NULL",
					m.lead(), name, OrderPending); err != nil {
					return fmt.Errorf("save channel: %w", err)
				}
			}
		}
		return v.audit(ctx, tx, actor, fmt.Sprintf("save_channel enabled=%t", enabled), name)
	})
}

func (v *Service) channel(name string) (Channel, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	c, ok := v.channels[name]
	if !ok {
		return nil, fmt.Errorf("%w: channel %q", ErrNotFound, name)
	}
	return c, nil
}

func (v *Service) notify(uid string) {
	if uid != "" && v.publish != nil {
		v.publish(uid)
	}
}

// Buy 下单并取得结账单；一单只有一张结账单，未过期时返回原单。
func (v *Service) Buy(ctx context.Context, uid, planCode, channel string, autoRenew bool) (Order, error) {
	c, err := v.channel(channel)
	if err != nil {
		return Order{}, err
	}
	var enabled bool
	err = v.db.QueryRowContext(ctx, "SELECT enabled FROM channels WHERE channel=?", channel).Scan(&enabled)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Order{}, fmt.Errorf("buy: %w", err)
	}
	if !enabled {
		return Order{}, fmt.Errorf("%w: channel %q is not enabled", ErrNotFound, channel)
	}
	if _, ok := c.(Canceler); autoRenew && !ok {
		return Order{}, fmt.Errorf("%w: channel %q has no auto renewal", ErrInvalid, channel)
	}
	o, err := v.CreateOrder(ctx, uid, planCode, channel, autoRenew)
	if err != nil || o.CheckoutRef != "" {
		return o, err
	}
	call, cancel := context.WithTimeout(ctx, channelTimeout)
	defer cancel()
	checkout, err := c.Checkout(call, o)
	if err != nil {
		return Order{}, fmt.Errorf("checkout %s: %w", channel, err)
	}
	var expires int64
	if !checkout.ExpiresAt.IsZero() {
		expires = checkout.ExpiresAt.Unix()
	}
	// 并发下只有第一张结账单落库，后来者读到它。
	if _, err := v.db.ExecContext(ctx,
		"UPDATE orders SET checkout_ref=?, checkout_info=?, checkout_expires_at=? WHERE order_no=? AND checkout_ref IS NULL",
		checkout.Ref, checkout.Info, expires, o.No); err != nil {
		return Order{}, fmt.Errorf("save checkout: %w", err)
	}
	return v.order(ctx, o.No)
}

func (v *Service) order(ctx context.Context, no string) (Order, error) {
	o, err := scanOrder(v.db.QueryRowContext(ctx, "SELECT "+orderColumns+" FROM orders WHERE order_no=?", no))
	if errors.Is(err, sql.ErrNoRows) {
		return o, fmt.Errorf("%w: order", ErrNotFound)
	}
	return o, err
}

// HandleCallback 验签并处理渠道回调。返回错误时应让渠道重试。
func (v *Service) HandleCallback(ctx context.Context, channel string, r Request) (Response, error) {
	c, err := v.channel(channel)
	if err != nil {
		return Response{}, err
	}
	cc, ok := c.(CallbackChannel)
	if !ok {
		return Response{}, fmt.Errorf("%w: channel %q takes no callbacks", ErrNotFound, channel)
	}
	events, resp, err := cc.ParseCallback(ctx, r)
	if err != nil {
		return Response{}, fmt.Errorf("%w: %s callback: %w", ErrAuth, channel, err)
	}
	return resp, v.deliver(ctx, channel, events, r.Body)
}

// deliver 逐个处理事件；有付款入账后重放此前等待归属的事件。
func (v *Service) deliver(ctx context.Context, channel string, events []Event, raw []byte) error {
	paid := false
	for _, ev := range events {
		uid, status, err := v.ingest(ctx, channel, ev, raw, v.merchant(channel))
		if err != nil {
			return err
		}
		v.notify(uid)
		paid = paid || (ev.Kind == EventPaid && status != eventReceived)
	}
	if !paid {
		return nil
	}
	return v.replay(ctx, channel)
}

// replay 重放等待归属的事件；单条出错不挡后面的。
func (v *Service) replay(ctx context.Context, channel string) error {
	var failed error
	var after int64
	for {
		waiting, err := v.pendingEvents(ctx, channel, after)
		if err != nil {
			return errors.Join(failed, fmt.Errorf("replay: %w", err))
		}
		for _, w := range waiting {
			after = w.row
			uid, _, err := v.ingest(ctx, channel, w.Event, w.Raw, v.merchant(channel))
			if err != nil {
				failed = errors.Join(failed, err)
				continue
			}
			v.notify(uid)
		}
		if len(waiting) < batchLimit {
			return failed
		}
	}
}

func (v *Service) merchant(channel string) bool {
	c, err := v.channel(channel)
	if err != nil {
		return false
	}
	_, ok := c.(Charger)
	return ok
}

func (v *Service) adminLog(ctx context.Context, actor, action, target string) error {
	return v.tx(ctx, func(tx *sql.Tx) error { return v.audit(ctx, tx, actor, action, target) })
}

// refUnused 检查流水号没有被别的单或别的金额用过；同一张单同样金额的重复提交放行。
func (v *Service) refUnused(ctx context.Context, channel, eventID, orderNo string, amountCents int64) error {
	var sealed []byte
	var handled sql.NullString
	err := v.db.QueryRowContext(ctx, "SELECT payload_enc,order_no FROM payment_events WHERE channel=? AND event_id=?",
		channel, eventID).Scan(&sealed, &handled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	used := handled.String
	// 多付会另建单，以当初提交的单号为准；原文过期清除后退回用处理结果。
	if sealed != nil {
		plain, err := v.keys.decrypt(sealed, "event:"+channel+":"+eventID)
		if err != nil {
			return err
		}
		var se storedEvent
		if err := json.Unmarshal([]byte(plain), &se); err != nil {
			return err
		}
		used = se.Event.OrderNo
		// 事件按编号去重，改了金额再提交不会记账：不能让操作人以为改好了。
		if se.Event.AmountCents != amountCents {
			return fmt.Errorf("%w: reference already used with amount %d", ErrConflict, se.Event.AmountCents)
		}
	}
	if used != orderNo {
		return fmt.Errorf("%w: reference already used by order %s", ErrConflict, used)
	}
	return nil
}

// ConfirmManual 是管理员确认线下收款。externalRef 是收款流水号，重复确认不会记两次。
func (v *Service) ConfirmManual(ctx context.Context, actor, orderNo, externalRef string, amountCents int64, currency string) error {
	o, err := v.order(ctx, orderNo)
	if err != nil {
		return err
	}
	if actor == "" || externalRef == "" || o.Channel != manualName {
		return fmt.Errorf("%w: manual confirmation", ErrInvalid)
	}
	if err := v.refUnused(ctx, manualName, "paid:"+externalRef, orderNo, amountCents); err != nil {
		return err
	}
	if err := v.adminLog(ctx, actor, fmt.Sprintf("confirm_payment %d %s ref=%s", amountCents, currency, externalRef), orderNo); err != nil {
		return err
	}
	return v.deliver(ctx, manualName, []Event{{ID: "paid:" + externalRef, Kind: EventPaid, OrderNo: orderNo,
		PaymentRef: externalRef, AmountCents: amountCents, Currency: currency}}, nil)
}

// Refund 经渠道原路退款；渠道不支持时返回 ErrInvalid，改用 RecordRefund 登记。
// refundedBefore 是操作人看到的已退累计额：与库里不符说明上一次退款其实成功了，拒绝再退。
func (v *Service) Refund(ctx context.Context, actor, orderNo string, refundedBefore, amountCents int64) error {
	o, err := v.order(ctx, orderNo)
	if err != nil {
		return err
	}
	c, err := v.channel(o.Channel)
	if err != nil {
		return err
	}
	r, ok := c.(Refunder)
	if !ok {
		return fmt.Errorf("%w: channel %q cannot refund", ErrInvalid, o.Channel)
	}
	if o.Refunded != refundedBefore {
		return fmt.Errorf("%w: refunded amount is now %d", ErrConflict, o.Refunded)
	}
	var paid int64
	err = v.db.QueryRowContext(ctx, "SELECT amount_cents FROM ledger WHERE order_no=? AND kind='income'", orderNo).Scan(&paid)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var charged bool
	if err := v.tx(ctx, func(tx *sql.Tx) (err error) {
		charged, err = openChargeback(ctx, tx, orderNo)
		return err
	}); err != nil {
		return err
	}
	if charged {
		return fmt.Errorf("%w: order has an open chargeback", ErrConflict)
	}
	if actor == "" || amountCents <= 0 || amountCents > paid-o.Refunded {
		return fmt.Errorf("%w: refund amount", ErrInvalid)
	}
	if err := v.adminLog(ctx, actor, "refund "+strconv.FormatInt(amountCents, 10), orderNo); err != nil {
		return err
	}
	call, cancel := context.WithTimeout(ctx, channelTimeout)
	defer cancel()
	// 键含已退累计额：同一笔退款重试用同一个键，下一笔部分退款换键。
	ev, err := r.Refund(call, o, amountCents, fmt.Sprintf("%s-r%d-%d", o.No, o.Refunded, amountCents))
	if err != nil {
		return fmt.Errorf("refund %s: %w", o.Channel, err)
	}
	return v.deliver(ctx, o.Channel, []Event{ev}, nil)
}

// RecordRefund 登记已在渠道外完成的退款。
func (v *Service) RecordRefund(ctx context.Context, actor, orderNo, externalRef string, amountCents int64) error {
	o, err := v.order(ctx, orderNo)
	if err != nil {
		return err
	}
	if actor == "" || externalRef == "" || amountCents <= 0 {
		return fmt.Errorf("%w: refund record", ErrInvalid)
	}
	if err := v.refUnused(ctx, o.Channel, "refunded:"+externalRef, orderNo, amountCents); err != nil {
		return err
	}
	var currency string
	err = v.db.QueryRowContext(ctx, "SELECT currency FROM ledger WHERE order_no=? AND kind='income'", orderNo).Scan(&currency)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: nothing was collected for this order", ErrConflict)
	} else if err != nil {
		return err
	}
	if err := v.adminLog(ctx, actor, fmt.Sprintf("record_refund %d ref=%s", amountCents, externalRef), orderNo); err != nil {
		return err
	}
	return v.deliver(ctx, o.Channel, []Event{{ID: "refunded:" + externalRef, Kind: EventRefunded, OrderNo: orderNo,
		MovementRef: externalRef, AmountCents: amountCents, Currency: currency}}, nil)
}

// ApproveReview 是管理员确认待核对单可以开通（款已入账）。
func (v *Service) ApproveReview(ctx context.Context, actor, orderNo string) error {
	var uid string
	err := v.tx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, "UPDATE orders SET status='paid' WHERE order_no=? AND status='review' RETURNING uid",
			orderNo).Scan(&uid)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: order under review", ErrNotFound)
		} else if err != nil {
			return err
		}
		if charged, err := openChargeback(ctx, tx, orderNo); err != nil {
			return err
		} else if charged {
			return fmt.Errorf("%w: order has an open chargeback", ErrConflict)
		}
		if err := v.audit(ctx, tx, actor, "approve_review", orderNo); err != nil {
			return err
		}
		return v.recompute(ctx, tx, uid)
	})
	if err == nil {
		v.notify(uid)
	}
	return err
}

// Grant 由管理员赠送一期套餐（试用、补偿）：生成一张 0 元已付订单，不经收款渠道。
func (v *Service) Grant(ctx context.Context, actor, uid, planCode string) error {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	no, now := fmt.Sprintf("G%X", raw), v.now().Unix()
	err := v.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO orders(order_no,uid,plan_code,months,days,traffic_limit,max_devices,amount_cents,currency,channel,status,created_at,paid_at)
			 SELECT ?,u.uid,p.plan_code,p.months,p.days,p.traffic_limit,p.max_devices,0,p.currency,?,?,?,?
			 FROM users u, plans p WHERE u.uid=? AND u.status='active' AND p.plan_code=?`,
			no, manualName, OrderPaid, now, now, uid, planCode)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errors.Join(err, ErrNotFound)
		}
		if err := v.audit(ctx, tx, actor, "grant "+planCode, uid); err != nil {
			return err
		}
		return v.recompute(ctx, tx, uid)
	})
	if err != nil {
		return fmt.Errorf("grant: %w", err)
	}
	v.notify(uid)
	return nil
}
