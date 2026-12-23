package pay

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"
)

// 事件处理结果，对应 payment_events.status。
const (
	eventReceived = "received" // 归属或前置事件未到，以后重放
	eventDone     = "done"
	eventReview   = "review"
)

const (
	// maxChargeFailures 次扣款失败后取消授权。
	maxChargeFailures = 3
	maxRawCallback    = 64 << 10
)

type storedEvent struct {
	Event Event
	Raw   []byte
}

func (e *Event) normalize() error {
	if e.MovementRef == "" {
		e.MovementRef = e.PaymentRef
	}
	if e.ID == "" {
		return fmt.Errorf("%w: event id", ErrInvalid)
	}
	switch e.Kind {
	case EventPaid, EventRefunded, EventDisputed, EventDisputeWon:
		if e.MovementRef == "" || e.AmountCents <= 0 || !rxCurrency.MatchString(e.Currency) {
			return fmt.Errorf("%w: money event without ref, amount or currency", ErrInvalid)
		}
	case EventFailed:
	case EventAgreementCanceled:
		if e.AgreementRef == "" {
			return fmt.Errorf("%w: agreement ref", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: event kind %q", ErrInvalid, e.Kind)
	}
	return nil
}

// ingest 记录并处理一个已验签的事件，返回受影响的账号（可能为空）。重复投递无副作用。
// merchant 表示该渠道由中台发起扣款：只有这类授权按失败次数自动取消。
func (s *Store) ingest(ctx context.Context, channel string, ev Event, raw []byte, merchant bool) (uid, status string, err error) {
	if ev.At.IsZero() {
		ev.At = s.now()
	}
	if err := ev.normalize(); err != nil {
		return "", "", err
	}
	if len(raw) > maxRawCallback {
		raw = raw[:maxRawCallback]
	}
	blob, err := json.Marshal(storedEvent{ev, raw})
	if err != nil {
		return "", "", err
	}
	sealed, err := s.keys.encrypt(string(blob), "event:"+channel+":"+ev.ID)
	if err != nil {
		return "", "", err
	}
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO payment_events(channel,event_id,payload_enc,status,received_at) VALUES(?,?,?,?,?)
			 ON CONFLICT(channel,event_id) DO NOTHING`,
			channel, ev.ID, sealed, eventReceived, s.now().Unix()); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT status FROM payment_events WHERE channel=? AND event_id=?",
			channel, ev.ID).Scan(&status); err != nil {
			return err
		}
		if status != eventReceived {
			return nil
		}
		a := &applier{s: s, ctx: ctx, tx: tx, channel: channel, ev: ev, merchant: merchant}
		if status, err = a.apply(); err != nil {
			return err
		}
		uid = a.uid
		if uid != "" {
			if err := s.recompute(ctx, tx, uid); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, "UPDATE payment_events SET status=?, order_no=? WHERE channel=? AND event_id=?",
			status, sql.NullString{String: a.orderNo, Valid: a.orderNo != ""}, channel, ev.ID)
		return err
	})
	if err != nil {
		return "", "", fmt.Errorf("ingest %s %s: %w", channel, ev.Kind, err)
	}
	return uid, status, nil
}

type waitingEvent struct {
	storedEvent
	row int64
}

// pendingEvents 按到达顺序分页取出某渠道仍在等待归属的事件。
func (s *Store) pendingEvents(ctx context.Context, channel string, after int64) (out []waitingEvent, err error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT rowid,event_id,payload_enc FROM payment_events WHERE channel=? AND status=? AND payload_enc IS NOT NULL
		 AND rowid>? ORDER BY rowid LIMIT ?`, channel, eventReceived, after, batchLimit)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var w waitingEvent
		var id string
		var sealed []byte
		if err := rows.Scan(&w.row, &id, &sealed); err != nil {
			return nil, err
		}
		plain, err := s.keys.decrypt(sealed, "event:"+channel+":"+id)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(plain), &w.storedEvent); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

type agreement struct {
	id                 int64
	uid, ref, status   string
	planCode, currency string
	terms              Terms
	amount, canceledAt int64
}

// applier 在一个事务内处理一个事件（ADR-0035 状态迁移表）。
type applier struct {
	s        *Store
	ctx      context.Context
	tx       *sql.Tx
	channel  string
	ev       Event
	uid      string
	orderNo  string
	merchant bool
}

func (a *applier) apply() (string, error) {
	ag, err := a.agreement()
	if err != nil {
		return "", err
	}
	o, err := a.order()
	if err != nil {
		return "", err
	}
	// 续费回调常只带订单号：按订单找回它的授权，否则失败不计次、晚到的扣款也拦不住。
	if ag == nil && o != nil && o.Renewal && o.AgreementID != 0 {
		if ag, err = a.loadAgreement("id=?", o.AgreementID); err != nil {
			return "", err
		}
	}
	// 退款类事件带着另一个付款号时，它说的不是这张单（续费款的退款先于付款到达）。
	switch a.ev.Kind {
	case EventRefunded, EventDisputed, EventDisputeWon:
		if o != nil && a.ev.PaymentRef != "" && o.PaymentRef != "" && a.ev.PaymentRef != o.PaymentRef {
			o = nil
		}
	}
	if o != nil {
		a.uid, a.orderNo = o.UID, o.No
	}
	switch a.ev.Kind {
	case EventPaid:
		return a.paid(o, ag)
	case EventFailed:
		return a.failed(o, ag)
	case EventRefunded:
		return a.refunded(o)
	case EventDisputed:
		return a.disputed(o)
	case EventDisputeWon:
		return a.disputeWon(o)
	default: // EventAgreementCanceled
		if ag == nil {
			return eventReceived, nil
		}
		a.uid = ag.uid
		_, err := a.tx.ExecContext(a.ctx,
			"UPDATE agreements SET status='canceled', canceled_at=CASE canceled_at WHEN 0 THEN ? ELSE canceled_at END WHERE id=?",
			a.ev.At.Unix(), ag.id)
		return eventDone, err
	}
}

func (a *applier) agreement() (*agreement, error) {
	if a.ev.AgreementRef == "" {
		return nil, nil
	}
	return a.loadAgreement("channel=? AND agreement_ref=?", a.channel, a.ev.AgreementRef)
}

// loadAgreement 的 where 只能是本包内的常量。
func (a *applier) loadAgreement(where string, args ...any) (*agreement, error) {
	var g agreement
	err := a.tx.QueryRowContext(a.ctx,
		`SELECT id,uid,agreement_ref,status,plan_code,currency,months,days,traffic_limit,max_devices,amount_cents,canceled_at
		 FROM agreements WHERE `+where, args...).
		Scan(&g.id, &g.uid, &g.ref, &g.status, &g.planCode, &g.currency,
			&g.terms.Months, &g.terms.Days, &g.terms.TrafficLimit, &g.terms.MaxDevices, &g.amount, &g.canceledAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &g, err
}

// order 依次按付款号、订单号、结账单号找订单。
func (a *applier) order() (*Order, error) {
	for _, q := range []struct{ column, value string }{
		{"payment_ref", a.ev.PaymentRef}, {"order_no", a.ev.OrderNo}, {"checkout_ref", a.ev.CheckoutRef},
	} {
		if q.value == "" {
			continue
		}
		o, err := scanOrder(a.tx.QueryRowContext(a.ctx,
			"SELECT "+orderColumns+" FROM orders WHERE channel=? AND "+q.column+"=?", a.channel, q.value))
		if err == nil {
			return &o, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	return nil, nil
}

// book 记一笔账；同一渠道、类型、变动号只记一次，返回是否新记。
func (a *applier) book(kind string, amount int64, currency, orderNo string) (bool, error) {
	res, err := a.tx.ExecContext(a.ctx,
		`INSERT INTO ledger(kind,amount_cents,currency,order_no,channel,ref,operator,at,tax_cents,paid_amount,paid_currency)
		 VALUES(?,?,?,?,?,?,'system',?,?,?,?) ON CONFLICT(channel,kind,ref) DO NOTHING`,
		kind, amount, currency, sql.NullString{String: orderNo, Valid: orderNo != ""}, a.channel, a.ev.MovementRef,
		a.ev.At.Unix(), a.ev.TaxCents, a.ev.PaidAmount, a.ev.PaidCurrency)
	if err != nil {
		return false, fmt.Errorf("ledger %s: %w", kind, err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// newOrder 建一张续费单或待核对单。
func (a *applier) newOrder(o Order) (*Order, error) {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	o.No, o.Channel, o.CreatedAt = fmt.Sprintf("A%X", raw), a.channel, time.Unix(a.s.now().Unix(), 0).UTC()
	o.PaymentRef, o.CheckoutRef, o.CheckoutURL, o.ExpiresAt, o.Refunded = "", "", "", 0, 0
	_, err := a.tx.ExecContext(a.ctx,
		`INSERT INTO orders(order_no,uid,plan_code,months,days,traffic_limit,max_devices,amount_cents,currency,channel,
		 auto_renew,renewal,agreement_id,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		o.No, o.UID, o.PlanCode, o.Months, o.Days, o.TrafficLimit, o.MaxDevices, o.AmountCents, o.Currency, o.Channel,
		o.AutoRenew, o.Renewal, sql.NullInt64{Int64: o.AgreementID, Valid: o.AgreementID != 0}, o.Status, o.CreatedAt.Unix())
	if err != nil {
		return nil, fmt.Errorf("create order: %w", err)
	}
	return &o, nil
}

func unsettled(status string) bool { return status == OrderPending || status == "failed" }

func (a *applier) paid(o *Order, ag *agreement) (string, error) {
	var seen int
	if err := a.tx.QueryRowContext(a.ctx, "SELECT COUNT(*) FROM ledger WHERE channel=? AND kind='income' AND ref=?",
		a.channel, a.ev.MovementRef).Scan(&seen); err != nil {
		return "", err
	}
	if seen > 0 {
		return eventDone, nil // 同一笔付款的另一次通知
	}
	if o != nil && a.ev.PaymentRef != "" && o.PaymentRef == a.ev.PaymentRef && !unsettled(o.Status) {
		return eventDone, nil // 同一付款号换了变动号
	}
	var err error
	// 授权已存在且所指订单不是待付：续费（渠道续费回调常带着首单号）。
	if ag != nil && (o == nil || !unsettled(o.Status)) {
		if o, err = a.renewalOrder(ag); err != nil {
			return "", err
		}
	}
	if o == nil {
		return eventReceived, nil
	}
	a.uid, a.orderNo = o.UID, o.No

	extra := !unsettled(o.Status) // 已结订单又收到一笔钱：原单不动，另建待核对单
	if extra {
		dup := *o
		dup.Status, dup.Renewal, dup.AgreementID = "review", false, 0
		if o, err = a.newOrder(dup); err != nil {
			return "", err
		}
		a.orderNo = o.No
	}
	if _, err := a.book("income", a.ev.AmountCents, a.ev.Currency, o.No); err != nil {
		return "", err
	}
	if a.ev.FeeCents > 0 {
		currency := a.ev.FeeCurrency
		if currency == "" {
			currency = a.ev.Currency
		}
		if _, err := a.book("fee", a.ev.FeeCents, currency, o.No); err != nil {
			return "", err
		}
	}
	status := OrderPaid
	mismatch := a.ev.AmountCents != o.AmountCents || a.ev.Currency != o.Currency
	late := o.Renewal && ag != nil && ag.canceledAt > 0 && a.ev.At.Unix() > ag.canceledAt
	var account string
	if err := a.tx.QueryRowContext(a.ctx, "SELECT status FROM users WHERE uid=?", o.UID).Scan(&account); err != nil {
		return "", err
	}
	inactive := account != "active" // 停用或注销后旧结账单才被付款
	if extra || mismatch || late || inactive {
		status = "review"
	}
	var periodEnd int64
	if !a.ev.PeriodEnd.IsZero() {
		periodEnd = a.ev.PeriodEnd.Unix()
	}
	if _, err := a.tx.ExecContext(a.ctx, "UPDATE orders SET status=?, payment_ref=?, paid_at=?, period_end=? WHERE order_no=?",
		status, sql.NullString{String: a.ev.PaymentRef, Valid: a.ev.PaymentRef != ""}, a.ev.At.Unix(), periodEnd, o.No); err != nil {
		return "", fmt.Errorf("mark order: %w", err)
	}
	if status != OrderPaid {
		// 渠道侧的扣款授权不能留着继续扣：没记的记下并取消，续费单或账号不可用的直接取消。
		switch {
		case ag == nil && o.AutoRenew && a.ev.AgreementRef != "":
			if _, err := a.saveAgreement(o, "cancel_pending", a.s.now().Unix()); err != nil {
				return "", err
			}
		case ag != nil && (o.Renewal || inactive):
			if err := a.cancelOne(ag.id); err != nil {
				return "", err
			}
		}
		return eventReview, nil
	}
	return a.linkAgreement(o, ag)
}

// renewalOrder 返回该授权未结的续费单，没有则按授权快照新建。
func (a *applier) renewalOrder(ag *agreement) (*Order, error) {
	o, err := scanOrder(a.tx.QueryRowContext(a.ctx,
		"SELECT "+orderColumns+" FROM orders WHERE agreement_id=? AND renewal=1 AND status IN ('pending','failed')", ag.id))
	if err == nil {
		return &o, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return a.newOrder(Order{UID: ag.uid, PlanCode: ag.planCode, Terms: ag.terms, AmountCents: ag.amount,
		Currency: ag.currency, AutoRenew: true, Renewal: true, AgreementID: ag.id, Status: OrderPending})
}

// cancelLive 把账号的在用授权（except 除外）转为待取消；onlyPastDue 时只动扣款失败中的。
func (a *applier) cancelLive(uid string, except int64, onlyPastDue bool) error {
	_, err := a.tx.ExecContext(a.ctx,
		`UPDATE agreements SET status='cancel_pending', canceled_at=?
		 WHERE uid=? AND id<>? AND (status='past_due' OR (status='active' AND NOT ?))`,
		a.s.now().Unix(), uid, except, onlyPastDue)
	return err
}

// cancelOne 把一个在用授权转为待取消。
func (a *applier) cancelOne(id int64) error {
	_, err := a.tx.ExecContext(a.ctx,
		"UPDATE agreements SET status='cancel_pending', canceled_at=? WHERE id=? AND status IN ('active','past_due')",
		a.s.now().Unix(), id)
	return err
}

// saveAgreement 按订单快照建立授权；同一授权号再次授权时刷新条款。
func (a *applier) saveAgreement(o *Order, status string, canceledAt int64) (int64, error) {
	var id int64
	err := a.tx.QueryRowContext(a.ctx,
		`INSERT INTO agreements(uid,channel,agreement_ref,plan_code,months,days,traffic_limit,max_devices,
		 amount_cents,currency,status,canceled_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
		 ON CONFLICT(channel,agreement_ref) DO UPDATE SET plan_code=excluded.plan_code, months=excluded.months,
		   days=excluded.days, traffic_limit=excluded.traffic_limit, max_devices=excluded.max_devices,
		   amount_cents=excluded.amount_cents, currency=excluded.currency, status=excluded.status,
		   failures=0, canceled_at=excluded.canceled_at
		 RETURNING id`,
		o.UID, a.channel, a.ev.AgreementRef, o.PlanCode, o.Months, o.Days, o.TrafficLimit, o.MaxDevices,
		o.AmountCents, o.Currency, status, canceledAt, a.s.now().Unix()).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("save agreement: %w", err)
	}
	_, err = a.tx.ExecContext(a.ctx, "UPDATE orders SET agreement_id=? WHERE order_no=?", id, o.No)
	return id, err
}

func (a *applier) linkAgreement(o *Order, ag *agreement) (string, error) {
	switch {
	case o.Renewal && ag != nil: // 续费成功：past_due 恢复
		_, err := a.tx.ExecContext(a.ctx,
			"UPDATE agreements SET failures=0, status=CASE status WHEN 'past_due' THEN 'active' ELSE status END WHERE id=?", ag.id)
		return eventDone, err
	case o.AutoRenew && a.ev.AgreementRef != "":
		if ag != nil && ag.uid != o.UID {
			return eventReview, nil // 同一授权号出现在两个账号上
		}
		var keep int64
		if ag != nil {
			keep = ag.id
		}
		if err := a.cancelLive(o.UID, keep, false); err != nil {
			return "", err
		}
		_, err := a.saveAgreement(o, "active", 0)
		return eventDone, err
	default: // 手动付清：扣款失败中的旧授权不再重试
		return eventDone, a.cancelLive(o.UID, 0, true)
	}
}

func (a *applier) failed(o *Order, ag *agreement) (string, error) {
	if o != nil && o.Renewal && o.Status == "failed" {
		return eventDone, nil // 这次扣款的失败已经计过
	}
	if o != nil && o.Status == OrderPending {
		if _, err := a.tx.ExecContext(a.ctx, "UPDATE orders SET status='failed' WHERE order_no=?", o.No); err != nil {
			return "", err
		}
	}
	if ag == nil {
		if o == nil {
			return eventReceived, nil
		}
		return eventDone, nil
	}
	a.uid = ag.uid
	var lastPaid int64
	if err := a.tx.QueryRowContext(a.ctx,
		"SELECT COALESCE(MAX(paid_at),0) FROM orders WHERE agreement_id=?", ag.id).Scan(&lastPaid); err != nil {
		return "", err
	}
	if a.ev.At.Unix() < lastPaid || (ag.status != "active" && ag.status != "past_due") {
		return eventDone, nil
	}
	limit := maxChargeFailures
	if !a.merchant {
		limit = math.MaxInt32 // 渠道发起型的重试与终止由渠道决定
	}
	_, err := a.tx.ExecContext(a.ctx, `UPDATE agreements SET failures=failures+1,
		status=CASE WHEN failures+1>=? THEN 'cancel_pending' ELSE 'past_due' END,
		canceled_at=CASE WHEN failures+1>=? THEN ? ELSE 0 END WHERE id=?`,
		limit, limit, a.ev.At.Unix(), ag.id)
	return eventDone, err
}

// collected 判断订单是否收到过钱（退款、拒付的前提）。
func collected(o *Order) bool { return o != nil && !unsettled(o.Status) }

// income 返回订单实际入账的金额与币种；退款、拒付以它为准，而不是标价。
func (a *applier) income(orderNo string) (amount int64, currency string, err error) {
	err = a.tx.QueryRowContext(a.ctx,
		"SELECT amount_cents,currency FROM ledger WHERE order_no=? AND kind='income'", orderNo).Scan(&amount, &currency)
	return amount, currency, err
}

// openChargeback 判断订单是否有尚未冲回的拒付。
func openChargeback(ctx context.Context, tx *sql.Tx, orderNo string) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(CASE kind WHEN 'chargeback' THEN 1 WHEN 'chargeback_reversal' THEN -1 END),0)
		 FROM ledger WHERE order_no=?`, orderNo).Scan(&n)
	return n > 0, err
}

func (a *applier) refunded(o *Order) (string, error) {
	if !collected(o) {
		return eventReceived, nil
	}
	paid, currency, err := a.income(o.No)
	if err != nil {
		return "", err
	}
	if a.ev.Currency != currency {
		return eventReview, nil
	}
	added, err := a.book("refund", a.ev.AmountCents, a.ev.Currency, o.No)
	if err != nil || !added {
		return eventDone, err
	}
	total := min(o.Refunded+a.ev.AmountCents, paid)
	full := total == paid
	status := o.Status
	switch {
	case o.Status == "disputed":
	case full:
		status = "refunded"
	case o.Status != "review":
		status = "partial_refund"
	}
	if _, err := a.tx.ExecContext(a.ctx, "UPDATE orders SET refunded_cents=?, status=? WHERE order_no=?",
		total, status, o.No); err != nil {
		return "", err
	}
	if full && o.AgreementID != 0 {
		if err := a.cancelOne(o.AgreementID); err != nil {
			return "", err
		}
	}
	// 到期日因这次退款缩到过去时取消自动续费，否则下一轮立即按全价再扣。
	var before, after int64
	const expiry = "SELECT expire_at FROM users WHERE uid=?"
	if err := a.tx.QueryRowContext(a.ctx, expiry, o.UID).Scan(&before); err != nil {
		return "", err
	}
	if err := a.s.recompute(a.ctx, a.tx, o.UID); err != nil {
		return "", err
	}
	if err := a.tx.QueryRowContext(a.ctx, expiry, o.UID).Scan(&after); err != nil {
		return "", err
	}
	if after < before && after <= a.s.now().Unix() {
		return eventDone, a.cancelLive(o.UID, 0, false)
	}
	return eventDone, nil
}

func (a *applier) disputed(o *Order) (string, error) {
	if !collected(o) {
		return eventReceived, nil
	}
	added, err := a.book("chargeback", a.ev.AmountCents, a.ev.Currency, o.No)
	if err != nil || !added {
		return eventDone, err
	}
	// 待核对单保持 review：胜诉后仍要人工确认，不能直接开通。
	if o.Status != "review" {
		if _, err := a.tx.ExecContext(a.ctx, "UPDATE orders SET status='disputed' WHERE order_no=?", o.No); err != nil {
			return "", err
		}
	}
	return eventDone, a.cancelLive(o.UID, 0, false)
}

func (a *applier) disputeWon(o *Order) (string, error) {
	if o == nil {
		return eventReceived, nil
	}
	charged, err := openChargeback(a.ctx, a.tx, o.No)
	if err != nil {
		return "", err
	}
	if !charged {
		return eventReceived, nil
	}
	added, err := a.book("chargeback_reversal", a.ev.AmountCents, a.ev.Currency, o.No)
	if err != nil || !added || o.Status != "disputed" {
		return eventDone, err
	}
	paid, _, err := a.income(o.No)
	if err != nil {
		return "", err
	}
	status := OrderPaid
	if o.Refunded >= paid {
		status = "refunded"
	} else if o.Refunded > 0 {
		status = "partial_refund"
	}
	_, err = a.tx.ExecContext(a.ctx, "UPDATE orders SET status=? WHERE order_no=?", status, o.No)
	return eventDone, err
}
