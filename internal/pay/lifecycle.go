package pay

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	chargeRetry      = day
	syncWindow       = 7 * day
	payloadRetention = 180 * day
	batchLimit       = 200
	reconcileEvery   = day
	reconcileWindow  = 3 * day
	reconcileRetry   = time.Hour
)

type dueAgreement struct {
	id                int64
	uid, channel, ref string
}

func (v *Service) agreementsWhere(ctx context.Context, where string, args ...any) (out []dueAgreement, err error) {
	rows, err := v.db.QueryContext(ctx,
		"SELECT id,uid,channel,agreement_ref FROM agreements WHERE "+where+" ORDER BY id LIMIT "+fmt.Sprint(batchLimit), args...)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var a dueAgreement
		if err := rows.Scan(&a.id, &a.uid, &a.channel, &a.ref); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// cancelPending 向渠道取消待取消的授权；失败的留待下次。
func (v *Service) cancelPending(ctx context.Context, where string, args ...any) error {
	list, err := v.agreementsWhere(ctx, "status='cancel_pending' AND "+where, args...)
	if err != nil {
		return fmt.Errorf("cancel agreements: %w", err)
	}
	var failed error
	for _, a := range list {
		c, err := v.channel(a.channel)
		if err == nil {
			canceler, ok := c.(Canceler)
			if !ok {
				err = fmt.Errorf("%w: channel %q cannot cancel", ErrInvalid, a.channel)
			} else {
				call, cancel := context.WithTimeout(ctx, channelTimeout)
				err = canceler.Cancel(call, a.ref)
				cancel()
			}
		}
		if err == nil {
			_, err = v.db.ExecContext(ctx, "UPDATE agreements SET status='canceled' WHERE id=?", a.id)
		}
		if err != nil {
			failed = errors.Join(failed, fmt.Errorf("cancel agreement %d: %w", a.id, err))
		}
	}
	return failed
}

func (v *Service) markCancel(ctx context.Context, tx *sql.Tx, uid string) error {
	_, err := tx.ExecContext(ctx,
		"UPDATE agreements SET status='cancel_pending', canceled_at=? WHERE uid=? AND status IN ('active','past_due')",
		v.now().Unix(), uid)
	return err
}

// CancelAutoRenew 取消账号的自动续费，立即停止宽限；渠道调用失败时返回错误，稍后自动重试。
func (v *Service) CancelAutoRenew(ctx context.Context, uid string) error {
	if err := v.tx(ctx, func(tx *sql.Tx) error { return v.markCancel(ctx, tx, uid) }); err != nil {
		return err
	}
	v.notify(uid)
	return pendingErr(v.cancelPending(ctx, "uid=?", uid))
}

// pendingErr 标明“本地已生效，只是渠道侧的取消还要重试”。
func pendingErr(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrCancelPending, err)
}

// ForceCanceled 用于渠道已失效、只能在渠道侧人工终止的授权。
func (v *Service) ForceCanceled(ctx context.Context, actor, uid string) error {
	return v.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE agreements SET status='canceled' WHERE uid=? AND status='cancel_pending'", uid); err != nil {
			return err
		}
		return v.audit(ctx, tx, actor, "force_cancel_agreements", uid)
	})
}

// notAdmin 拒绝停用、注销管理员账号：停掉就没有人能登录控制台恢复。
func notAdmin(ctx context.Context, tx *sql.Tx, uid string) error {
	var admin bool
	err := tx.QueryRowContext(ctx, "SELECT admin FROM users WHERE uid=?", uid).Scan(&admin)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if admin {
		return fmt.Errorf("%w: administrator account", ErrConflict)
	}
	return nil
}

// SetDisabled 停用立即生效；自动续费同时取消（取消失败不阻塞停用）。
func (v *Service) SetDisabled(ctx context.Context, actor, uid string, disabled bool) error {
	status := "active"
	if disabled {
		status = "disabled"
	}
	err := v.tx(ctx, func(tx *sql.Tx) error {
		if err := notAdmin(ctx, tx, uid); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, "UPDATE users SET status=? WHERE uid=? AND status<>'closed'", status, uid)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errors.Join(err, ErrNotFound)
		}
		if disabled {
			if err := v.markCancel(ctx, tx, uid); err != nil {
				return err
			}
		}
		return v.audit(ctx, tx, actor, "set_status "+status, uid)
	})
	if err != nil {
		return fmt.Errorf("set disabled: %w", err)
	}
	v.notify(uid)
	return pendingErr(v.cancelPending(ctx, "uid=?", uid))
}

// CloseAccount 注销并匿名化：保留 uid、订单与账本。授权未取消完或有待核对订单时拒绝。
func (v *Service) CloseAccount(ctx context.Context, actor, uid string) error {
	// 先查能不能注销：有待处理的单就别把自动续费停了
	if err := v.tx(ctx, func(tx *sql.Tx) error {
		if err := notAdmin(ctx, tx, uid); err != nil {
			return err
		}
		var open int
		if err := tx.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM orders WHERE uid=? AND status IN ('review','disputed')", uid).Scan(&open); err != nil {
			return err
		}
		if open > 0 {
			return fmt.Errorf("%w: unfinished agreements or orders", ErrConflict)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("close account: %w", err)
	}
	if err := v.CancelAutoRenew(ctx, uid); err != nil {
		return err
	}
	err := v.tx(ctx, func(tx *sql.Tx) error {
		var open int
		if err := tx.QueryRowContext(ctx,
			`SELECT (SELECT COUNT(*) FROM agreements WHERE uid=?1 AND status<>'canceled')
			      + (SELECT COUNT(*) FROM orders WHERE uid=?1 AND status IN ('review','disputed'))`, uid).Scan(&open); err != nil {
			return err
		}
		if open > 0 {
			return fmt.Errorf("%w: unfinished agreements or orders", ErrConflict)
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE users SET status='closed', username=NULL, email_enc=NULL, email_idx=NULL, phone_enc=NULL,
			 phone_idx=NULL, password_hash=NULL, expire_at=0, terms_until=0 WHERE uid=? AND status<>'closed'`, uid)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errors.Join(err, ErrNotFound)
		}
		if _, err := tx.ExecContext(ctx,
			"UPDATE payment_events SET payload_enc=NULL WHERE order_no IN (SELECT order_no FROM orders WHERE uid=?)", uid); err != nil {
			return err
		}
		return v.audit(ctx, tx, actor, "close_account", uid)
	})
	if err != nil {
		return fmt.Errorf("close account: %w", err)
	}
	v.notify(uid)
	return nil
}

// chargeDue 为“中台发起”型授权扣到期款。先落库再调用渠道：结果不明时下次用同一个幂等键。
func (v *Service) chargeDue(ctx context.Context) error {
	list, err := v.agreementsWhere(ctx, "status IN ('active','past_due') AND next_charge_at>0 AND next_charge_at<=?", v.now().Unix())
	if err != nil {
		return fmt.Errorf("charge due: %w", err)
	}
	var failed error
	for _, a := range list {
		c, err := v.channel(a.channel)
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		if charger, ok := c.(Charger); ok {
			if err := v.charge(ctx, charger, a); err != nil {
				failed = errors.Join(failed, fmt.Errorf("charge agreement %d: %w", a.id, err))
			}
		}
	}
	return failed
}

func (v *Service) charge(ctx context.Context, charger Charger, a dueAgreement) error {
	var o *Order
	var attempt int
	unknown := false
	err := v.tx(ctx, func(tx *sql.Tx) error {
		var expire int64
		if err := tx.QueryRowContext(ctx, "SELECT expire_at FROM users WHERE uid=? AND status='active'", a.uid).Scan(&expire); err != nil {
			return err
		}
		if expire > v.now().Unix() { // 别处已续上，顺延
			_, err := tx.ExecContext(ctx, "UPDATE agreements SET next_charge_at=? WHERE id=?", expire, a.id)
			return err
		}
		ap := &applier{s: v.Store, ctx: ctx, tx: tx, channel: a.channel, ev: Event{AgreementRef: a.ref}}
		g, err := ap.agreement()
		if err != nil || g == nil || (g.status != "active" && g.status != "past_due") {
			return err
		}
		if o, err = ap.renewalOrder(g); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT charge_attempt FROM orders WHERE order_no=?", o.No).Scan(&attempt); err != nil {
			return err
		}
		unknown = attempt > 0 && o.Status == OrderPending
		if !unknown {
			attempt++
			o.Status = OrderPending
		}
		if _, err := tx.ExecContext(ctx, "UPDATE orders SET status='pending', charge_attempt=? WHERE order_no=?", attempt, o.No); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE agreements SET next_charge_at=? WHERE id=?", v.now().Add(chargeRetry).Unix(), a.id)
		return err
	})
	if err != nil || o == nil {
		return err
	}
	call, cancel := context.WithTimeout(ctx, channelTimeout)
	defer cancel()
	if q, ok := charger.(Querier); ok && unknown {
		events, err := q.Query(call, *o)
		if err != nil {
			return err
		}
		if err := v.deliver(ctx, a.channel, events, nil); err != nil {
			return err
		}
		// 查到的只是旧消息、本单仍未结时，用原键继续扣。
		if current, err := v.order(ctx, o.No); err != nil || current.Status != OrderPending {
			return err
		}
	}
	events, err := charger.Charge(call, a.ref, *o, fmt.Sprintf("%s-%d", o.No, attempt))
	if err != nil {
		return err
	}
	return v.deliver(ctx, a.channel, events, nil)
}

func (v *Service) strings(ctx context.Context, query string, args ...any) (out []string, err error) {
	rows, err := v.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// syncPending 向渠道查询近期未结订单，补回丢失的回调。
func (v *Service) syncPending(ctx context.Context) error {
	numbers, err := v.strings(ctx,
		`SELECT order_no FROM orders WHERE status='pending' AND (checkout_ref IS NOT NULL OR charge_attempt>0) AND created_at>?
		 ORDER BY created_at DESC LIMIT ?`, v.now().Add(-syncWindow).Unix(), batchLimit)
	if err != nil {
		return err
	}
	var failed error
	for _, no := range numbers {
		o, err := v.order(ctx, no)
		if err != nil {
			return err
		}
		c, err := v.channel(o.Channel)
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		q, ok := c.(Querier)
		if !ok {
			continue
		}
		call, cancel := context.WithTimeout(ctx, channelTimeout)
		events, err := q.Query(call, o)
		cancel()
		if err == nil {
			err = v.deliver(ctx, o.Channel, events, nil)
		}
		if err != nil {
			failed = errors.Join(failed, fmt.Errorf("sync order %s: %w", no, err))
		}
	}
	return failed
}

// refreshTerms 在账号跨过下一张单的起点时刷新缓存的权益。
func (v *Service) refreshTerms(ctx context.Context) error {
	uids, err := v.strings(ctx, "SELECT uid FROM users WHERE terms_until>0 AND terms_until<=? LIMIT ?", v.now().Unix(), batchLimit)
	if err != nil {
		return err
	}
	for _, uid := range uids {
		if err := v.tx(ctx, func(tx *sql.Tx) error { return v.recompute(ctx, tx, uid) }); err != nil {
			return err
		}
		v.notify(uid)
	}
	return nil
}

// reconcileDue 每天对有流水接口的渠道核对一次最近几天；对不上的笔数作为错误报出。
func (v *Service) reconcileDue(ctx context.Context) error {
	now := v.now()
	if now.Sub(v.reconciled) < reconcileEvery {
		return nil
	}
	v.reconciled = now
	v.mu.RLock()
	var names []string
	for name, c := range v.channels {
		if _, ok := c.(Lister); ok {
			names = append(names, name)
		}
	}
	v.mu.RUnlock()
	var failed error
	for _, name := range names {
		// 上界放宽一分钟：刚记的账和时钟略快的渠道也算在内。
		counts, err := v.Reconcile(ctx, name, now.Add(-reconcileWindow), now.Add(time.Minute))
		if err != nil {
			v.reconciled = now.Add(reconcileRetry - reconcileEvery) // 调用失败：过一会儿再试，不等一天
			failed = errors.Join(failed, err)
			continue
		}
		if bad := counts["missing_local"] + counts["missing_gateway"] + counts["amount_mismatch"]; bad > 0 {
			failed = errors.Join(failed, fmt.Errorf("reconcile %s: %d unmatched: %v", name, bad, counts))
		}
	}
	return failed
}

// Maintain 执行一轮定时任务；由调用方按固定间隔调用，任一项失败不影响其他项。
func (v *Service) Maintain(ctx context.Context) error {
	errs := []error{
		v.cancelPending(ctx, "1=1"),
		v.syncPending(ctx),
		v.chargeDue(ctx),
		v.refreshTerms(ctx),
		v.reconcileDue(ctx),
	}
	names, err := v.strings(ctx, "SELECT DISTINCT channel FROM payment_events WHERE status='received'")
	errs = append(errs, err)
	for _, name := range names {
		errs = append(errs, v.replay(ctx, name))
	}
	_, err = v.db.ExecContext(ctx, "UPDATE payment_events SET payload_enc=NULL WHERE payload_enc IS NOT NULL AND received_at<?",
		v.now().Add(-payloadRetention).Unix())
	return errors.Join(append(errs, err)...)
}

var ledgerKinds = map[Kind]string{
	EventPaid: "income", EventRefunded: "refund", EventDisputed: "chargeback", EventDisputeWon: "chargeback_reversal",
}

// Reconcile 用渠道流水逐笔核对账本；本地缺的记录在案并补处理。返回各结果的笔数。
func (v *Service) Reconcile(ctx context.Context, channel string, from, to time.Time) (map[string]int, error) {
	c, err := v.channel(channel)
	if err != nil {
		return nil, err
	}
	lister, ok := c.(Lister)
	if !ok {
		return nil, fmt.Errorf("%w: channel %q has no statement", ErrInvalid, channel)
	}
	call, cancel := context.WithTimeout(ctx, channelTimeout)
	defer cancel()
	events, err := lister.Transactions(call, from, to)
	if err != nil {
		return nil, fmt.Errorf("reconcile %s: %w", channel, err)
	}
	run, counts, seen := v.now().Unix(), map[string]int{}, map[string]bool{}
	record := func(key, orderNo, result string) error {
		counts[result]++
		_, err := v.db.ExecContext(ctx,
			`INSERT INTO recon_items(run_at,channel,gateway_ref,order_no,result) VALUES(?,?,?,?,?)
			 ON CONFLICT(run_at,channel,gateway_ref) DO UPDATE SET result=excluded.result`,
			run, channel, key, sql.NullString{String: orderNo, Valid: orderNo != ""}, result)
		return err
	}
	var missing []Event
	for _, ev := range events {
		kind, money := ledgerKinds[ev.Kind]
		if !money {
			continue
		}
		if ev.MovementRef == "" {
			ev.MovementRef = ev.PaymentRef
		}
		key := kind + ":" + ev.MovementRef
		seen[key] = true
		var amount int64
		var currency string
		var orderNo sql.NullString
		err := v.db.QueryRowContext(ctx, "SELECT amount_cents,currency,order_no FROM ledger WHERE channel=? AND kind=? AND ref=?",
			channel, kind, ev.MovementRef).Scan(&amount, &currency, &orderNo)
		result := "matched"
		switch {
		case errors.Is(err, sql.ErrNoRows):
			result = "missing_local"
			missing = append(missing, ev)
		case err != nil:
			return nil, err
		case amount != ev.AmountCents || currency != ev.Currency:
			result = "amount_mismatch"
		}
		if err := record(key, orderNo.String, result); err != nil {
			return nil, err
		}
	}
	local, err := v.strings(ctx,
		`SELECT kind||':'||ref FROM ledger WHERE channel=? AND kind IN ('income','refund','chargeback','chargeback_reversal')
		 AND at>=? AND at<?`, channel, from.Unix(), to.Unix())
	if err != nil {
		return nil, err
	}
	for _, key := range local {
		if !seen[key] {
			if err := record(key, "", "missing_gateway"); err != nil {
				return nil, err
			}
		}
	}
	return counts, v.deliver(ctx, channel, missing, nil)
}
