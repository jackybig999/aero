package pay

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	// RenewGrace 是自动续费账号在到期后仍下发可用的时长，避免扣款回调晚到时断线。
	RenewGrace = 72 * time.Hour
	day        = 24 * time.Hour
)

// Entitlement 是账号当前权益。PaidUntil 给用户看；ServiceUntil 下发给节点（含自动续费宽限）。
type Entitlement struct {
	UID, Status, PlanCode   string
	Username                string // 注销后为空
	PaidUntil, ServiceUntil int64
	PeriodStart             int64
	TrafficLimit            int64
	MaxDevices              int
}

// Entitlement 读出账号缓存的权益。
func (s *Store) Entitlement(ctx context.Context, uid string) (Entitlement, error) {
	e := Entitlement{UID: uid}
	var plan, name sql.NullString
	var live int
	err := s.db.QueryRowContext(ctx,
		`SELECT status,username,plan_code,expire_at,period_start,traffic_limit,max_devices,
		 (SELECT COUNT(*) FROM agreements a WHERE a.uid=users.uid AND a.status IN ('active','past_due'))
		 FROM users WHERE uid=?`, uid).
		Scan(&e.Status, &name, &plan, &e.PaidUntil, &e.PeriodStart, &e.TrafficLimit, &e.MaxDevices, &live)
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	} else if err != nil {
		return e, fmt.Errorf("entitlement: %w", err)
	}
	e.Username, e.PlanCode, e.ServiceUntil = name.String, plan.String, e.PaidUntil
	if live > 0 && e.PaidUntil > 0 {
		e.ServiceUntil += int64(RenewGrace / time.Second)
	}
	return e, nil
}

// UIDs 列出全部账号（含停用与注销），供下发定时核对。
func (s *Store) UIDs(ctx context.Context) (uids []string, err error) {
	rows, err := s.db.QueryContext(ctx, "SELECT uid FROM users ORDER BY uid")
	if err != nil {
		return nil, fmt.Errorf("list accounts: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var uid string
		if err := rows.Scan(&uid); err != nil {
			return nil, fmt.Errorf("list accounts: %w", err)
		}
		uids = append(uids, uid)
	}
	return uids, rows.Err()
}

// addMonths 按日历月相加，目标月没有那一天时取该月最后一天。
func addMonths(t time.Time, months int) time.Time {
	out := t.AddDate(0, months, 0)
	if out.Day() != t.Day() {
		out = out.AddDate(0, 0, -out.Day())
	}
	return out
}

type segment struct {
	start, end time.Time
	code       string
	terms      Terms
}

// sameTier：限量与否、设备数都相同。
func sameTier(a, b Terms) bool {
	return (a.TrafficLimit == Unlimited) == (b.TrafficLimit == Unlimited) && a.MaxDevices == b.MaxDevices
}

// segments 按付款时间依次推算已付订单覆盖的时段。新单（含自动续费）立即生效；付款时还有一期在用时：
//   - 同档：并入这一期，到期顺延、流量叠加，起点不变（节点接着原用量计，用完的马上又能用）。
//   - 换档：从付款时起生效它自己的时长，原来这期没走完的部分接在它后面——新条款不套到原时长上，原时长也不丢。
func segments(ctx context.Context, tx *sql.Tx, uid string) (out []segment, err error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT plan_code,months,days,traffic_limit,max_devices,amount_cents,currency,refunded_cents,renewal,period_end,paid_at,
		 COALESCE((SELECT l.amount_cents FROM ledger l WHERE l.order_no=orders.order_no AND l.kind='income'),0),
		 COALESCE((SELECT l.currency FROM ledger l WHERE l.order_no=orders.order_no AND l.kind='income'),'')
		 FROM orders WHERE uid=? AND status IN ('paid','partial_refund') ORDER BY paid_at, rowid`, uid)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	var end time.Time
	for rows.Next() {
		var g segment
		var amount, refunded, periodEnd, paidAt, income int64
		var currency, incomeCurrency string
		var renewal bool
		if err := rows.Scan(&g.code, &g.terms.Months, &g.terms.Days, &g.terms.TrafficLimit, &g.terms.MaxDevices,
			&amount, &currency, &refunded, &renewal, &periodEnd, &paidAt, &income, &incomeCurrency); err != nil {
			return nil, err
		}
		paid := time.Unix(paidAt, 0).UTC()
		// 部分退款的保留比例按实收算；多付的差额退掉不缩短。
		kept := 1.0
		if refunded > 0 && income > 0 {
			base := income
			if incomeCurrency == currency {
				base = min(income, amount)
			}
			kept = min(1, float64(income-refunded)/float64(base))
		}
		if g.terms.TrafficLimit != Unlimited {
			g.terms.TrafficLimit = max(1, int64(float64(g.terms.TrafficLimit)*kept))
		}
		// stop 是从 from 起加上本单时长后的终点。
		stop := func(from time.Time) time.Time {
			to := addMonths(from, g.terms.Months).Add(time.Duration(g.terms.Days) * day)
			switch {
			case kept < 1:
				to = from.Add(time.Duration(float64(to.Sub(from)) * kept)).Truncate(time.Second)
			case periodEnd > to.Unix():
				to = time.Unix(periodEnd, 0).UTC()
			}
			return to
		}
		shift := func(from int, d time.Duration) {
			for i := from; i < len(out); i++ {
				out[i].start, out[i].end = out[i].start.Add(d), out[i].end.Add(d)
			}
		}

		cur := slices.IndexFunc(out, func(s segment) bool { return paid.Before(s.end) })
		switch {
		case cur < 0: // 没有在用的一期
			g.start = paid
			// 续费单在宽限期内付清也从原到期日起算。
			if renewal && !end.IsZero() && !paid.After(end.Add(RenewGrace)) {
				g.start = end
			}
			g.end = stop(g.start)
			out = append(out, g)
		case sameTier(out[cur].terms, g.terms):
			to := stop(out[cur].end)
			added := to.Sub(out[cur].end)
			out[cur].end, out[cur].code = to, g.code
			if g.terms.TrafficLimit != Unlimited {
				out[cur].terms.TrafficLimit += g.terms.TrafficLimit
			}
			shift(cur+1, added)
		default: // 换档
			g.start, g.end = paid, stop(paid)
			rest := out[cur]
			added := g.end.Sub(paid)
			rest.start, rest.end = g.end, rest.end.Add(added)
			shift(cur+1, added)
			out = slices.Replace(out, cur, cur+1, g, rest) // 原来这期已走过的部分不再需要
		}
		end = out[len(out)-1].end
	}
	return out, rows.Err()
}

// recompute 由订单重算账号行上缓存的权益。任何影响订单状态的事务都要调用它。
func (s *Store) recompute(ctx context.Context, tx *sql.Tx, uid string) error {
	list, err := segments(ctx, tx, uid)
	if err != nil {
		return fmt.Errorf("recompute: %w", err)
	}
	var plan sql.NullString
	var expire, start, until int64
	terms := Terms{TrafficLimit: Unlimited, MaxDevices: 1}
	if n := len(list); n > 0 {
		cur := n - 1
		for i, g := range list {
			if g.end.After(s.now()) {
				cur = i
				break
			}
		}
		g := list[cur]
		plan, terms = sql.NullString{String: g.code, Valid: true}, g.terms
		expire, start = list[n-1].end.Unix(), g.start.Unix()
		if cur < n-1 {
			until = g.end.Unix()
		}
	}
	if _, err := tx.ExecContext(ctx,
		"UPDATE users SET plan_code=?,expire_at=?,period_start=?,traffic_limit=?,max_devices=?,terms_until=? WHERE uid=?",
		plan, expire, start, terms.TrafficLimit, terms.MaxDevices, until, uid); err != nil {
		return fmt.Errorf("recompute: %w", err)
	}
	// 中台发起型在已付到期时扣下一期。扣款重试的时间由 chargeDue 另行推后。
	_, err = tx.ExecContext(ctx,
		"UPDATE agreements SET next_charge_at=? WHERE uid=? AND status='active'", expire, uid)
	return err
}
