package pay

// 控制台与用户中心用的只读查询。列表一律分页。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// MaxPage 是列表单页上限。
const MaxPage = 200

func page(limit, offset int) (int, int) {
	if limit <= 0 || limit > MaxPage {
		limit = MaxPage
	}
	return limit, max(offset, 0)
}

// Profile 是账号资料与当前权益。注销账号只剩 uid 与状态。
type Profile struct {
	UID, Username, Email, Phone, Status string
	Admin                               bool
	PlanCode                            string
	PaidUntil, TrafficLimit             int64
	MaxDevices                          int
	AutoRenew                           string // 在用授权的状态；空 = 没有
	CreatedAt                           int64
}

const profileColumns = `u.uid,u.username,u.email_enc,u.phone_enc,u.status,u.admin,u.plan_code,u.expire_at,
 u.traffic_limit,u.max_devices,u.created_at,
 (SELECT a.status FROM agreements a WHERE a.uid=u.uid AND a.status<>'canceled' ORDER BY a.id DESC LIMIT 1)`

func (s *Store) scanProfile(row interface{ Scan(...any) error }) (Profile, error) {
	var p Profile
	var name, plan, renew sql.NullString
	var email, phone []byte
	err := row.Scan(&p.UID, &name, &email, &phone, &p.Status, &p.Admin, &plan, &p.PaidUntil,
		&p.TrafficLimit, &p.MaxDevices, &p.CreatedAt, &renew)
	if err != nil {
		return Profile{}, err
	}
	p.Username, p.PlanCode, p.AutoRenew = name.String, plan.String, renew.String
	if email != nil {
		if p.Email, err = s.keys.decrypt(email, "email:"+p.UID); err != nil {
			return Profile{}, err
		}
	}
	if phone != nil {
		if p.Phone, err = s.keys.decrypt(phone, "phone:"+p.UID); err != nil {
			return Profile{}, err
		}
	}
	return p, nil
}

// Profile 读一个账号。
func (s *Store) Profile(ctx context.Context, uid string) (Profile, error) {
	p, err := s.scanProfile(s.db.QueryRowContext(ctx, "SELECT "+profileColumns+" FROM users u WHERE u.uid=?", uid))
	if errors.Is(err, sql.ErrNoRows) {
		return p, fmt.Errorf("%w: account", ErrNotFound)
	}
	return p, err
}

// Profiles 按注册时间倒序列账号。
func (s *Store) Profiles(ctx context.Context, limit, offset int) (out []Profile, err error) {
	limit, offset = page(limit, offset)
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+profileColumns+" FROM users u ORDER BY u.created_at DESC, u.uid LIMIT ? OFFSET ?", limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list accounts: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		p, err := s.scanProfile(rows)
		if err != nil {
			return nil, fmt.Errorf("list accounts: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// AllOrders 按下单时间倒序列全部订单；status 为空 = 不筛选。
func (s *Store) AllOrders(ctx context.Context, status string, limit, offset int) (out []Order, err error) {
	limit, offset = page(limit, offset)
	rows, err := s.db.QueryContext(ctx, "SELECT "+orderColumns+
		" FROM orders WHERE ?1='' OR status=?1 ORDER BY created_at DESC, order_no LIMIT ?2 OFFSET ?3", status, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list orders: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		o, err := scanOrder(rows)
		if err != nil {
			return nil, fmt.Errorf("list orders: %w", err)
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// LedgerEntry 是账本一行。
type LedgerEntry struct {
	ID                         int64
	Kind                       string
	AmountCents, TaxCents      int64
	Currency, OrderNo, Channel string
	Ref, Operator              string
	PaidAmount, PaidCurrency   string
	At                         time.Time
}

// LedgerSum 是账本按币种与类型的合计。
type LedgerSum struct {
	Currency, Kind     string
	AmountCents, Count int64
}

// Ledger 返回账本最新的记录与全量合计。
func (s *Store) Ledger(ctx context.Context, limit, offset int) (entries []LedgerEntry, sums []LedgerSum, err error) {
	limit, offset = page(limit, offset)
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,kind,amount_cents,tax_cents,currency,order_no,channel,ref,operator,paid_amount,paid_currency,at
		 FROM ledger ORDER BY id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, nil, fmt.Errorf("ledger: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var e LedgerEntry
		var order, paid, paidCurrency sql.NullString
		var at int64
		if err := rows.Scan(&e.ID, &e.Kind, &e.AmountCents, &e.TaxCents, &e.Currency, &order, &e.Channel, &e.Ref,
			&e.Operator, &paid, &paidCurrency, &at); err != nil {
			return nil, nil, fmt.Errorf("ledger: %w", err)
		}
		e.OrderNo, e.PaidAmount, e.PaidCurrency, e.At = order.String, paid.String, paidCurrency.String, time.Unix(at, 0).UTC()
		entries = append(entries, e)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil { // 单连接：下一条查询前先归还
		return nil, nil, fmt.Errorf("ledger: %w", err)
	}
	totals, err := s.db.QueryContext(ctx,
		"SELECT currency,kind,SUM(amount_cents),COUNT(*) FROM ledger GROUP BY currency,kind ORDER BY currency,kind")
	if err != nil {
		return nil, nil, fmt.Errorf("ledger summary: %w", err)
	}
	defer func() { err = errors.Join(err, totals.Close()) }()
	for totals.Next() {
		var m LedgerSum
		if err := totals.Scan(&m.Currency, &m.Kind, &m.AmountCents, &m.Count); err != nil {
			return nil, nil, fmt.Errorf("ledger summary: %w", err)
		}
		sums = append(sums, m)
	}
	return entries, sums, totals.Err()
}
