package pay

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var (
	rxPlanCode = regexp.MustCompile(`^[a-z0-9_\-]{1,32}$`)
	rxCurrency = regexp.MustCompile(`^[A-Z]{3}$`)
)

// Unlimited 是“流量不限”的唯一写法。
const Unlimited = -1

// 订单状态。
const (
	OrderPending = "pending"
	OrderPaid    = "paid"
)

// Terms 是一笔购买得到的权益；下单时整份快照进订单，之后改套餐不影响它。
type Terms struct {
	Months, Days int
	TrafficLimit int64 // 字节；Unlimited 表示不限
	MaxDevices   int
}

// Plan 是一个可售套餐。下架用 OnSale=false，不删除。
type Plan struct {
	Code, Name string
	Terms
	PriceCents int64
	Currency   string
	OnSale     bool
	Sort       int
}

// Order 是订单快照。
type Order struct {
	No, UID, PlanCode string
	Terms
	AmountCents int64
	Currency    string
	Channel     string
	AutoRenew   bool
	Renewal     bool
	AgreementID int64
	Refunded    int64
	CheckoutRef string
	CheckoutURL string // 付款链接或说明
	ExpiresAt   int64  // 结账单过期时间（UTC 秒），0 = 不过期
	PaymentRef  string
	Status      string
	CreatedAt   time.Time
}

func (p Plan) validate() error {
	var bad string
	switch {
	case !rxPlanCode.MatchString(p.Code):
		bad = "plan code"
	case strings.TrimSpace(p.Name) == "" || len(p.Name) > 128:
		bad = "name"
	case p.Months < 0 || p.Months > 120 || p.Days < 0 || p.Days > 3660 || p.Months+p.Days == 0:
		bad = "duration"
	case p.TrafficLimit != Unlimited && p.TrafficLimit <= 0:
		bad = "traffic limit"
	case p.MaxDevices < 1 || p.MaxDevices > 100:
		bad = "max devices"
	case p.PriceCents < 0:
		bad = "price"
	case !rxCurrency.MatchString(p.Currency):
		bad = "currency"
	default:
		return nil
	}
	return fmt.Errorf("%w: %s", ErrInvalid, bad)
}

// SavePlan 新建或整行覆盖套餐，并在同一事务记审计。
func (s *Store) SavePlan(ctx context.Context, actor string, p Plan) error {
	if actor == "" {
		return fmt.Errorf("%w: actor", ErrInvalid)
	}
	if err := p.validate(); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO plans(plan_code,name,months,days,traffic_limit,max_devices,price_cents,currency,on_sale,sort)
			 VALUES(?,?,?,?,?,?,?,?,?,?)
			 ON CONFLICT(plan_code) DO UPDATE SET name=excluded.name, months=excluded.months, days=excluded.days,
			   traffic_limit=excluded.traffic_limit, max_devices=excluded.max_devices, price_cents=excluded.price_cents,
			   currency=excluded.currency, on_sale=excluded.on_sale, sort=excluded.sort`,
			p.Code, p.Name, p.Months, p.Days, p.TrafficLimit, p.MaxDevices, p.PriceCents, p.Currency, p.OnSale, p.Sort); err != nil {
			return fmt.Errorf("save plan: %w", err)
		}
		return s.audit(ctx, tx, actor, fmt.Sprintf("save_plan months=%d days=%d traffic=%d devices=%d price=%d %s on_sale=%t",
			p.Months, p.Days, p.TrafficLimit, p.MaxDevices, p.PriceCents, p.Currency, p.OnSale), p.Code)
	})
}

// Audit 记一条管理员操作；操作本身不改账务库时用（如换节点、重置链接）。
func (s *Store) Audit(ctx context.Context, actor, action, target string) error {
	if actor == "" {
		return fmt.Errorf("%w: actor", ErrInvalid)
	}
	return s.tx(ctx, func(tx *sql.Tx) error { return s.audit(ctx, tx, actor, action, target) })
}

func (s *Store) audit(ctx context.Context, tx *sql.Tx, actor, action, target string) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO audit_log(actor,action,target,at) VALUES(?,?,?,?)",
		actor, action, target, s.now().Unix())
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return nil
}

const planColumns = "plan_code,name,months,days,traffic_limit,max_devices,price_cents,currency,on_sale,sort"

func scanPlan(row interface{ Scan(...any) error }) (Plan, error) {
	var p Plan
	err := row.Scan(&p.Code, &p.Name, &p.Months, &p.Days, &p.TrafficLimit, &p.MaxDevices,
		&p.PriceCents, &p.Currency, &p.OnSale, &p.Sort)
	return p, err
}

// Plans 按 sort、编号返回套餐；onSaleOnly 用于用户下单页。
func (s *Store) Plans(ctx context.Context, onSaleOnly bool) (plans []Plan, err error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+planColumns+" FROM plans WHERE on_sale=1 OR ?=0 ORDER BY sort, plan_code", onSaleOnly)
	if err != nil {
		return nil, fmt.Errorf("list plans: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			return nil, fmt.Errorf("list plans: %w", err)
		}
		plans = append(plans, p)
	}
	return plans, rows.Err()
}

const orderColumns = "order_no,uid,plan_code,months,days,traffic_limit,max_devices,amount_cents,currency,channel,auto_renew,renewal,agreement_id,refunded_cents,checkout_ref,checkout_info,checkout_expires_at,payment_ref,status,created_at"

func scanOrder(row interface{ Scan(...any) error }) (Order, error) {
	var o Order
	var ref, info, payRef sql.NullString
	var agreement sql.NullInt64
	var created int64
	err := row.Scan(&o.No, &o.UID, &o.PlanCode, &o.Months, &o.Days, &o.TrafficLimit, &o.MaxDevices,
		&o.AmountCents, &o.Currency, &o.Channel, &o.AutoRenew,
		&o.Renewal, &agreement, &o.Refunded, &ref, &info, &o.ExpiresAt, &payRef, &o.Status, &created)
	o.CheckoutRef, o.CheckoutURL, o.PaymentRef, o.AgreementID = ref.String, info.String, payRef.String, agreement.Int64
	o.CreatedAt = time.Unix(created, 0).UTC()
	return o, err
}

// CreateOrder 为在用账号下一张待付订单。同一账号对同一套餐、渠道、条款与价格的待付订单只有一张：
// 重复点击返回原单，待付订单数因此有界。channel 是否启用、是否支持 autoRenew 由调用方（渠道注册表）判断。
func (s *Store) CreateOrder(ctx context.Context, uid, planCode, channel string, autoRenew bool) (Order, error) {
	if channel == "" {
		return Order{}, fmt.Errorf("%w: channel", ErrInvalid)
	}
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return Order{}, err
	}
	var o Order
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var one int
		err := tx.QueryRowContext(ctx, "SELECT 1 FROM users WHERE uid=? AND status='active'", uid).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: account", ErrNotFound)
		} else if err != nil {
			return err
		}
		p, err := scanPlan(tx.QueryRowContext(ctx,
			"SELECT "+planColumns+" FROM plans WHERE plan_code=? AND on_sale=1", planCode))
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: plan", ErrNotFound)
		} else if err != nil {
			return err
		}
		if p.PriceCents == 0 {
			return fmt.Errorf("%w: free plans are granted, not sold", ErrInvalid)
		}
		if !autoRenew {
			err := tx.QueryRowContext(ctx, "SELECT 1 FROM agreements WHERE uid=? AND status='active'", uid).Scan(&one)
			if err == nil {
				return fmt.Errorf("%w: cancel auto renewal first", ErrConflict)
			} else if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		o, err = scanOrder(tx.QueryRowContext(ctx,
			"SELECT "+orderColumns+` FROM orders WHERE uid=? AND status=? AND plan_code=? AND channel=? AND months=?
			 AND days=? AND traffic_limit=? AND max_devices=? AND amount_cents=? AND currency=? AND auto_renew=?
			 AND renewal=0 AND (checkout_expires_at=0 OR checkout_expires_at>?)`,
			uid, OrderPending, p.Code, channel, p.Months, p.Days, p.TrafficLimit, p.MaxDevices, p.PriceCents, p.Currency, autoRenew, s.now().Unix()))
		if !errors.Is(err, sql.ErrNoRows) {
			return err // 找到原单（nil）或查询出错
		}
		o = Order{
			No: fmt.Sprintf("A%X", raw), UID: uid, PlanCode: p.Code, Terms: p.Terms,
			AmountCents: p.PriceCents, Currency: p.Currency, Channel: channel,
			AutoRenew: autoRenew, Status: OrderPending, CreatedAt: time.Unix(s.now().Unix(), 0).UTC(),
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO orders(order_no,uid,plan_code,months,days,traffic_limit,max_devices,amount_cents,currency,channel,auto_renew,status,created_at)
			 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			o.No, o.UID, o.PlanCode, o.Months, o.Days, o.TrafficLimit, o.MaxDevices,
			o.AmountCents, o.Currency, o.Channel, o.AutoRenew, o.Status, o.CreatedAt.Unix())
		return err
	})
	if err != nil {
		return Order{}, fmt.Errorf("create order: %w", err)
	}
	return o, nil
}

// Orders 返回某账号的订单，新的在前。
func (s *Store) Orders(ctx context.Context, uid string) (orders []Order, err error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+orderColumns+" FROM orders WHERE uid=? ORDER BY created_at DESC, order_no", uid)
	if err != nil {
		return nil, fmt.Errorf("list orders: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		o, err := scanOrder(rows)
		if err != nil {
			return nil, fmt.Errorf("list orders: %w", err)
		}
		orders = append(orders, o)
	}
	return orders, rows.Err()
}
