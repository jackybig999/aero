package pay

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"
)

// mock 是只存在于测试里的渠道，实现全部能力。
type mock struct {
	expires   time.Time
	cancelErr error
	canceled  []string
	chargeFn  func(ref string, o Order, key string) ([]Event, error)
	keys      []string
	statement []Event
	checkouts int
	queryFn   func(o Order) []Event
}

func (*mock) Name() string { return "mock" }
func (m *mock) Checkout(_ context.Context, o Order) (Checkout, error) {
	m.checkouts++
	return Checkout{Ref: "co-" + o.No, Info: "https://pay.example.com/" + o.No, ExpiresAt: m.expires}, nil
}
func (*mock) ParseCallback(_ context.Context, r Request) ([]Event, Response, error) {
	if r.Header.Get("X-Sig") != "ok" {
		return nil, Response{}, errors.New("bad signature")
	}
	var events []Event
	err := json.Unmarshal(r.Body, &events)
	return events, Response{Status: http.StatusOK}, err
}
func (m *mock) Query(_ context.Context, o Order) ([]Event, error) {
	if m.queryFn == nil {
		return nil, nil
	}
	return m.queryFn(o), nil
}
func (m *mock) Cancel(_ context.Context, ref string) error {
	if m.cancelErr == nil {
		m.canceled = append(m.canceled, ref)
	}
	return m.cancelErr
}
func (m *mock) Charge(_ context.Context, ref string, o Order, key string) ([]Event, error) {
	m.keys = append(m.keys, key)
	return m.chargeFn(ref, o, key)
}
func (m *mock) Refund(_ context.Context, o Order, amount int64, key string) (Event, error) {
	return Event{ID: key, Kind: EventRefunded, OrderNo: o.No, MovementRef: key, AmountCents: amount, Currency: o.Currency}, nil
}
func (m *mock) Transactions(context.Context, time.Time, time.Time) ([]Event, error) {
	return m.statement, nil
}

type fixture struct {
	t         *testing.T
	v         *Service
	m         *mock
	clock     time.Time
	uid       string
	published int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	f := &fixture{t: t, m: &mock{}, clock: time.Date(2027, 1, 31, 12, 0, 0, 0, time.UTC)}
	s := open(t, t.TempDir())
	s.now = func() time.Time { return f.clock }
	v, err := NewService(ctx, s, func(string) { f.published++ })
	if err != nil {
		t.Fatal(err)
	}
	f.v = v
	v.channels["mock"] = f.m
	v.reconciled = f.clock.Add(10000 * day) // 模拟渠道的流水默认为空，定时对账另有专门用例
	f.ok(err)
	_, err = s.db.ExecContext(ctx, "INSERT INTO channels(channel,secrets_enc,enabled) VALUES('mock',x'00',1)")
	f.ok(err)
	f.ok(s.SavePlan(ctx, "admin", monthly()))
	f.uid = register(t, s, "erin")
	return f
}

func (f *fixture) ok(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) buy(autoRenew bool) Order {
	f.t.Helper()
	o, err := f.v.Buy(context.Background(), f.uid, "month", "mock", autoRenew)
	f.ok(err)
	return o
}

func (f *fixture) callback(events ...Event) {
	f.t.Helper()
	body, err := json.Marshal(events)
	f.ok(err)
	_, err = f.v.HandleCallback(context.Background(), "mock", Request{Header: http.Header{"X-Sig": {"ok"}}, Body: body})
	f.ok(err)
}

func (f *fixture) paid(o Order, ref, agreement string) Event {
	return Event{ID: "ev-" + ref, Kind: EventPaid, OrderNo: o.No, PaymentRef: ref, AgreementRef: agreement,
		AmountCents: o.AmountCents, Currency: o.Currency, At: f.clock}
}

func (f *fixture) refund(ref string, amount int64) Event {
	return Event{ID: "ev-r" + ref, Kind: EventRefunded, PaymentRef: ref, MovementRef: "r-" + ref + "-" + time.Duration(amount).String(),
		AmountCents: amount, Currency: "USD", At: f.clock}
}

func (f *fixture) ent() Entitlement {
	f.t.Helper()
	e, err := f.v.Entitlement(context.Background(), f.uid)
	f.ok(err)
	return e
}

func (f *fixture) count(query string) int {
	f.t.Helper()
	var n int
	f.ok(f.v.db.QueryRowContext(context.Background(), query).Scan(&n))
	return n
}

func (f *fixture) want(query string, n int) {
	f.t.Helper()
	if got := f.count(query); got != n {
		f.t.Errorf("%s = %d, want %d", query, got, n)
	}
}

func unix(year int, month time.Month, d int) int64 {
	return time.Date(year, month, d, 12, 0, 0, 0, time.UTC).Unix()
}

func TestPurchaseAndDuplicates(t *testing.T) {
	f := newFixture(t)
	o := f.buy(false)
	if again := f.buy(false); again.No != o.No || f.m.checkouts != 1 {
		t.Fatalf("一单一结账单: %+v checkouts=%d", again, f.m.checkouts)
	}
	f.callback(f.paid(o, "p1", ""))
	f.callback(f.paid(o, "p1", "")) // 同一事件
	dup := f.paid(o, "p1", "")
	dup.ID = "other-id" // 同一笔钱换了事件号
	f.callback(dup)
	// 1 月 31 日买一个月：到 2 月最后一天。
	if e := f.ent(); e.PaidUntil != unix(2027, 2, 28) || e.ServiceUntil != e.PaidUntil || e.PlanCode != "month" || f.published == 0 {
		t.Fatalf("ent=%+v", e)
	}
	f.want("SELECT COUNT(*) FROM ledger", 1)
	// 已付订单又收到另一笔钱：原单不动，另建待核对单，权益不变。
	before := f.ent()
	f.callback(f.paid(o, "p2", ""))
	f.want("SELECT COUNT(*) FROM orders WHERE status='paid'", 1)
	f.want("SELECT COUNT(*) FROM orders WHERE status='review'", 1)
	if f.ent() != before {
		t.Errorf("多付改变了权益: %+v", f.ent())
	}
	// 未到期续费从原到期日起算。
	second := f.buy(false)
	f.callback(f.paid(second, "p3", ""))
	if e := f.ent(); e.PaidUntil != unix(2027, 3, 28) {
		t.Errorf("续费到期=%s", time.Unix(e.PaidUntil, 0).UTC())
	}
}

func TestBadCallbackAndAmount(t *testing.T) {
	f := newFixture(t)
	o := f.buy(true)
	if _, err := f.v.HandleCallback(context.Background(), "mock", Request{Header: http.Header{}, Body: []byte("[]")}); !errors.Is(err, ErrAuth) {
		t.Fatalf("验签失败应拒绝: %v", err)
	}
	ev := f.paid(o, "p1", "sub-1")
	ev.AmountCents--
	f.callback(ev)
	f.want("SELECT COUNT(*) FROM orders WHERE status='review'", 1)
	if e := f.ent(); e.PaidUntil != 0 {
		t.Errorf("金额不符不应开通: %+v", e)
	}
	// 渠道侧授权已建立，必须取消。
	f.ok(f.v.Maintain(context.Background()))
	if len(f.m.canceled) != 1 {
		t.Errorf("canceled=%v", f.m.canceled)
	}
	f.ok(f.v.ApproveReview(context.Background(), "admin", o.No))
	if e := f.ent(); e.PaidUntil == 0 {
		t.Error("核对通过应开通")
	}
}

func TestGatewayRenewal(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	o := f.buy(true)
	f.callback(f.paid(o, "p1", "sub-1"))
	first := f.ent()
	if first.ServiceUntil != first.PaidUntil+int64(RenewGrace/time.Second) {
		t.Fatalf("应有宽限: %+v", first)
	}
	if _, err := f.v.Buy(ctx, f.uid, "month", "mock", false); !errors.Is(err, ErrConflict) {
		t.Errorf("自动续费中不能再下一次性订单: %v", err)
	}
	// 改价不影响已有授权；续费回调带着首单号；晚到一天仍接在原到期日后。
	p := monthly()
	p.PriceCents = 5000
	f.ok(f.v.SavePlan(ctx, "admin", p))
	f.clock = time.Unix(first.PaidUntil, 0).Add(day)
	f.callback(f.paid(o, "p2", "sub-1"))
	f.callback(f.paid(o, "p2", "sub-1"))
	if e := f.ent(); e.PaidUntil != unix(2027, 3, 28) {
		t.Errorf("续费到期=%s", time.Unix(e.PaidUntil, 0).UTC())
	}
	f.want("SELECT COUNT(*) FROM orders WHERE renewal=1 AND status='paid'", 1)
	f.want("SELECT COUNT(*) FROM ledger WHERE kind='income'", 2)

	// 扣款失败 → past_due，仍有宽限；重试成功恢复。
	f.clock = f.clock.Add(29 * day)
	f.callback(Event{ID: "fail-1", Kind: EventFailed, AgreementRef: "sub-1", At: f.clock})
	f.want("SELECT COUNT(*) FROM agreements WHERE status='past_due' AND failures=1", 1)
	f.clock = f.clock.Add(time.Hour)
	f.callback(f.paid(o, "p3", "sub-1"))
	f.want("SELECT COUNT(*) FROM agreements WHERE status='active' AND failures=0", 1)

	// 取消：宽限立即消失；取消前扣的钱照常开通，取消后扣的进核对。
	f.ok(f.v.CancelAutoRenew(ctx, f.uid))
	if e := f.ent(); e.ServiceUntil != e.PaidUntil {
		t.Errorf("取消后无宽限: %+v", e)
	}
	paidUntil := f.ent().PaidUntil
	early := f.paid(o, "p4", "sub-1")
	early.At = f.clock.Add(-time.Minute)
	f.callback(early)
	if f.ent().PaidUntil <= paidUntil {
		t.Error("取消前的扣款应开通")
	}
	paidUntil = f.ent().PaidUntil
	f.clock = f.clock.Add(time.Hour)
	f.callback(f.paid(o, "p5", "sub-1"))
	if f.ent().PaidUntil != paidUntil {
		t.Error("取消后的扣款不应开通")
	}
	f.want("SELECT COUNT(*) FROM orders WHERE status='review'", 1)
}

func TestOutOfOrderRefundAndDispute(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	o := f.buy(true)
	// 部分退款先到：暂存，付款入账后重放。
	f.callback(f.refund("p1", 333))
	f.want("SELECT COUNT(*) FROM payment_events WHERE status='received'", 1)
	f.callback(f.paid(o, "p1", "sub-1"))
	f.want("SELECT COUNT(*) FROM payment_events WHERE status='received'", 0)
	f.want("SELECT refunded_cents FROM orders", 333)
	full := unix(2027, 2, 28) - f.clock.Unix()
	if got := f.ent().PaidUntil - f.clock.Unix(); got >= full || got < full/2 {
		t.Errorf("部分退款应按比例缩短: %d/%d", got, full)
	}
	// 第二次部分退款记第二笔账；退满后撤销权益并取消授权。
	if err := f.v.Refund(ctx, "admin", o.No, 0, 666); !errors.Is(err, ErrConflict) {
		t.Errorf("已退额过期应拒绝: %v", err)
	}
	f.ok(f.v.Refund(ctx, "admin", o.No, 333, 666))
	f.want("SELECT COUNT(*) FROM ledger WHERE kind='refund'", 2)
	f.want("SELECT COUNT(*) FROM orders WHERE status='refunded'", 1)
	f.want("SELECT COUNT(*) FROM agreements WHERE status='canceled'", 0)
	f.want("SELECT COUNT(*) FROM agreements WHERE status='cancel_pending'", 1)
	if e := f.ent(); e.PaidUntil != 0 || e.ServiceUntil != 0 {
		t.Errorf("全额退款后: %+v", e)
	}

	second := f.buy(false)
	f.callback(f.paid(second, "p2", ""))
	dispute := Event{ID: "d1", Kind: EventDisputed, PaymentRef: "p2", MovementRef: "cb1", AmountCents: 999, Currency: "USD"}
	f.callback(dispute)
	if f.ent().PaidUntil != 0 {
		t.Error("拒付应停开通")
	}
	dispute.ID, dispute.Kind, dispute.MovementRef = "d2", EventDisputeWon, "cb1-won"
	f.callback(dispute)
	if f.ent().PaidUntil == 0 {
		t.Error("胜诉应恢复")
	}
}

func TestMerchantInitiatedCharge(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	o := f.buy(true)
	f.callback(f.paid(o, "p1", "tok-1"))
	f.ok(f.v.Maintain(ctx))
	if len(f.m.keys) != 0 {
		t.Fatalf("未到期不扣: %v", f.m.keys)
	}

	// 结果不明：下次用同一个幂等键，不新建订单。
	f.clock = time.Unix(f.ent().PaidUntil, 0)
	f.m.chargeFn = func(string, Order, string) ([]Event, error) { return nil, errors.New("timeout") }
	if err := f.v.Maintain(ctx); err == nil {
		t.Fatal("应报告扣款错误")
	}
	f.ok(f.v.Maintain(ctx)) // 24 小时内不重试
	f.clock = f.clock.Add(chargeRetry)
	_ = f.v.Maintain(ctx)
	if len(f.m.keys) != 2 || f.m.keys[0] != f.m.keys[1] {
		t.Fatalf("keys=%v", f.m.keys)
	}
	f.want("SELECT COUNT(*) FROM orders WHERE renewal=1", 1)

	// 明确失败换键；满三次取消授权。
	f.m.chargeFn = func(ref string, o Order, key string) ([]Event, error) {
		return []Event{{ID: "f-" + key, Kind: EventFailed, OrderNo: o.No, AgreementRef: ref, At: f.clock}}, nil
	}
	for range 4 {
		f.clock = f.clock.Add(chargeRetry)
		f.ok(f.v.Maintain(ctx))
	}
	if len(f.m.keys) != 5 || f.m.keys[3] == f.m.keys[4] {
		t.Errorf("keys=%v", f.m.keys)
	}
	f.want("SELECT COUNT(*) FROM orders WHERE renewal=1", 1)
	f.want("SELECT COUNT(*) FROM agreements WHERE status IN ('cancel_pending','canceled')", 1)
	f.ok(f.v.Maintain(ctx))
	f.want("SELECT COUNT(*) FROM agreements WHERE status='canceled'", 1)
}

func TestChargeSuccess(t *testing.T) {
	f := newFixture(t)
	o := f.buy(true)
	f.callback(f.paid(o, "p1", "tok-1"))
	f.clock = time.Unix(f.ent().PaidUntil, 0)
	f.m.chargeFn = func(ref string, o Order, key string) ([]Event, error) {
		ev := f.paid(o, "c-"+key, ref)
		return []Event{ev}, nil
	}
	f.ok(f.v.Maintain(context.Background()))
	f.ok(f.v.Maintain(context.Background()))
	if len(f.m.keys) != 1 || f.ent().PaidUntil != unix(2027, 3, 28) {
		t.Errorf("keys=%v ent=%+v", f.m.keys, f.ent())
	}
}

func TestDisableAndClose(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	o := f.buy(true)
	f.callback(f.paid(o, "p1", "sub-1"))
	f.m.cancelErr = errors.New("gateway gone")
	// 渠道取消失败：停用照样生效，注销被拒绝。
	if err := f.v.SetDisabled(ctx, "admin", f.uid, true); err == nil {
		t.Error("应报告取消失败")
	}
	if f.ent().Status != "disabled" {
		t.Errorf("ent=%+v", f.ent())
	}
	if err := f.v.CloseAccount(ctx, "admin", f.uid); err == nil {
		t.Error("授权未取消不能注销")
	}
	f.ok(f.v.ForceCanceled(ctx, "admin", f.uid))
	f.ok(f.v.CloseAccount(ctx, "admin", f.uid))
	f.want("SELECT COUNT(*) FROM users WHERE status='closed' AND username IS NULL AND email_enc IS NULL AND password_hash IS NULL", 1)
	f.want("SELECT COUNT(*) FROM payment_events WHERE payload_enc IS NOT NULL", 0)
	f.want("SELECT COUNT(*) FROM orders", 1)
}

func TestManualChannelAndReconcile(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	if _, err := f.v.Buy(ctx, f.uid, "month", "manual", false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("未启用的渠道: %v", err)
	}
	f.ok(f.v.SaveChannel(ctx, "admin", "manual", nil, true))
	if _, err := f.v.Buy(ctx, f.uid, "month", "manual", true); !errors.Is(err, ErrInvalid) {
		t.Fatalf("人工渠道不支持自动扣款: %v", err)
	}
	o, err := f.v.Buy(ctx, f.uid, "month", "manual", false)
	f.ok(err)
	for range 2 {
		f.ok(f.v.ConfirmManual(ctx, "admin", o.No, "bank-1", 999, "USD"))
	}
	f.want("SELECT COUNT(*) FROM ledger", 1)
	if err := f.v.ConfirmManual(ctx, "admin", o.No, "bank-1", 1999, "USD"); !errors.Is(err, ErrConflict) {
		t.Fatalf("同一流水号改了金额应报错: %v", err)
	}
	f.ok(f.v.RecordRefund(ctx, "admin", o.No, "bank-2", 999))
	if f.ent().PaidUntil != 0 {
		t.Error("登记退款后应撤销")
	}

	// 渠道有、本地缺的补上；本地有、渠道没有的记录在案。
	m := f.buy(false)
	f.callback(f.paid(m, "p1", ""))
	lost := f.buy(false)
	f.m.statement = []Event{f.paid(lost, "p2", "")}
	counts, err := f.v.Reconcile(ctx, "mock", f.clock.Add(-day), f.clock.Add(day))
	f.ok(err)
	if counts["missing_local"] != 1 || counts["missing_gateway"] != 1 {
		t.Errorf("counts=%v", counts)
	}
	f.want("SELECT COUNT(*) FROM orders WHERE channel='mock' AND status='paid'", 2)
	// 重启后能从库里重建已配置的渠道。
	if _, err := NewService(ctx, f.v.Store, nil); err == nil {
		t.Error("库里有没有实现的渠道时应报错")
	}
}

// 回调丢失由定时查询补单；换套餐立即生效、到期日顺延；回调原文到期清除。
func TestMaintainSyncTermsAndPurge(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.buy(false)
	f.m.queryFn = func(o Order) []Event { return []Event{f.paid(o, "q-"+o.No, "")} }
	f.ok(f.v.Maintain(ctx))
	f.m.queryFn = nil
	if f.ent().PaidUntil != unix(2027, 2, 28) || f.ent().MaxDevices != 3 {
		t.Fatalf("查询补单: %+v", f.ent())
	}

	big := Plan{Code: "quarter", Name: "包季", Terms: Terms{Months: 3, TrafficLimit: Unlimited, MaxDevices: 5},
		PriceCents: 2500, Currency: "USD", OnSale: true}
	f.ok(f.v.SavePlan(ctx, "admin", big))
	o, err := f.v.Buy(ctx, f.uid, "quarter", "mock", false)
	f.ok(err)
	f.callback(f.paid(o, "p2", ""))
	if e := f.ent(); e.PlanCode != "quarter" || e.MaxDevices != 5 || e.PaidUntil != unix(2027, 5, 28) {
		t.Fatalf("应立即换套餐并顺延: %+v", e)
	}

	f.want("SELECT COUNT(*) FROM payment_events WHERE payload_enc IS NULL", 0)
	f.clock = f.clock.Add(payloadRetention + day)
	f.ok(f.v.Maintain(ctx))
	f.want("SELECT COUNT(*) FROM payment_events WHERE payload_enc IS NOT NULL", 0)
}

// 结账单过期后下新单，旧单迟到的付款仍能开通。
func TestExpiredCheckout(t *testing.T) {
	f := newFixture(t)
	f.m.expires = f.clock.Add(time.Hour)
	old := f.buy(false)
	f.clock = f.clock.Add(2 * time.Hour)
	f.m.expires = f.clock.Add(time.Hour)
	fresh := f.buy(false)
	if fresh.No == old.No {
		t.Fatal("过期应建新单")
	}
	f.callback(f.paid(old, "late", ""))
	if f.ent().PaidUntil == 0 {
		t.Error("迟到的付款应开通")
	}
}

func TestServiceRejects(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	o := f.buy(false)
	for name, err := range map[string]error{
		"未知渠道":     second(f.v.Buy(ctx, f.uid, "month", "nope", false)),
		"渠道无实现":    f.v.SaveChannel(ctx, "admin", "nope", nil, true),
		"缺操作人":     f.v.SaveChannel(ctx, "", "manual", nil, true),
		"非人工单":     f.v.ConfirmManual(ctx, "admin", o.No, "x", 999, "USD"),
		"订单不存在":    f.v.Refund(ctx, "admin", "none", 0, 1),
		"退款超额":     f.v.Refund(ctx, "admin", o.No, 0, 100000),
		"登记缺流水号":   f.v.RecordRefund(ctx, "admin", o.No, "", 1),
		"没有待核对单":   f.v.ApproveReview(ctx, "admin", o.No),
		"停用不存在的账号": f.v.SetDisabled(ctx, "admin", "none", true),
		"事件缺号":     f.v.deliver(ctx, "mock", []Event{{Kind: EventPaid}}, nil),
		"未知事件类型":   f.v.deliver(ctx, "mock", []Event{{ID: "x", Kind: "?"}}, nil),
	} {
		if err == nil {
			t.Errorf("%s 应报错", name)
		}
	}
}

func second(_ Order, err error) error { return err }

// 首次付款失败、渠道侧取消、早到的拒付与胜诉、同一授权号串到别的账号。
func TestEdgeEvents(t *testing.T) {
	f := newFixture(t)
	o := f.buy(true)
	f.callback(Event{ID: "f0", Kind: EventFailed, OrderNo: o.No})
	f.want("SELECT COUNT(*) FROM orders WHERE status='failed'", 1)
	f.callback(Event{ID: "f1", Kind: EventFailed, OrderNo: "none"},
		Event{ID: "w0", Kind: EventDisputeWon, PaymentRef: "p1", MovementRef: "won", AmountCents: 999, Currency: "USD"},
		Event{ID: "d0", Kind: EventDisputed, PaymentRef: "p1", MovementRef: "cb", AmountCents: 999, Currency: "USD"},
		Event{ID: "c0", Kind: EventAgreementCanceled, AgreementRef: "sub-1"})
	f.want("SELECT COUNT(*) FROM payment_events WHERE status='received'", 4)
	// 失败后重试付成功：授权建立，暂存事件随后按序重放。
	f.callback(f.paid(o, "p1", "sub-1"))
	f.want("SELECT COUNT(*) FROM agreements WHERE status='canceled'", 1)
	f.want("SELECT COUNT(*) FROM orders WHERE status='disputed'", 1)
	f.ok(f.v.Maintain(context.Background()))
	f.want("SELECT COUNT(*) FROM orders WHERE status='paid'", 1)

	mine := f.uid
	f.uid = register(t, f.v.Store, "frank")
	other := f.buy(true)
	f.callback(f.paid(other, "p9", "sub-1"))
	f.want("SELECT COUNT(*) FROM agreements WHERE uid='"+mine+"'", 1)
}

// 以下是计费复审复现过的场景。

// 续费扣款金额不符：进核对并取消授权，不能每轮再扣。
func TestChargeMismatchStops(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.callback(f.paid(f.buy(true), "p1", "tok-1"))
	f.clock = time.Unix(f.ent().PaidUntil, 0)
	f.m.chargeFn = func(ref string, o Order, key string) ([]Event, error) {
		ev := f.paid(o, "c-"+key, ref)
		ev.AmountCents++
		return []Event{ev}, nil
	}
	for range 4 {
		f.ok(f.v.Maintain(ctx))
		f.clock = f.clock.Add(chargeRetry)
	}
	if len(f.m.keys) != 1 {
		t.Errorf("keys=%v", f.m.keys)
	}
}

// 扣款结果只带订单号不带授权号：仍要计失败次数。
func TestChargeEventWithoutAgreementRef(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.callback(f.paid(f.buy(true), "p1", "tok-1"))
	f.clock = time.Unix(f.ent().PaidUntil, 0)
	f.m.chargeFn = func(_ string, o Order, key string) ([]Event, error) {
		return []Event{{ID: "f-" + key, Kind: EventFailed, OrderNo: o.No, At: f.clock}}, nil
	}
	for range 6 {
		f.ok(f.v.Maintain(ctx))
		f.clock = f.clock.Add(chargeRetry)
	}
	if len(f.m.keys) != maxChargeFailures {
		t.Errorf("keys=%v", f.m.keys)
	}
}

// 多付带来的第二个授权、停用账号的旧结账单：渠道侧授权都要取消。
func TestStrayAgreementsCanceled(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	o := f.buy(true)
	f.callback(f.paid(o, "p1", "sub-1"))
	f.callback(f.paid(o, "p2", "sub-2"))
	f.ok(f.v.Maintain(ctx))
	if len(f.m.canceled) != 1 || f.m.canceled[0] != "sub-2" {
		t.Fatalf("canceled=%v", f.m.canceled)
	}
	f.uid = register(t, f.v.Store, "gina")
	stale := f.buy(true)
	f.ok(f.v.SetDisabled(ctx, "admin", f.uid, true))
	f.callback(f.paid(stale, "p3", "sub-3"))
	f.ok(f.v.Maintain(ctx))
	if len(f.m.canceled) != 2 || f.m.canceled[1] != "sub-3" || f.ent().PaidUntil != 0 {
		t.Errorf("canceled=%v ent=%+v", f.m.canceled, f.ent())
	}
}

// 部分退款把到期日缩到过去：取消授权，不按全价再扣。
func TestPartialRefundIntoPast(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.callback(f.paid(f.buy(true), "p1", "tok-1"))
	f.clock = f.clock.Add(10 * day)
	f.callback(f.refund("p1", 800))
	f.ok(f.v.Maintain(ctx))
	if len(f.m.keys) != 0 || len(f.m.canceled) != 1 {
		t.Errorf("keys=%v canceled=%v", f.m.keys, f.m.canceled)
	}
}

// 续费款的退款先于付款到达且带首单号：不能记到首单上。
func TestRenewalRefundBeforePayment(t *testing.T) {
	f := newFixture(t)
	o := f.buy(true)
	f.callback(f.paid(o, "p1", "sub-1"))
	early := f.refund("p2", 999)
	early.OrderNo = o.No
	f.callback(early)
	f.want("SELECT COUNT(*) FROM orders WHERE status='paid'", 1)
	f.callback(f.paid(o, "p2", "sub-1"))
	f.want("SELECT COUNT(*) FROM orders WHERE status='refunded' AND renewal=1", 1)
	f.want("SELECT COUNT(*) FROM orders WHERE status='paid' AND renewal=0", 1)
}

// 退款按实收判断；待核对单拒付后胜诉不会直接开通。
func TestReviewOrderMoney(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	o := f.buy(false)
	short := f.paid(o, "p1", "")
	short.AmountCents = 500
	f.callback(short)
	cb := Event{ID: "cb", Kind: EventDisputed, PaymentRef: "p1", MovementRef: "cb", AmountCents: 500, Currency: "USD"}
	f.callback(cb)
	if err := f.v.ApproveReview(ctx, "admin", o.No); !errors.Is(err, ErrConflict) {
		t.Errorf("有未冲回的拒付不能开通: %v", err)
	}
	cb.ID, cb.Kind, cb.MovementRef = "won", EventDisputeWon, "won"
	f.callback(cb)
	f.want("SELECT COUNT(*) FROM orders WHERE status='review'", 1)
	f.callback(f.refund("p1", 500))
	f.want("SELECT COUNT(*) FROM orders WHERE status='refunded'", 1)

	other := f.buy(false)
	eur := f.paid(other, "p2", "")
	eur.AmountCents, eur.Currency = 900, "EUR"
	f.callback(eur)
	back := f.refund("p2", 900)
	back.Currency = "EUR"
	f.callback(back)
	f.want("SELECT COUNT(*) FROM orders WHERE status='refunded'", 2)
}

// 同一流水号填到第二张单要报错；赠送不经渠道；0 元套餐不能下单。
func TestReusedRefAndGrant(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.ok(f.v.SaveChannel(ctx, "admin", "manual", nil, true))
	a, err := f.v.Buy(ctx, f.uid, "month", "manual", false)
	f.ok(err)
	f.ok(f.v.ConfirmManual(ctx, "admin", a.No, "bank-1", 999, "USD"))
	b, err := f.v.Buy(ctx, f.uid, "month", "manual", false)
	f.ok(err)
	if err := f.v.ConfirmManual(ctx, "admin", b.No, "bank-1", 999, "USD"); !errors.Is(err, ErrConflict) {
		t.Errorf("流水号重复: %v", err)
	}
	trial := Plan{Code: "trial", Name: "试用", Terms: Terms{Days: 3, TrafficLimit: Unlimited, MaxDevices: 1}, Currency: "USD", OnSale: true}
	f.ok(f.v.SavePlan(ctx, "admin", trial))
	if _, err := f.v.Buy(ctx, f.uid, "trial", "manual", false); !errors.Is(err, ErrInvalid) {
		t.Errorf("0 元套餐不能下单: %v", err)
	}
	before := f.ent().PaidUntil
	f.ok(f.v.Grant(ctx, "admin", f.uid, "trial"))
	if got := f.ent().PaidUntil; got != before+3*int64(day/time.Second) {
		t.Errorf("赠送后到期=%d 原=%d", got, before)
	}
}

// 渠道重投、退掉多付、退掉旧的一次性单、拒付后再退。
func TestRedeliveryAndRefundScope(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	o := f.buy(true)
	f.callback(f.paid(o, "p1", "sub-1"))
	extra := f.paid(o, "p2", "sub-2")
	f.callback(extra)
	f.callback(extra) // 正常重投
	f.callback(f.refund("p2", 999))
	f.want("SELECT COUNT(*) FROM agreements WHERE agreement_ref='sub-1' AND status='active'", 1)

	f.uid = register(t, f.v.Store, "hana")
	oneTime := f.buy(false)
	f.callback(f.paid(oneTime, "a1", ""))
	f.callback(f.paid(f.buy(true), "b1", "sub-b"))
	f.clock = time.Unix(unix(2027, 2, 10), 0) // 退掉 A 后 B 仍到 2 月 28 日
	f.callback(f.refund("a1", 999))
	f.want("SELECT COUNT(*) FROM agreements WHERE agreement_ref='sub-b' AND status='cancel_pending'", 0)
	f.callback(f.refund("b1", 999))
	f.want("SELECT COUNT(*) FROM agreements WHERE agreement_ref='sub-b' AND status='cancel_pending'", 1)

	short := f.buy(false)
	ev := f.paid(short, "s1", "")
	ev.AmountCents = 500
	f.callback(ev)
	f.callback(Event{ID: "cb", Kind: EventDisputed, PaymentRef: "s1", MovementRef: "cb", AmountCents: 500, Currency: "USD"})
	if err := f.v.Refund(ctx, "admin", short.No, 0, 500); !errors.Is(err, ErrConflict) {
		t.Errorf("拒付后不能再退: %v", err)
	}
}

// 第 6 条：先买一次性、再开自动续费，退掉前者后到期日缩到过去，不能立即扣款。
func TestRefundOlderOrderStopsCharge(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.callback(f.paid(f.buy(false), "a1", ""))
	f.clock = f.clock.Add(day)
	f.callback(f.paid(f.buy(true), "b1", "tok-b"))
	f.clock = time.Unix(unix(2027, 3, 10), 0)
	f.callback(f.refund("a1", 999))
	f.ok(f.v.Maintain(ctx))
	if len(f.m.keys) != 0 || len(f.m.canceled) != 1 {
		t.Errorf("keys=%v canceled=%v ent=%+v", f.m.keys, f.m.canceled, f.ent())
	}
}

// 实收币种与标价不同的人工单，登记退款要记得上账。
func TestRecordRefundForeignCurrency(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.ok(f.v.SaveChannel(ctx, "admin", "manual", nil, true))
	o, err := f.v.Buy(ctx, f.uid, "month", "manual", false)
	f.ok(err)
	f.ok(f.v.ConfirmManual(ctx, "admin", o.No, "bank-1", 900, "EUR"))
	f.ok(f.v.RecordRefund(ctx, "admin", o.No, "bank-2", 900))
	f.want("SELECT COUNT(*) FROM orders WHERE status='refunded'", 1)
}

const gb = int64(1) << 30

// shop 上架几种套餐并返回“下单并付款”。
func (f *fixture) shop() func(plan, ref string) Order {
	f.t.Helper()
	ctx := context.Background()
	for _, p := range []Plan{
		{Code: "gb100", Name: "100G", Terms: Terms{Months: 1, TrafficLimit: 100 * gb, MaxDevices: 2}},
		{Code: "year", Name: "年付100G", Terms: Terms{Months: 12, TrafficLimit: 100 * gb, MaxDevices: 5}},
		{Code: "free", Name: "不限", Terms: Terms{Months: 1, TrafficLimit: Unlimited, MaxDevices: 3}},
		{Code: "day_free", Name: "一天不限", Terms: Terms{Days: 1, TrafficLimit: Unlimited, MaxDevices: 1}},
		{Code: "day_50", Name: "一天50台", Terms: Terms{Days: 1, TrafficLimit: 10 * gb, MaxDevices: 50}},
	} {
		p.PriceCents, p.Currency, p.OnSale = 1000, "USD", true
		f.ok(f.v.SavePlan(ctx, "admin", p))
	}
	return func(plan, ref string) Order {
		f.t.Helper()
		o, err := f.v.Buy(ctx, f.uid, plan, "mock", false)
		f.ok(err)
		f.callback(f.paid(o, ref, ""))
		return o
	}
}

// 同档叠加；换档立即生效但只占自己的时长，原来剩下的时间后移。
func TestPurchaseTakesEffectAtOnce(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	buy := f.shop()
	buy("gb100", "a1")
	first := f.ent()
	f.clock = f.clock.Add(10 * day)
	second := buy("gb100", "a2")
	if e := f.ent(); e.TrafficLimit != 200*gb || e.PeriodStart != first.PeriodStart || e.PaidUntil != unix(2027, 3, 28) {
		t.Fatalf("同档应立即叠加: %+v", e)
	}
	// 一半退款：叠加的流量与时长都按比例收回。
	f.ok(f.v.Refund(ctx, "admin", second.No, 0, second.AmountCents/2))
	stacked := f.ent()
	if stacked.TrafficLimit != 150*gb || stacked.PaidUntil >= unix(2027, 3, 28) || stacked.PaidUntil <= first.PaidUntil {
		t.Fatalf("部分退款: %+v", stacked)
	}
	// 升级到不限：立即不限、重新起算；原来剩下的时间排在后面。
	f.clock = f.clock.Add(day)
	up := f.clock
	buy("free", "a3")
	free := f.ent()
	month := addMonths(up, 1).Unix() - up.Unix()
	if free.TrafficLimit != Unlimited || free.MaxDevices != 3 || free.PeriodStart != up.Unix() || free.PaidUntil != stacked.PaidUntil+month {
		t.Fatalf("升级: %+v", free)
	}
	// 降档同样立即生效。
	buy("gb100", "a4")
	final := f.ent()
	if final.TrafficLimit != 100*gb || final.MaxDevices != 2 || final.PeriodStart != up.Unix() || final.PaidUntil != free.PaidUntil+month {
		t.Fatalf("降档应立即生效、原时长不丢: %+v", final)
	}
	// 走完这一期回到不限流量的剩余部分，再回到最早的限量期。
	f.clock = addMonths(up, 1).Add(time.Minute)
	f.ok(f.v.Maintain(ctx))
	if e := f.ent(); e.TrafficLimit != Unlimited || e.MaxDevices != 3 {
		t.Fatalf("应回到不限: %+v", e)
	}
	oldest := final.PaidUntil - (stacked.PaidUntil - up.Unix())
	f.clock = time.Unix(oldest, 0).Add(time.Minute)
	f.ok(f.v.Maintain(ctx))
	if e := f.ent(); e.TrafficLimit != 150*gb || e.MaxDevices != 2 || e.PeriodStart != oldest {
		t.Fatalf("应回到原套餐: %+v", e)
	}
}

// 自动续费扣的钱要用得上：不能排到换档后移的旧套餐后面。
func TestRenewalIsNotQueuedBehindOldPlan(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	buy := f.shop()
	buy("year", "y1")
	year := f.ent()
	f.clock = f.clock.Add(10 * day)
	o, err := f.v.Buy(ctx, f.uid, "free", "mock", true)
	f.ok(err)
	f.callback(f.paid(o, "s1", "sub-1"))
	end1 := addMonths(f.clock, 1)
	renewed := func(at time.Time, ref string) {
		t.Helper()
		f.clock = at
		if ref != "" {
			f.callback(f.paid(o, ref, "sub-1"))
		}
		f.ok(f.v.Maintain(ctx))
		if e := f.ent(); e.PlanCode != "free" || e.TrafficLimit != Unlimited {
			t.Fatalf("%s: 续费的套餐应在用: %+v", ref, e)
		}
	}
	renewed(end1.Add(-day), "s2") // 渠道提前扣款
	renewed(end1.Add(time.Minute), "")
	renewed(addMonths(end1, 1).Add(time.Minute), "s3") // 到点后才扣到，此时已轮到年付剩余
	if got := f.ent().PaidUntil; got < year.PaidUntil+85*int64(day/time.Second) {
		t.Fatalf("年付剩余不应丢: %d %d", got, year.PaidUntil)
	}
}

// 短期的高档单不能把它的条款套到长期套餐的剩余时间上。
func TestShortPlanDoesNotUpgradeLongOne(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	buy := f.shop()
	buy("year", "y1")
	year := f.ent()
	f.clock = f.clock.Add(10 * day)
	buy("day_free", "d1") // 只生效一天
	if e := f.ent(); e.TrafficLimit != Unlimited || e.MaxDevices != 1 || e.PaidUntil != year.PaidUntil+int64(day/time.Second) {
		t.Fatalf("应立即生效: %+v", e)
	}
	f.clock = f.clock.Add(day + time.Minute)
	f.ok(f.v.Maintain(ctx))
	if e := f.ent(); e.TrafficLimit != 100*gb || e.MaxDevices != 5 {
		t.Fatalf("一天不限流量套到了全年: %+v", e)
	}
	o := buy("day_50", "d2")
	if e := f.ent(); e.MaxDevices != 50 || e.TrafficLimit != 10*gb {
		t.Fatalf("应立即生效: %+v", e)
	}
	f.clock = f.clock.Add(day + time.Minute)
	f.ok(f.v.Maintain(ctx))
	if e := f.ent(); e.MaxDevices != 5 || e.TrafficLimit != 100*gb {
		t.Fatalf("一天后应回到年付: %+v", e)
	}
	f.ok(f.v.Refund(ctx, "admin", o.No, 0, o.AmountCents))
	if e := f.ent(); e.PaidUntil != year.PaidUntil+int64(day/time.Second) {
		t.Fatalf("全退后应只撤掉那一天: %+v", e)
	}
}

// 退掉被并入的首单、拒付再冲回：结果只由仍然有效的订单决定。
func TestStackedOrderRefundAndDispute(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	buy := f.shop()
	first := buy("gb100", "a1")
	f.clock = f.clock.Add(10 * day)
	at := f.clock
	buy("gb100", "a2")
	both := f.ent()
	f.callback(Event{ID: "d1", Kind: EventDisputed, OrderNo: first.No, MovementRef: "cb1", AmountCents: first.AmountCents, Currency: "USD"})
	if e := f.ent(); e.TrafficLimit != 100*gb || e.PeriodStart != at.Unix() || e.PaidUntil != addMonths(at, 1).Unix() {
		t.Fatalf("拒付首单后只剩第二单: %+v", e)
	}
	f.callback(Event{ID: "w1", Kind: EventDisputeWon, OrderNo: first.No, MovementRef: "cb1", AmountCents: first.AmountCents, Currency: "USD"})
	if e := f.ent(); e.TrafficLimit != both.TrafficLimit || e.PaidUntil != both.PaidUntil || e.PeriodStart != both.PeriodStart {
		t.Fatalf("冲回后应复原: %+v", e)
	}
	f.ok(f.v.Refund(ctx, "admin", first.No, 0, first.AmountCents))
	if e := f.ent(); e.TrafficLimit != 100*gb || e.PaidUntil != addMonths(at, 1).Unix() {
		t.Fatalf("全退首单: %+v", e)
	}
}

// 当前期还很长时，同档续费扣到的流量马上可用，到期日按月顺延。
func TestSameTierRenewalAddsAtOnce(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	buy := f.shop()
	buy("year", "y1")
	f.ok(f.v.SavePlan(ctx, "admin", Plan{Code: "m5", Name: "月付5台", Terms: Terms{Months: 1, TrafficLimit: 100 * gb, MaxDevices: 5},
		PriceCents: 500, Currency: "USD", OnSale: true}))
	year := f.ent()
	o, err := f.v.Buy(ctx, f.uid, "m5", "mock", true)
	f.ok(err)
	until := []int64{unix(2028, 2, 29), unix(2028, 3, 29), unix(2028, 4, 29)} // 首单加两次续费
	for i, ref := range []string{"s1", "s2", "s3"} {
		f.callback(f.paid(o, ref, "sub-1"))
		e := f.ent()
		if e.TrafficLimit != int64(i+2)*100*gb || e.PaidUntil != until[i] || e.PeriodStart != year.PeriodStart {
			t.Fatalf("%s: %+v %s", ref, e, time.Unix(e.PaidUntil, 0).UTC())
		}
		f.clock = addMonths(f.clock, 1)
	}
}

func TestPeriodicReconcile(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	o := f.buy(false)
	f.callback(f.paid(o, "pay-1", ""))
	f.v.reconciled = time.Time{}
	if err := f.v.Maintain(ctx); err == nil {
		t.Fatal("账本有而渠道流水没有，应报出")
	}
	f.want("SELECT COUNT(*) FROM recon_items WHERE result='missing_gateway'", 1)
	// 一天内不重复核对。
	f.ok(f.v.Maintain(ctx))
	f.m.statement = []Event{f.paid(o, "pay-1", "")}
	f.clock = f.clock.Add(reconcileEvery)
	f.ok(f.v.Maintain(ctx))
	f.want("SELECT COUNT(*) FROM recon_items WHERE result='matched'", 1)
}
