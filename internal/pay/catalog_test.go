package pay

import (
	"context"
	"errors"
	"testing"
)

func monthly() Plan {
	return Plan{Code: "month", Name: "包月", Terms: Terms{Months: 1, TrafficLimit: Unlimited, MaxDevices: 3},
		PriceCents: 999, Currency: "USD", OnSale: true}
}

func TestPlans(t *testing.T) {
	ctx := context.Background()
	s := open(t, t.TempDir())
	p := monthly()
	if err := s.SavePlan(ctx, "admin", p); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Plan){
		"期限为 0": func(p *Plan) { p.Months = 0 },
		"流量为 0": func(p *Plan) { p.TrafficLimit = 0 },
		"设备为 0": func(p *Plan) { p.MaxDevices = 0 },
		"负价格":   func(p *Plan) { p.PriceCents = -1 },
		"币种小写":  func(p *Plan) { p.Currency = "usd" },
		"编号非法":  func(p *Plan) { p.Code = "A B" },
	} {
		bad := p
		edit(&bad)
		if err := s.SavePlan(ctx, "admin", bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	p.PriceCents, p.Days, p.OnSale = 1200, 3, false
	if err := s.SavePlan(ctx, "admin", p); err != nil {
		t.Fatal(err)
	}
	all, err := s.Plans(ctx, false)
	if err != nil || len(all) != 1 || all[0] != p {
		t.Fatalf("all=%+v err=%v", all, err)
	}
	if sale, err := s.Plans(ctx, true); err != nil || len(sale) != 0 {
		t.Fatalf("on sale=%+v err=%v", sale, err)
	}
	var audits int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_log WHERE target='month'").Scan(&audits); err != nil || audits != 2 {
		t.Fatalf("audits=%d err=%v", audits, err)
	}
}

func TestOrderKeepsSnapshot(t *testing.T) {
	ctx := context.Background()
	s := open(t, t.TempDir())
	uid := register(t, s, "dave")
	p := monthly()
	if err := s.SavePlan(ctx, "admin", p); err != nil {
		t.Fatal(err)
	}
	first, err := s.CreateOrder(ctx, uid, "month", "mock", false)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.CreateOrder(ctx, uid, "month", "mock", false)
	if err != nil || again != first {
		t.Fatalf("重复下单应返回原单: %+v %v", again, err)
	}
	// 改价后是新单，旧单保持原价原条款。
	p.PriceCents, p.MaxDevices = 1999, 5
	if err := s.SavePlan(ctx, "admin", p); err != nil {
		t.Fatal(err)
	}
	second, err := s.CreateOrder(ctx, uid, "month", "mock", false)
	if err != nil || second.No == first.No || second.AmountCents != 1999 || second.MaxDevices != 5 {
		t.Fatalf("second=%+v err=%v", second, err)
	}
	// 换渠道是另一张单。
	other, err := s.CreateOrder(ctx, uid, "month", "manual", false)
	if err != nil || other.No == second.No {
		t.Fatalf("other=%+v err=%v", other, err)
	}
	orders, err := s.Orders(ctx, uid)
	if err != nil || len(orders) != 3 {
		t.Fatalf("orders=%+v err=%v", orders, err)
	}
	for _, o := range orders {
		if o.No == first.No && o != first {
			t.Errorf("旧单被改: %+v != %+v", o, first)
		}
	}

	if _, err := s.CreateOrder(ctx, "nobody", "month", "mock", false); !errors.Is(err, ErrNotFound) {
		t.Errorf("未知账号: %v", err)
	}
	if _, err := s.CreateOrder(ctx, uid, "none", "mock", false); !errors.Is(err, ErrNotFound) {
		t.Errorf("未知套餐: %v", err)
	}
	p.OnSale = false
	if err := s.SavePlan(ctx, "admin", p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateOrder(ctx, uid, "month", "mock", false); !errors.Is(err, ErrNotFound) {
		t.Errorf("下架套餐: %v", err)
	}
}
