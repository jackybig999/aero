package pay

import (
	"context"
	"errors"
	"testing"
)

func TestQueries(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	o := f.buy(true)
	f.callback(f.paid(o, "pay-1", "ag-1"))

	p, err := f.v.Profile(ctx, f.uid)
	f.ok(err)
	if p.Username != "erin" || p.Email != "erin@example.com" || p.Status != "active" || p.PlanCode != "month" ||
		p.AutoRenew != "active" || p.PaidUntil == 0 || p.Admin {
		t.Fatalf("profile = %+v", p)
	}
	if _, err := f.v.Profile(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing profile: %v", err)
	}
	other := register(t, f.v.Store, "frank")
	list, err := f.v.Profiles(ctx, 0, 0)
	f.ok(err)
	if len(list) != 2 {
		t.Fatalf("profiles = %+v", list)
	}
	if list, err = f.v.Profiles(ctx, 1, 1); err != nil || len(list) != 1 {
		t.Fatalf("second page = %+v %v", list, err)
	}
	for status, want := range map[string]int{"": 1, OrderPaid: 1, OrderPending: 0} {
		orders, err := f.v.AllOrders(ctx, status, 10, -1)
		f.ok(err)
		if len(orders) != want {
			t.Errorf("orders(%q) = %d, want %d", status, len(orders), want)
		}
	}
	entries, sums, err := f.v.Ledger(ctx, 10, 0)
	f.ok(err)
	if len(entries) != 1 || entries[0].Kind != "income" || entries[0].OrderNo != o.No || entries[0].AmountCents != o.AmountCents ||
		len(sums) != 1 || sums[0].AmountCents != o.AmountCents || sums[0].Count != 1 {
		t.Fatalf("ledger = %+v %+v", entries, sums)
	}

	// 注销账号只剩 uid 与状态。
	f.ok(f.v.CloseAccount(ctx, "admin", other))
	closed, err := f.v.Profile(ctx, other)
	f.ok(err)
	if closed.Username != "" || closed.Email != "" || closed.Status != "closed" {
		t.Fatalf("closed = %+v", closed)
	}
	if err := f.v.SetPassword(ctx, "admin", other, "newpass-123"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("password of closed account: %v", err)
	}
	if err := f.v.SetPassword(ctx, "", f.uid, "newpass-123"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing actor: %v", err)
	}
}

// 登录签发的令牌绑定校验时的密码；改密码与别处重置并发时不覆盖对方。
func TestLoginAndStaleChange(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.ok(f.v.SetPassword(ctx, "admin", f.uid, "first-pass-1"))
	token, a, err := f.v.Login(ctx, "erin", "first-pass-1")
	f.ok(err)
	if a.Username != "erin" {
		t.Fatalf("account = %+v", a)
	}
	if _, err := f.v.Session(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.v.Login(ctx, "erin", "nope-pass-1"); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong password: %v", err)
	}
	if err := f.v.setPassword(ctx, f.uid, f.uid, "second-pass-2", "stale-hash"); !errors.Is(err, ErrAuth) {
		t.Fatalf("stale change: %v", err)
	}
	if _, err := f.v.Authenticate(ctx, "erin", "first-pass-1"); err != nil {
		t.Fatal(err)
	}
}
