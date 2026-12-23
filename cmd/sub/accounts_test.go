// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"context"
	"testing"

	"github.com/aero-protocol/aero/internal/pay"
)

// 账务的权益到下发账户事实的换算。
func TestDispatchAccountFromPay(t *testing.T) {
	ctx := context.Background()
	store, err := pay.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var published []string
	svc, err := pay.NewService(ctx, store, func(uid string) { published = append(published, uid) })
	if err != nil {
		t.Fatal(err)
	}
	uid, err := store.Register(ctx, pay.NewAccount{Username: "alice", Email: "alice@example.com", Password: "passw0rdx"})
	if err != nil {
		t.Fatal(err)
	}
	account := dispatchAccount(store)
	if a, err := account(ctx, uid); err != nil || a.ExpireAt != 0 || a.Username != "alice" || a.Disabled || a.Closed {
		t.Fatalf("新账号: %+v %v", a, err)
	}
	if err := store.SavePlan(ctx, "admin", pay.Plan{Code: "month", Name: "月付", Terms: pay.Terms{Months: 1, TrafficLimit: pay.Unlimited, MaxDevices: 2},
		PriceCents: 999, Currency: "USD", OnSale: true}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Grant(ctx, "admin", uid, "month"); err != nil {
		t.Fatal(err)
	}
	if a, err := account(ctx, uid); err != nil || a.ExpireAt == 0 || a.PeriodStart == 0 || a.MaxDevices != 2 || a.TrafficLimit != -1 {
		t.Fatalf("开通后: %+v %v", a, err)
	}
	if err := svc.SetDisabled(ctx, "admin", uid, true); err != nil {
		t.Fatal(err)
	}
	if a, err := account(ctx, uid); err != nil || !a.Disabled || a.Closed {
		t.Fatalf("停用后: %+v %v", a, err)
	}
	if err := svc.CloseAccount(ctx, "admin", uid); err != nil {
		t.Fatal(err)
	}
	if a, err := account(ctx, uid); err != nil || !a.Closed || a.Username != "" {
		t.Fatalf("注销后: %+v %v", a, err)
	}
	if uids, err := store.UIDs(ctx); err != nil || len(uids) != 1 || uids[0] != uid || len(published) < 3 {
		t.Fatalf("uids=%v published=%v err=%v", uids, published, err)
	}
}
