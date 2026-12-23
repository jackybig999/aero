// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// 续费不能吃掉账户现有的时间；删除账户链接那条订阅后旧凭据失效，再买时账户链接与订阅链接仍是同一个。
func TestFulfillmentKeepsAccountTimeAndOneLink(t *testing.T) {
	payDB, aeroDB, _, _, wh, _, userSvc, _ := setupTestPaymentEnv(t)
	userSvc.SetTrafficLedger(newLedger(t, aeroDB))
	u, err := userSvc.Register(CreateUserParams{Username: "keeper", Password: "Password123#", Email: "k@example.net"})
	if err != nil {
		t.Fatal(err)
	}
	pay := func(orderNo string) {
		t.Helper()
		o := &Order{OrderNo: orderNo, UserID: u.ID, PlanID: 1, PlanName: "p", AmountCents: 999, PayChannel: "creem", Status: "pending", CreatedAt: time.Now()}
		if err := aeroDB.CreateOrder(o); err != nil {
			t.Fatal(err)
		}
		if err := payDB.RecordIncome(o); err != nil {
			t.Fatal(err)
		}
		inc, err := payDB.GetIncomeByOrderNo(orderNo)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 { // 重复履约不多给时间
			if err := wh.fulfillSubscription(inc); err != nil {
				t.Fatal(err)
			}
		}
	}
	state := func() (*User, *Subscription) {
		t.Helper()
		got, err := aeroDB.GetUser(u.ID)
		if err != nil {
			t.Fatal(err)
		}
		subs, err := aeroDB.ListSubscriptions(u.ID)
		if err != nil || len(subs) != 1 {
			t.Fatalf("subscriptions %d %v", len(subs), err)
		}
		return got, subs[0]
	}
	// 账户有时间但没有订阅记录（管理员直接改到期）：新开要从账户到期起算
	granted := time.Now().AddDate(0, 6, 0).Truncate(time.Second)
	if err := aeroDB.UpdateUser(u.ID, UpdateUserParams{ExpireAt: &granted}); err != nil {
		t.Fatal(err)
	}
	pay("ORD-K1")
	got, s := state()
	if want := granted.AddDate(0, 1, 0); !got.ExpireAt.Equal(want) || !s.ExpireAt.Equal(want) {
		t.Fatalf("new subscription: account %v sub %v, want %v", got.ExpireAt, s.ExpireAt, want)
	}
	if s.SubSlug != got.SubSlug || s.SubToken != got.SubToken {
		t.Fatal("首条订阅应使用账户链接")
	}
	// 账户到期晚于订阅：续费从账户到期起算
	granted = got.ExpireAt.AddDate(0, 3, 0)
	if err := aeroDB.UpdateUser(u.ID, UpdateUserParams{ExpireAt: &granted}); err != nil {
		t.Fatal(err)
	}
	pay("ORD-K2")
	got, s = state()
	if want := granted.AddDate(0, 1, 0); !got.ExpireAt.Equal(want) || !s.ExpireAt.Equal(want) {
		t.Fatalf("renewal: account %v sub %v, want %v", got.ExpireAt, s.ExpireAt, want)
	}
	// 删除账户链接那条订阅：账户换凭据，旧 token 不再属于任何人
	oldSlug, oldToken := got.SubSlug, got.SubToken
	if err := userSvc.DeleteSubscription(s.SubID); err != nil {
		t.Fatal(err)
	}
	after, err := aeroDB.GetUser(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.SubToken == oldToken || after.SubSlug == oldSlug || after.SubSlug == "" || !after.ExpireAt.Equal(got.ExpireAt) {
		t.Fatalf("after delete: slug %q token changed=%v expire %v", after.SubSlug, after.SubToken != oldToken, after.ExpireAt)
	}
	pay("ORD-K3")
	got, s = state()
	if s.SubSlug != got.SubSlug || s.SubToken != got.SubToken || s.SubSlug != after.SubSlug {
		t.Fatal("再次购买后账户链接与订阅链接应一致")
	}
}

// 链接全部关闭或账户到期：token 哈希仍下发（节点按已知 token 拒绝，不封 IP）。
func TestFeedKeepsHashesWhenNothingIsOn(t *testing.T) {
	fx := newFeedFixture(t)
	u := fx.user("switcher", nil)
	if err := fx.store.CreateSubscription(&Subscription{SubID: "sub_x", UserID: u.ID, SubSlug: "x", SubToken: u.SubToken,
		ExpireAt: u.ExpireAt, Status: true, SwitchStatus: "on"}); err != nil {
		t.Fatal(err)
	}
	fx.sync()
	entry := func() *feedEntry {
		t.Helper()
		p := fx.verify(fx.get(context.Background(), fx.key, "since=0", "192.0.2.1:1"))
		e := entryFor(p, tokenUID(u))
		if e == nil {
			t.Fatal("no entry")
		}
		return e
	}
	before := entry()
	if err := fx.store.UpdateSubscriptionSwitch("sub_x", "off"); err != nil {
		t.Fatal(err)
	}
	fx.sync()
	off := entry()
	if off.State != accountDisabled || !slices.Contains(off.TokenSHA256, sha256Hex(u.SubToken)) || off.Rev <= before.Rev {
		t.Fatalf("switched off: %+v (rev before %d)", off, before.Rev)
	}
}

// 卸载的节点（登记还在、Installed=false）上的账户要重分；没有可用节点时不收款。
func TestAssignmentSkipsUninstalledAndUnusableNodes(t *testing.T) {
	store := NewMemoryUserStore()
	eps := assignEndpoints(t, 1, 2)
	a := NewNodeAssigner(store, eps, nil)
	u := paidUser(t, store, "bob")
	if err := a.Choose(u.ID, 2); err != nil {
		t.Fatal(err)
	}
	ep, _ := eps.Get(2)
	ep.Installed, ep.FeedKeyHash = false, ""
	if err := eps.Upsert(ep); err != nil {
		t.Fatal(err)
	}
	u, err := store.GetUser(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.Ensure(u)
	if err != nil || got.NodeID != 1 {
		t.Fatalf("应从已卸载的节点 2 移到节点 1: %+v %v", got, err)
	}
	svc := &VPSService{assigner: a}
	if _, err := svc.orderNodes(got, 2, nil); err == nil {
		t.Fatal("已卸载的节点不能下单")
	}
	fresh := paidUser(t, store, "carol")
	if nodes, err := svc.orderNodes(fresh, 0, nil); err != nil || len(nodes) != 0 {
		t.Fatalf("有可用节点时应放行: %v %v", nodes, err)
	}
	a.pulledAt = func(uint64) time.Time { return time.Time{} } // 节点都没在拉 C4
	if _, err := svc.orderNodes(fresh, 0, nil); !errors.Is(err, errNoAssignableNode) {
		t.Fatalf("没有可用节点时应拒绝下单: %v", err)
	}
	if _, err := svc.orderNodes(got, 0, nil); err != nil {
		t.Fatalf("续费沿用现有节点不应被临时离线拦住: %v", err)
	}
}

// 迁移：只在订阅上限定节点的账户不能变成全部节点。
func TestMigrateLegacySubscriptionNodes(t *testing.T) {
	store := NewMemoryUserStore()
	u := paidUser(t, store, "dora")
	u.AssignMode = assignLegacy
	if _, err := store.SetAssignment(u.ID, Assignment{}, Assignment{Mode: assignLegacy}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSubscription(&Subscription{SubID: "sub_d", UserID: u.ID, SubSlug: "d", Status: true,
		SwitchStatus: "on", AssignedNodes: []string{"node-2"}}); err != nil {
		t.Fatal(err)
	}
	if err := NewNodeAssigner(store, assignEndpoints(t, 1, 2), nil).MigrateLegacy(); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetUser(u.ID)
	if err != nil || got.AssignMode != AssignManual || got.NodeID != 2 {
		t.Fatalf("got %+v %v", got, err)
	}
	// 管理员把名单设为空 = 全部节点，重启迁移不能把订阅上的旧名单写回来
	empty := []string{}
	if err := store.UpdateUser(u.ID, UpdateUserParams{AssignedNodes: &empty}); err != nil {
		t.Fatal(err)
	}
	if err := NewNodeAssigner(store, assignEndpoints(t, 1, 2), nil).MigrateLegacy(); err != nil {
		t.Fatal(err)
	}
	if got, err = store.GetUser(u.ID); err != nil || got.AssignMode != AssignAll || len(got.AssignedNodes) != 0 {
		t.Fatalf("after empty list: %+v %v", got, err)
	}
}

// 手工续期从账户到期起算。
func TestAdminRenewStartsFromAccountExpiry(t *testing.T) {
	store := NewMemoryUserStore()
	svc := NewUserService(store, "secret")
	u := paidUser(t, store, "erin")
	account := u.ExpireAt.AddDate(0, 6, 0)
	if err := store.ExtendExpiry(u.ID, account); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSubscription(&Subscription{SubID: "sub_e", UserID: u.ID, SubSlug: "e", Status: true,
		SwitchStatus: "on", ExpireAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s, err := svc.renewSubscription("sub_e", 1)
	if err != nil || !s.ExpireAt.Equal(account.AddDate(0, 1, 0)) {
		t.Fatalf("renewed to %v, want %v (%v)", s, account.AddDate(0, 1, 0), err)
	}
}
