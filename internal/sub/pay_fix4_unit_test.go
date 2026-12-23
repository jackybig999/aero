// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// 第四轮新增接口的测试：按订单号幂等的开通/续期（两种存储）、received 滞留事件告警。
// 这些符号在第三轮代码里不存在，改前代码上无法编译（即改前必然失败）。
package sub

import (
	"log"
	"strings"
	"testing"
	"time"
)

// 同一订单再次开通/续期：不新开、不再续，返回当初那条订阅；另一个订单照常续期。
func TestPayFix4_FulfillmentMarkIdempotent(t *testing.T) {
	for name, store := range adminSeedStores(t) {
		t.Run(name, func(t *testing.T) {
			now := time.Now()
			uid, err := store.CreateUser(&User{UUID: "u_pf4", Username: "pf4_mark", PasswordHash: HashPassword("Password123#"),
				SubSlug: "pf4slug", SubToken: "tok", Status: true, CreatedAt: now, UpdatedAt: now})
			if err != nil {
				t.Fatal(err)
			}
			newSub := func(id string) *Subscription {
				return &Subscription{SubID: id, UserID: uid, UserUUID: "u_pf4", SubSlug: "slug_" + id, SubToken: "tok_" + id,
					SubTicketSeed: "seed", PlanName: "月度套餐", LimitBytes: 1 << 30, ExpireAt: now.AddDate(0, 1, 0),
					SwitchStatus: "on", Status: true, CreatedAt: now, UpdatedAt: now}
			}
			created, err := store.CreateSubscriptionForOrder("ORD-A", newSub("sub_a"))
			if err != nil || !created.Applied || created.Sub.SubID != "sub_a" || created.Kind != FulfillCreate {
				t.Fatalf("first create: %v %+v", err, created)
			}
			again, err := store.CreateSubscriptionForOrder("ORD-A", newSub("sub_b"))
			if err != nil || again.Applied || again.Sub.SubID != "sub_a" || again.Kind != FulfillCreate {
				t.Fatalf("second create for the same order must return the first subscription: %v %+v", err, again)
			}
			if subs, _ := store.ListSubscriptions(uid); len(subs) != 1 {
				t.Fatalf("want 1 subscription, got %d", len(subs))
			}
			stored, err := store.GetSubscription("sub_a")
			if err != nil {
				t.Fatal(err)
			}
			// 已因开通打过标记的订单不再续期，且报告当初是新开（重试据此重做新开后的赋值）
			if r, err := store.RenewSubscriptionForOrder("ORD-A", "sub_a", 1, 999, "月度套餐", time.Time{}); err != nil || r.Applied ||
				!r.Sub.ExpireAt.Equal(stored.ExpireAt) || r.Kind != FulfillCreate {
				t.Fatalf("renew for an already fulfilled order must be a no-op: %v %+v", err, r)
			}
			r1, err := store.RenewSubscriptionForOrder("ORD-B", "sub_a", 1, 999, "月度套餐", time.Time{})
			if err != nil || !r1.Applied || r1.Kind != FulfillRenew {
				t.Fatalf("renew for a new order: %v %+v", err, r1)
			}
			r2, err := store.RenewSubscriptionForOrder("ORD-B", "sub_a", 1, 999, "月度套餐", time.Time{})
			if err != nil || r2.Applied || !r2.Sub.ExpireAt.Equal(r1.Sub.ExpireAt) || r2.Kind != FulfillRenew {
				t.Fatalf("second renew for the same order must not extend: %v %+v", err, r2)
			}
			// 续期失败不留标记：订阅不存在时报错，之后同一订单仍可续期
			if _, err := store.RenewSubscriptionForOrder("ORD-C", "sub_missing", 1, 999, "月度套餐", time.Time{}); err == nil {
				t.Fatal("renew of a missing subscription must fail")
			}
			if r, err := store.RenewSubscriptionForOrder("ORD-C", "sub_a", 1, 999, "月度套餐", time.Time{}); err != nil || !r.Applied {
				t.Fatalf("failed renew must not leave a mark: %v %+v", err, r)
			}
		})
	}
}

// received 滞留超过 6 小时的事件告警；新近的、已处理的不告警。
func TestPayFix4_StaleReceivedEventsAlerted(t *testing.T) {
	e := newS2Env(t)
	old := time.Now().Add(-7 * time.Hour).Format(time.RFC3339)
	recent := time.Now().Add(-time.Minute).Format(time.RFC3339)
	for _, r := range []struct{ id, status, at string }{
		{"evt_stale", "received", old},
		{"evt_recent", "received", recent},
		{"evt_done", "processed", old},
	} {
		if _, err := e.payDB.db.Exec(`INSERT INTO payment_events (channel, event_id, event_type, order_no, amount_cents, payload, status, processed_at, created_at)
			VALUES ('creem', ?, 'payment.success', 'ORD-PF4-S2', 999, '{}', ?, ?, ?)`, r.id, r.status, r.at, r.at); err != nil {
			t.Fatal(err)
		}
	}
	buf := &lockedBuf{}
	prev := log.Writer()
	log.SetOutput(buf)
	defer log.SetOutput(prev)
	n, err := e.wh.AlertStaleEvents(time.Now())
	if err != nil || n != 1 {
		t.Fatalf("want 1 stale event, got %d (%v)", n, err)
	}
	if out := buf.String(); !strings.Contains(out, "[PAY_EVENT_ALERT]") || !strings.Contains(out, "evt_stale") || strings.Contains(out, "evt_recent") {
		t.Fatalf("alert must name only the stale event:\n%s", out)
	}
}
