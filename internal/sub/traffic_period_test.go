// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// putUsage 直接写入一条节点计量（与 store() 相同的覆盖语义）并标记 uid 待汇总。
func putUsage(t *testing.T, c *UsageCollector, node, uid string, hour time.Time, bytes int64) {
	t.Helper()
	if _, err := c.db.Exec(`INSERT INTO node_usage (node_id, uid, period_start, bytes_up, bytes_down, final) VALUES (?, ?, ?, ?, 0, 0)
		ON CONFLICT (node_id, uid, period_start) DO UPDATE SET bytes_up = excluded.bytes_up`, node, uid, truncHour(hour).Unix(), bytes); err != nil {
		t.Fatal(err)
	}
	if _, err := c.db.Exec(`INSERT OR IGNORE INTO uid_dirty (uid) VALUES (?)`, uid); err != nil {
		t.Fatal(err)
	}
}

func newLedger(t *testing.T, store UserStore) *UsageCollector {
	t.Helper()
	dir := t.TempDir()
	eps, err := NewEndpointStore(filepath.Join(dir, "eps.json"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := OpenUsageCollector(filepath.Join(dir, "usage.db"), eps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	c.SetUserStore(store)
	return c
}

func mustPeriod(t *testing.T, c *UsageCollector, u *User) TrafficPeriod {
	t.Helper()
	if err := c.ApplyPeriods(); err != nil {
		t.Fatal(err)
	}
	p, err := c.TrafficPeriod(u)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func newMeteredUser(t *testing.T, store UserStore, name string) *User {
	t.Helper()
	id, err := store.CreateUser(&User{Username: name, Email: name + "@example.com", UUID: "u_" + name, Status: true,
		ExpireAt: time.Now().Add(30 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	u, err := store.GetUser(id)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// 有效期内累加：跨自然月不清零；起点所在小时里重置前的流量（baseline）不计入，重置后的增量计入。
// 改前（ApplyMonthly）：12 月 1 日清零，本测试的 used 会变成 12 月部分。
func TestTrafficPeriodAccumulatesAcrossMonths(t *testing.T) {
	for name, store := range adminSeedStores(t) {
		t.Run(name, func(t *testing.T) {
			c := newLedger(t, store)
			now := time.Date(2026, 11, 30, 22, 30, 0, 0, time.UTC)
			c.now = func() time.Time { return now }
			u := newMeteredUser(t, store, "acc_"+name)
			uid := tokenUID(u)
			putUsage(t, c, "node-a", uid, now.Add(-time.Hour), 7_000) // 周期开始前一小时：不计入
			putUsage(t, c, "node-a", uid, now, 300)                   // 起点小时里重置前已有 300：baseline
			putUsage(t, c, "node-b", uid, now, 20)
			if ok, err := c.ResetTrafficPeriod(u, "order:o1", now, 10_000); err != nil || !ok {
				t.Fatalf("reset: %v %v", ok, err)
			}
			if p := mustPeriod(t, c, u); p.UsedBytes != 0 || p.LimitBytes != 10_000 || p.Gen != 1 || !p.PeriodStart.Equal(now) {
				t.Fatalf("after reset: %+v", p)
			}
			putUsage(t, c, "node-a", uid, now, 350) // 同一小时累计值增长到 350：+50
			putUsage(t, c, "node-a", uid, time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC), 100)
			putUsage(t, c, "node-b", uid, time.Date(2026, 12, 2, 1, 0, 0, 0, time.UTC), 200)
			now = time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC) // 跨月
			if p := mustPeriod(t, c, u); p.UsedBytes != 350 {
				t.Fatalf("used = %d, want 350 (50+100+200, no month reset)", p.UsedBytes)
			}
			if el, err := c.UsedElsewhere(u, mustPeriod(t, c, u), "node-a"); err != nil || el != 200 {
				t.Fatalf("elsewhere for node-a = %d %v, want 200", el, err)
			}
			if el, err := c.UsedElsewhere(u, mustPeriod(t, c, u), "node-b"); err != nil || el != 150 {
				t.Fatalf("elsewhere for node-b = %d %v, want 150", el, err)
			}
			if left, _ := c.queryStrings(`SELECT uid FROM uid_dirty`); len(left) != 0 {
				t.Fatalf("dirty uids left: %v", left)
			}
		})
	}
}

// 按订单幂等：同一订单重放不二次清零；A、B 之后 A 重放也不清零。
func TestTrafficResetIdempotentPerOrder(t *testing.T) {
	c := newLedger(t, NewMemoryUserStore())
	u := newMeteredUser(t, c.users, "idem")
	uid := tokenUID(u)
	t0 := time.Now().UTC().Add(-3 * time.Hour)
	if ok, err := c.ResetTrafficPeriod(u, "order:A", t0, 1000); err != nil || !ok {
		t.Fatal(ok, err)
	}
	putUsage(t, c, "n", uid, t0.Add(time.Hour), 400)
	if p := mustPeriod(t, c, u); p.UsedBytes != 400 {
		t.Fatalf("used %d", p.UsedBytes)
	}
	if ok, err := c.ResetTrafficPeriod(u, "order:A", time.Now(), 1000); err != nil || ok {
		t.Fatalf("replay A applied=%v err=%v", ok, err)
	}
	if p := mustPeriod(t, c, u); p.UsedBytes != 400 || p.Gen != 1 {
		t.Fatalf("after replay: %+v", p)
	}
	t1 := t0.Add(2 * time.Hour)
	if ok, err := c.ResetTrafficPeriod(u, "order:B", t1, 2000); err != nil || !ok {
		t.Fatal(ok, err)
	}
	putUsage(t, c, "n", uid, t1.Add(time.Hour), 30)
	if ok, _ := c.ResetTrafficPeriod(u, "order:A", time.Now(), 1000); ok {
		t.Fatal("old order A reset again after B")
	}
	if p := mustPeriod(t, c, u); p.UsedBytes != 30 || p.Gen != 2 || p.LimitBytes != 2000 {
		t.Fatalf("after B: %+v", p)
	}
}

// 计量汇总与履约重置并发（-race）：重置之后，汇总不得把旧周期的已用量写回。
func TestTrafficApplyConcurrentWithReset(t *testing.T) {
	for name, store := range adminSeedStores(t) {
		t.Run(name, func(t *testing.T) {
			c := newLedger(t, store)
			u := newMeteredUser(t, store, "race_"+name)
			uid := tokenUID(u)
			old := time.Now().UTC().Add(-48 * time.Hour)
			if _, err := c.ResetTrafficPeriod(u, "order:first", old, -1); err != nil {
				t.Fatal(err)
			}
			resetAt := time.Now().UTC().Add(2 * time.Hour) // 重置点之后的小时里只有下面单独写入的流量
			var wg sync.WaitGroup
			stop := make(chan struct{})
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := int64(1); ; i++ {
					select {
					case <-stop:
						return
					default:
					}
					putUsage(t, c, "n", uid, old.Add(time.Hour), i*10) // 只增长旧周期里的小时
					if err := c.ApplyPeriods(); err != nil {
						t.Error(err)
						return
					}
				}
			}()
			time.Sleep(20 * time.Millisecond)
			if _, err := c.ResetTrafficPeriod(u, "order:renew", resetAt, 5000); err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
			close(stop)
			wg.Wait()
			if p := mustPeriod(t, c, u); p.UsedBytes != 0 || p.LimitBytes != 5000 || p.Gen != 2 {
				t.Fatalf("stale usage written back after reset: %+v", p)
			}
		})
	}
}

// 保留期：周期内（即使早于 400 天）的数据不删；周期起点之前且早于 400 天的删除。
// 改前：DELETE period_start < now-400d 会删掉 450 天前（仍在周期内）的记录。
func TestTrafficPruneKeepsPeriodData(t *testing.T) {
	c := newLedger(t, NewMemoryUserStore())
	u := newMeteredUser(t, c.users, "prune")
	uid := tokenUID(u)
	now := time.Now().UTC()
	start := now.AddDate(0, 0, -500)
	if _, err := c.ResetTrafficPeriod(u, "order:long", start, 1<<40); err != nil {
		t.Fatal(err)
	}
	putUsage(t, c, "n", uid, now.AddDate(0, 0, -450), 111) // 周期内、早于 400 天
	putUsage(t, c, "n", uid, now.AddDate(0, 0, -600), 999) // 周期前
	// 到期已久（超过宽限期）的账户：更早的周期不再阻止清理（改前：MIN(period_start) 含它，700 天前的记录永远删不掉）
	gone := newMeteredUser(t, c.users, "prunegone")
	expired := now.AddDate(0, 0, -100)
	if err := c.users.UpdateUser(gone.ID, UpdateUserParams{ExpireAt: &expired}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ResetTrafficPeriod(gone, "order:gone", now.AddDate(0, 0, -800), 1<<40); err != nil {
		t.Fatal(err)
	}
	putUsage(t, c, "n", tokenUID(gone), now.AddDate(0, 0, -700), 5)
	if err := c.pruneUsage(now); err != nil {
		t.Fatal(err)
	}
	if p := mustPeriod(t, c, u); p.UsedBytes != 111 {
		t.Fatalf("used = %d, want 111 (period data kept)", p.UsedBytes)
	}
	var n int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM node_usage`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("rows left = %d %v, want 1 (long-expired account's old period must not pin node_usage)", n, err)
	}
}

func TestPlanTrafficLimit(t *testing.T) {
	for in, want := range map[int64]int64{-1: -1, 1: 1, 100 << 30: 100 << 30} {
		if got, err := PlanTrafficLimit(in); err != nil || got != want {
			t.Errorf("%d -> %d %v", in, got, err)
		}
	}
	for _, bad := range []int64{0, -2} {
		if _, err := PlanTrafficLimit(bad); !errors.Is(err, errPlanTrafficInvalid) {
			t.Errorf("%d: err = %v", bad, err)
		}
	}
	c := newLedger(t, NewMemoryUserStore())
	u := newMeteredUser(t, c.users, "zero")
	if _, err := c.ResetTrafficPeriod(u, "order:z", time.Now(), 0); !errors.Is(err, errPlanTrafficInvalid) {
		t.Fatalf("reset with 0: %v", err)
	}
}

func TestAccountState(t *testing.T) {
	now := time.Now()
	lim := TrafficPeriod{LimitBytes: 100, UsedBytes: 100}
	ok := TrafficPeriod{LimitBytes: -1, UsedBytes: 1 << 50}
	cases := []struct {
		u    User
		p    TrafficPeriod
		want string
	}{
		{User{Status: false, ExpireAt: now.Add(time.Hour)}, ok, accountDisabled},
		{User{Status: true, ExpireAt: now.Add(-time.Second)}, ok, accountExpired},
		{User{Status: true}, ok, accountExpired}, // 从未开通
		{User{Status: true, ExpireAt: now.Add(time.Hour)}, lim, accountQuotaExceeded},
		{User{Status: true, ExpireAt: now.Add(time.Hour)}, ok, accountActive},
		{User{Status: true, IsStaff: true}, ok, accountActive},
	}
	for i, tc := range cases {
		if got := accountState(&tc.u, tc.p, now); got != tc.want {
			t.Errorf("case %d: %s, want %s", i, got, tc.want)
		}
	}
	if accountExpireUnix(&User{}) != 1 || accountExpireUnix(&User{IsStaff: true}) != 0 {
		t.Fatal("never-activated user must not get expire_at=0 (unlimited)")
	}
}

// 没有接入计量库时 GET traffic 返回 503 而不是编造默认 100 GiB；数据库错误不再被吞掉。
func TestGetTrafficErrorsNotSwallowed(t *testing.T) {
	store := NewMemoryUserStore()
	svc := NewUserService(store, "k")
	u := newMeteredUser(t, store, "noledger")
	if _, err := svc.GetTraffic(u.ID); !errors.Is(err, errTrafficUnavailable) {
		t.Fatalf("without ledger: %v", err)
	}
	c := newLedger(t, store)
	svc.SetTrafficLedger(c)
	if _, err := svc.GetTraffic(999); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("missing user: %v", err)
	}
	_ = c.Close() // 数据库关闭：必须返回错误
	if tv, err := svc.GetTraffic(u.ID); err == nil {
		t.Fatalf("closed db returned %+v without error", tv)
	}
}

// 管理员“重置流量”：仅 staff；清零、保留限额；写审计（日志）。
func TestAdminTrafficResetEndpoint(t *testing.T) {
	store := NewMemoryUserStore()
	svc := NewUserService(store, "k")
	c := newLedger(t, store)
	svc.SetTrafficLedger(c)
	u := newMeteredUser(t, store, "resetme")
	start := time.Now().UTC().Add(-5 * time.Hour)
	if _, err := c.ResetTrafficPeriod(u, "order:x", start, 777); err != nil {
		t.Fatal(err)
	}
	putUsage(t, c, "n", tokenUID(u), start.Add(time.Hour), 500)
	if p := mustPeriod(t, c, u); p.UsedBytes != 500 {
		t.Fatal(p)
	}
	h := NewUserHandler(svc)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	do := func(uid uint64, staff bool) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/users/"+strconv.FormatUint(u.ID, 10)+"/traffic/reset/", nil)
		req = req.WithContext(WithUser(req, uid, staff))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := do(u.ID, false); code != http.StatusForbidden {
		t.Fatalf("non-staff reset: %d", code)
	}
	if p := mustPeriod(t, c, u); p.UsedBytes != 500 {
		t.Fatal("non-staff reset changed traffic")
	}
	if code := do(1, true); code != http.StatusOK {
		t.Fatalf("staff reset: %d", code)
	}
	if p := mustPeriod(t, c, u); p.UsedBytes != 0 || p.LimitBytes != 777 || p.Gen != 2 {
		t.Fatalf("after admin reset: %+v", p)
	}
}

// 审核 M2：管理端订阅列表与建订阅只走账户周期存储——列表的 limit_bytes/used_bytes 是账户本周期真实值
// （subscription 表旧字段不参与），建订阅给 -1 即账户不限、不给则不改、非法值 400；不重新计量。
func TestAdminSubscriptionsUseAccountPeriod(t *testing.T) {
	store := NewMemoryUserStore()
	svc := NewUserService(store, "k")
	c := newLedger(t, store)
	svc.SetTrafficLedger(c)
	u := newMeteredUser(t, store, "subsview")
	start := time.Now().UTC().Add(-3 * time.Hour)
	if _, err := c.ResetTrafficPeriod(u, "order:m2", start, 5000); err != nil {
		t.Fatal(err)
	}
	putUsage(t, c, "n", tokenUID(u), start.Add(time.Hour), 1234)
	// 旧字段写入假值：不得出现在输出里
	if err := store.CreateSubscription(&Subscription{SubID: "sub_m2", UserID: u.ID, SubSlug: "m2slug", SubToken: "m2tok", Status: true,
		SwitchStatus: "on", LimitBytes: 999, UsedBytes: 888, ExpireAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	h := NewUserHandler(svc)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	call := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = req.WithContext(WithUser(req, 1, true))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	list := func() Subscription {
		rec := call(http.MethodGet, "/api/v1/subscriptions/?user_id="+strconv.FormatUint(u.ID, 10), "")
		var out struct {
			Data struct {
				Results []Subscription `json:"results"`
			} `json:"data"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || len(out.Data.Results) != 1 {
			t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
		}
		return out.Data.Results[0]
	}
	if s := list(); s.LimitBytes != 5000 || s.UsedBytes != 1234 {
		t.Fatalf("subscription list shows %d/%d, want account period 1234/5000", s.UsedBytes, s.LimitBytes)
	}
	base := "/api/v1/users/" + strconv.FormatUint(u.ID, 10) + "/subscriptions/"
	if rec := call(http.MethodPost, base, `{"limit_bytes":-1}`); rec.Code != http.StatusCreated {
		t.Fatalf("create unlimited: %d %s", rec.Code, rec.Body.String())
	}
	if p := mustPeriod(t, c, u); p.LimitBytes != -1 || p.UsedBytes != 1234 || p.Gen != 1 {
		t.Fatalf("after -1: %+v (must be unlimited, not re-metered)", p)
	}
	if rec := call(http.MethodPost, base, `{}`); rec.Code != http.StatusCreated {
		t.Fatalf("create default: %d", rec.Code)
	}
	if p := mustPeriod(t, c, u); p.LimitBytes != -1 {
		t.Fatalf("subscription without limit changed the account limit: %+v (old code defaulted to 100 GiB)", p)
	}
	if rec := call(http.MethodPost, base, `{"limit_bytes":-7}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid limit: %d", rec.Code)
	}
	if v, err := svc.GetTraffic(u.ID); err != nil || v.LimitBytes != -1 || v.State != accountActive {
		t.Fatalf("traffic view: %+v %v", v, err)
	}
}

// 履约接入：新购与续费都开始新周期（已用清零、限额 = 新套餐、起点 = 履约时刻）；同一订单重放不清零；
// 退款不重置也不恢复；管理员手动续期不重新计量；无限套餐 -1；套餐流量 0 报错且不续期。
func TestFulfillmentResetsTrafficPeriod(t *testing.T) {
	payDB, aeroDB, _, _, wh, _, userSvc, _ := setupTestPaymentEnv(t)
	c := newLedger(t, aeroDB)
	userSvc.SetTrafficLedger(c)
	u, err := userSvc.Register(CreateUserParams{Username: "fulfill_u", Password: "Password123#", Email: "f@aero-net.com"})
	if err != nil {
		t.Fatal(err)
	}
	uid := tokenUID(u)
	unlimited, err := aeroDB.CreatePlan(&Plan{Name: "无限", PeriodType: "month", PeriodValue: 1, PriceCents: 1, TrafficBytes: -1, Status: true})
	if err != nil {
		t.Fatal(err)
	}
	broken, err := aeroDB.CreatePlan(&Plan{Name: "坏套餐", PeriodType: "month", PeriodValue: 1, PriceCents: 1, TrafficBytes: 0, Status: true})
	if err != nil {
		t.Fatal(err)
	}
	pay := func(orderNo string, planID int64) (*IncomeRecord, error) {
		t.Helper()
		o := &Order{OrderNo: orderNo, UserID: u.ID, PlanID: uint64(planID), PlanName: "p", AmountCents: 999, PayChannel: "creem", Status: "pending", CreatedAt: time.Now()}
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
		return inc, wh.fulfillSubscription(inc)
	}
	fresh := func() *User {
		t.Helper()
		v, err := aeroDB.GetUser(u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	if _, err := pay("ORD-T1", 1); err != nil { // 默认月度套餐 100 GiB
		t.Fatal(err)
	}
	p1 := mustPeriod(t, c, fresh())
	if p1.Gen != 1 || p1.LimitBytes != 100<<30 || p1.UsedBytes != 0 {
		t.Fatalf("after first purchase: %+v", p1)
	}
	putUsage(t, c, "n", uid, time.Now(), 12345) // 当前小时：续费时成为 baseline
	if p := mustPeriod(t, c, fresh()); p.UsedBytes != 12345 {
		t.Fatalf("used = %d", p.UsedBytes)
	}

	// 管理员手动续期：不重新计量
	if _, err := userSvc.RenewUser(u.ID, "手动", 1, 0); err != nil {
		t.Fatal(err)
	}
	if p := mustPeriod(t, c, fresh()); p.UsedBytes != 12345 || p.Gen != 1 {
		t.Fatalf("admin renew reset traffic: %+v", p)
	}

	// 续费无限套餐：清零、限额 -1、起点 = 履约时刻
	before := time.Now().Add(-time.Second)
	inc2, err := pay("ORD-T2", unlimited.ID)
	if err != nil {
		t.Fatal(err)
	}
	p2 := mustPeriod(t, c, fresh())
	if p2.Gen != 2 || p2.LimitBytes != -1 || p2.PeriodStart.Before(before) {
		t.Fatalf("after renew: %+v", p2)
	}
	putUsage(t, c, "n", uid, time.Now().Add(2*time.Hour), 50)
	usedAfterRenew := mustPeriod(t, c, fresh()).UsedBytes
	if usedAfterRenew != 50 {
		t.Fatalf("used after renew = %d, want 50", usedAfterRenew)
	}
	// 同一订单再次履约（对账重放）：流量不再清零
	if err := userSvc.ResetTrafficForOrder(u.ID, "ORD-T2", &BillingPlan{TrafficBytes: -1}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if p := mustPeriod(t, c, fresh()); p.UsedBytes != 50 || p.Gen != 2 {
		t.Fatalf("replay reset traffic: %+v", p)
	}

	// 退款：流量不重置、不恢复
	if err := wh.revokeSubscription(inc2); err != nil {
		t.Fatal(err)
	}
	if p := mustPeriod(t, c, fresh()); p.UsedBytes != 50 || p.Gen != 2 || p.LimitBytes != -1 {
		t.Fatalf("refund touched traffic: %+v", p)
	}

	// 套餐流量 0：履约报错，到期不变（不会先续期后失败）
	expBefore := fresh().ExpireAt
	if _, err := pay("ORD-T3", broken.ID); !errors.Is(err, errPlanTrafficInvalid) {
		t.Fatalf("plan with 0 traffic: %v", err)
	}
	if !fresh().ExpireAt.Equal(expBefore) {
		t.Fatal("expiry changed although fulfillment failed")
	}
	if p := mustPeriod(t, c, fresh()); p.Gen != 2 {
		t.Fatalf("broken plan reset traffic: %+v", p)
	}
}

// 审核 M3：履约与续费按下单时的套餐快照执行——下单后套餐被删除，首单与续费仍按快照开通、重置流量；
// 没有快照的订单转人工（webhook 200 不让渠道重投，订单置 manual_review，对账不再重试），不开通、不动流量。
func TestFulfillmentUsesOrderPlanSnapshot(t *testing.T) {
	e := newS2Env(t)
	e.configureCreem()
	traffic := int64(7 << 30)
	if err := e.aeroDB.UpdatePlan(1, nil, nil, &traffic, nil, nil); err != nil {
		t.Fatal(err)
	}
	u, _ := e.user("m3_snap", false)
	const ord = "ORD-M3-SNAP"
	e.newOrder(ord, u.ID, 1, 999)
	if err := e.aeroDB.DeletePlan(1); err != nil { // 下单后套餐被删
		t.Fatal(err)
	}
	period := func(uid uint64) TrafficPeriod {
		t.Helper()
		v, err := e.aeroDB.GetUser(uid)
		if err != nil {
			t.Fatal(err)
		}
		return mustPeriod(t, e.userSvc.traffic, v)
	}
	if rec := e.webhook(creemCheckoutBody("evt_m3_co", ord, "tran_M3A", 999)); rec.Code != http.StatusOK {
		t.Fatalf("checkout with deleted plan: %d %s", rec.Code, rec.Body.String())
	}
	e.assertMonthsAhead(u.ID, 1, "first order from snapshot")
	if p := period(u.ID); p.LimitBytes != traffic || p.Gen != 1 {
		t.Fatalf("period after snapshot fulfilment: %+v", p)
	}
	// 续费（首单已 completed，新一期）：取首单快照
	if rec := e.webhook(creemSubPaidBody("evt_m3_p2", ord, "tran_M3B", 999)); rec.Code != http.StatusOK {
		t.Fatalf("renewal with deleted plan: %d %s", rec.Code, rec.Body.String())
	}
	e.assertMonthsAhead(u.ID, 2, "renewal from the first order's snapshot")
	if p := period(u.ID); p.LimitBytes != traffic || p.Gen != 2 {
		t.Fatalf("period after snapshot renewal: %+v", p)
	}

	// 没有快照（下单时套餐就不存在）：转人工
	v, _ := e.user("m3_nosnap", false)
	const ord2 = "ORD-M3-NOSNAP"
	e.newOrder(ord2, v.ID, 99999, 999)
	if rec := e.webhook(creemCheckoutBody("evt_m3_co2", ord2, "tran_M3C", 999)); rec.Code != http.StatusOK {
		t.Fatalf("missing snapshot must not make the provider retry: %d %s", rec.Code, rec.Body.String())
	}
	if o, _ := e.aeroDB.GetOrderByOrderNo(ord2); o == nil || o.Status != orderStatusManualReview {
		t.Fatalf("order not moved to manual review: %+v", o)
	}
	if n, err := e.wh.ReconcileUnfulfilledOrders(); err != nil || n != 0 {
		t.Fatalf("reconcile retried a manual-review order: n=%d err=%v", n, err)
	}
	if subs, _ := e.aeroDB.ListSubscriptions(v.ID); len(subs) != 0 {
		t.Fatalf("manual-review order opened %d subscription(s)", len(subs))
	}
	if p := period(v.ID); p.Gen != 0 {
		t.Fatalf("manual-review order reset traffic: %+v", p)
	}
}

// 超额账户取订阅 403（签名模式同时拒签）；staff 不受限；重置流量后恢复。
func TestSubscriptionRefusedWhenQuotaExceeded(t *testing.T) {
	store := NewMemoryUserStore()
	c := newLedger(t, store)
	issuer, err := LoadOrCreateTokenIssuer(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sb := NewSubBuilder(store, nil, nil, nil)
	sb.SetTokenIssuer(issuer, true)
	sb.SetTrafficLedger(c)
	u := newMeteredUser(t, store, "subq")
	start := time.Now().UTC().Add(-3 * time.Hour)
	if _, err := c.ResetTrafficPeriod(u, "order:q", start, 100); err != nil {
		t.Fatal(err)
	}
	if _, status, err := sb.BuildSubscriptionDoc(u, "", "", false); status == http.StatusForbidden {
		t.Fatalf("under quota refused: %v", err)
	}
	putUsage(t, c, "n", tokenUID(u), start.Add(time.Hour), 100)
	mustPeriod(t, c, u)
	if _, status, err := sb.BuildSubscriptionDoc(u, "", "", false); status != http.StatusForbidden || !errors.Is(err, errQuotaExceeded) {
		t.Fatalf("over quota: status %d err %v", status, err)
	}
	if _, err := c.ResetTrafficPeriod(u, "admin:r1", time.Now(), 100); err != nil {
		t.Fatal(err)
	}
	if _, status, err := sb.BuildSubscriptionDoc(u, "", "", false); status == http.StatusForbidden {
		t.Fatalf("after reset still refused: %v", err)
	}
}
