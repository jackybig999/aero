// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"runtime"
	"testing"
	"time"
)

func TestRateTrackerSampling(t *testing.T) {
	tr := newRateTracker()
	clock := time.Unix(1_000_000, 0)
	tr.now = func() time.Time { return clock }
	c := tr.cell("u1")
	c.add(500, 1000)

	// 第一次采样只建立基线：速率 0
	tr.sample(clock, nil)
	if s := tr.snapshot()["u1"]; s.UpBps != 0 || s.DownBps != 0 {
		t.Fatalf("baseline sample must report 0: %+v", s)
	}

	// 5 秒内上行 5000、下行 20000 → 1000 / 4000 字节每秒
	clock = clock.Add(5 * time.Second)
	c.add(5000, 20000)
	tr.sample(clock, nil)
	s := tr.snapshot()["u1"]
	if s.UpBps != 1000 || s.DownBps != 4000 {
		t.Fatalf("rate = %+v, want up 1000 down 4000", s)
	}
	if s.LastSeen != clock.Unix() {
		t.Fatalf("traffic must refresh last_seen: %d vs %d", s.LastSeen, clock.Unix())
	}

	// 间隔按实际时间算（采样延迟到 10 秒也不虚高）
	clock = clock.Add(10 * time.Second)
	c.add(10000, 0)
	tr.sample(clock, nil)
	if s := tr.snapshot()["u1"]; s.UpBps != 1000 || s.DownBps != 0 {
		t.Fatalf("elapsed-based rate = %+v", s)
	}

	// 没流量：速率回到 0，last_seen 停在最后一次有流量的时刻
	last := clock.Unix()
	clock = clock.Add(5 * time.Second)
	tr.sample(clock, nil)
	s = tr.snapshot()["u1"]
	if s.UpBps != 0 || s.DownBps != 0 || s.LastSeen != last {
		t.Fatalf("idle sample = %+v, want rates 0 and last_seen %d", s, last)
	}

	// 在线但没有流量：last_seen 跟着走
	clock = clock.Add(5 * time.Second)
	tr.sample(clock, map[string]int{"u1": 1})
	if s := tr.snapshot()["u1"]; s.LastSeen != clock.Unix() {
		t.Fatalf("online must refresh last_seen: %+v", s)
	}
}

func TestRateTrackerNilAndEmptyUIDSafe(t *testing.T) {
	var tr *rateTracker
	if tr.cell("u") != nil || tr.snapshot() != nil {
		t.Fatal("nil tracker must be inert")
	}
	tr.sample(time.Now(), nil)
	if newRateTracker().cell("") != nil {
		t.Fatal("empty uid must not create a cell")
	}
	var nilCell *usageCell
	nilCell.Add(1, 1) // 不 panic
}

// 离线且无流量超过保留期的单元被清掉；仍在线或刚有流量的保留。
func TestRateTrackerPrunesIdleCells(t *testing.T) {
	tr := newRateTracker()
	clock := time.Unix(2_000_000, 0)
	tr.now = func() time.Time { return clock }
	tr.cell("gone")
	tr.cell("online")
	tr.cell("busy").add(1, 1)
	tr.sample(clock, map[string]int{"online": 1})

	clock = clock.Add(rateIdleRetention + time.Hour)
	tr.cell("busy").add(1, 0) // 只往里加，不刷新 last_seen 之外的状态
	tr.sample(clock, map[string]int{"online": 1})
	snap := tr.snapshot()
	if _, ok := snap["gone"]; ok {
		t.Fatal("idle offline cell must be pruned after retention")
	}
	if _, ok := snap["online"]; !ok {
		t.Fatal("online cell must be kept")
	}
	if _, ok := snap["busy"]; !ok {
		t.Fatal("cell with traffic must be kept")
	}
}

// 没开计量也要有速率：用户 token 取到游离单元，Add 进入速率；开了计量后与计量单元共享同一 uid 的速率，且计量字节不受影响。
func TestUsageCellFeedsRateWithAndWithoutMeter(t *testing.T) {
	f := newUsersFixture(t)
	qs := f.srv.quicServer
	uid := f.uid("alice")
	alice, _ := f.srv.subStore.GetUserSub("alice111111")
	qs.rates.sample(f.now, nil) // 基线

	// 关计量
	m := qs.usageMeter.Load()
	qs.SetUsageMeter(nil)
	cell := qs.usageCell(alice.Token)
	if cell == nil || cell.uid != uid || cell.iss != "edge" {
		t.Fatalf("cell without meter = %+v, want detached cell for %s", cell, uid)
	}
	cell.Add(1000, 3000)
	qs.rates.sample(f.now.Add(5*time.Second), nil)
	if s := qs.rates.snapshot()[uid]; s.UpBps != 200 || s.DownBps != 600 {
		t.Fatalf("rate without meter = %+v", s)
	}

	// 开计量：同一 uid，计量单元也进速率；计量字节只含计量单元自己的
	qs.SetUsageMeter(m)
	mc := qs.usageCell(alice.Token)
	if mc == nil || mc == cell {
		t.Fatalf("metered cell must be the meter's own cell: %p vs %p", mc, cell)
	}
	before := mc.up.Load()
	mc.Add(500, 0)
	if mc.up.Load()-before != 500 {
		t.Fatal("metered bytes lost")
	}
	qs.rates.sample(f.now.Add(10*time.Second), nil)
	if s := qs.rates.snapshot()[uid]; s.UpBps != 100 {
		t.Fatalf("rate with meter = %+v, want up 100", s)
	}

	// 无法识别 uid 的 token（管理员/引导 token）不统计
	if qs.usageCell("not-a-user-token") != nil {
		t.Fatal("unknown token must have no cell")
	}
}

// 列表、详情里能看到速率与 last_seen（local 与 sub 都有），没流量的用户恒为 0。
func TestUserViewShowsRateAndLastSeen(t *testing.T) {
	f := newUsersFixture(t)
	qs := f.srv.quicServer
	alice, _ := f.srv.subStore.GetUserSub("alice111111")
	subUID := "u_aaaaaa-1"

	qs.rates.sample(f.now, nil)
	qs.usageCell(alice.Token).Add(2000, 10000)
	qs.rates.cell(subUID).add(0, 500)
	at := f.now.Add(5 * time.Second)
	qs.rates.sample(at, map[string]int{f.uid("alice"): 2, subUID: 1})

	l := f.list(UserListQuery{})
	by := map[string]UserView{}
	for _, v := range l.Items {
		by[v.UID] = v
	}
	a := by[f.uid("alice")]
	if a.RateUpBps != 400 || a.RateDownBps != 2000 || a.LastSeen != at.Unix() {
		t.Fatalf("alice = up %d down %d last_seen %d", a.RateUpBps, a.RateDownBps, a.LastSeen)
	}
	if s := by[subUID]; s.RateDownBps != 100 || s.LastSeen != at.Unix() {
		t.Fatalf("sub user = down %d last_seen %d", s.RateDownBps, s.LastSeen)
	}
	if e := by[f.uid("erin1")]; e.RateUpBps != 0 || e.RateDownBps != 0 || e.LastSeen != 0 {
		t.Fatalf("never-seen user must stay 0: %+v", e)
	}
	got, _, err := f.srv.getUser(f.uid("alice"))
	if err != nil || got.RateUpBps != 400 {
		t.Fatalf("getUser rate = %+v err %v", got, err)
	}
	// 按速率排序
	desc := f.list(UserListQuery{Sort: "rate_down_bps", Order: "desc", Limit: 1})
	if len(desc.Items) != 1 || desc.Items[0].UID != f.uid("alice") {
		t.Fatalf("sort by rate_down_bps desc: %v", uidsOf(desc))
	}
}

// 后台采样协程：随服务器启动、能真的算出速率、只启动一次、Close 后退出（不泄漏）。
func TestRateSamplerLifecycle(t *testing.T) {
	old := rateSampleInterval
	rateSampleInterval = 20 * time.Millisecond
	t.Cleanup(func() { rateSampleInterval = old })

	qs := &QUICServer{rates: newRateTracker(), connTracker: NewConnTracker(), stopCh: make(chan struct{})}
	before := runtime.NumGoroutine()
	qs.startRateSampler()
	qs.startRateSampler() // 幂等
	c := qs.rates.cell("u_rate")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c.add(100, 0)
		if qs.rates.snapshot()["u_rate"].UpBps > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if qs.rates.snapshot()["u_rate"].UpBps == 0 {
		t.Fatal("sampler goroutine never produced a rate")
	}
	close(qs.stopCh)
	deadline = time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Fatalf("sampler goroutine leaked: %d > %d", n, before)
	}
}

// Server.Start 必须启动采样协程（接线点漏掉时用户列表的速率会恒为 0，其它测试发现不了）。
func TestServerStartLaunchesRateSampler(t *testing.T) {
	f := newRemoteFixture(t, nil)
	ranBefore := true
	f.srv.quicServer.rateSamplerOnce.Do(func() { ranBefore = false })
	if !ranBefore {
		t.Fatal("Server.Start did not start the rate sampler")
	}
}

// 落盘失败把字节退回计量单元时，不得再计入速率（审核发现：退回曾经走 Add，同一批字节在速率里被算两遍）。
func TestFlushFailureDoesNotInflateRate(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 30, 0, 0, time.UTC)
	m, _ := newTestMeter(t, &now)
	rt := newRateTracker()
	c := m.CellFor("user_flush01", "sub")
	c.rate.Store(rt.cell("user_flush01"))
	c.Add(1000, 2000)
	if _, err := m.store.db.Exec(`CREATE TRIGGER fail_usage BEFORE INSERT ON usage BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := m.Flush(); err == nil {
			t.Fatal("flush must fail while the trigger is installed")
		}
	}
	if c.up.Load() != 1000 || c.down.Load() != 2000 {
		t.Fatalf("metered bytes must be restored exactly: %d/%d", c.up.Load(), c.down.Load())
	}
	rc := rt.cell("user_flush01")
	if rc.up.Load() != 1000 || rc.down.Load() != 2000 {
		t.Fatalf("rate counters double counted after failed flush: %d/%d", rc.up.Load(), rc.down.Load())
	}
}

// 计量单元比速率单元活得久：速率单元被清理后，同一 uid 重连要指向新建的速率单元，之后的流量与最近在线才不丢。
func TestUsageCellRelinksRateCellAfterPrune(t *testing.T) {
	f := newUsersFixture(t)
	qs := f.srv.quicServer
	alice, _ := f.srv.subStore.GetUserSub("alice111111")
	uid := f.uid("alice")
	first := qs.usageCell(alice.Token)
	if first == nil || qs.rates.snapshot()[uid].LastSeen == 0 {
		t.Fatal("first session must register the uid")
	}
	// 离线 30 天且无流量 → 采样清掉速率单元
	qs.rates.sample(f.now, nil)
	qs.rates.sample(f.now.Add(rateIdleRetention+time.Hour), nil)
	if _, ok := qs.rates.snapshot()[uid]; ok {
		t.Fatal("idle cell must have been pruned")
	}
	// 用户回来：同一个计量单元（m.cells 不删）要重新指向新的速率单元
	again := qs.usageCell(alice.Token)
	if again != first {
		t.Fatal("metering cell is expected to be shared per uid")
	}
	again.Add(100, 0)
	qs.rates.sample(f.now.Add(rateIdleRetention+time.Hour+5*time.Second), nil)
	if s := qs.rates.snapshot()[uid]; s.UpBps != 20 || s.LastSeen == 0 {
		t.Fatalf("traffic after reconnect lost (orphan rate cell): %+v", s)
	}
}

// 热开计量：会话建立时没开计量拿到的是游离单元，它的字节不进计量（不会凭空计费），速率照常。
func TestDetachedCellBytesNeverMetered(t *testing.T) {
	f := newUsersFixture(t)
	qs := f.srv.quicServer
	alice, _ := f.srv.subStore.GetUserSub("alice111111")
	m := qs.usageMeter.Load()
	qs.SetUsageMeter(nil)
	detached := qs.usageCell(alice.Token)
	qs.SetUsageMeter(m)
	before := m.pending(f.uid("alice"))
	detached.Add(777, 0)
	if got := m.pending(f.uid("alice")); got != before {
		t.Fatalf("detached cell bytes leaked into metering: %d -> %d", before, got)
	}
	if qs.rates.cell(f.uid("alice")).up.Load() != 777 {
		t.Fatal("detached cell must still feed the rate")
	}
}

// 间隔为 0 或负（时钟回拨）时不除零、不出负速率。
func TestRateTrackerNonPositiveElapsed(t *testing.T) {
	tr := newRateTracker()
	clock := time.Unix(3_000_000, 0)
	tr.now = func() time.Time { return clock }
	c := tr.cell("u")
	tr.sample(clock, nil)
	c.add(1000, 1000)
	tr.sample(clock, nil) // 同一时刻
	if s := tr.snapshot()["u"]; s.UpBps != 0 || s.DownBps != 0 {
		t.Fatalf("zero elapsed: %+v", s)
	}
	c.add(1000, 1000)
	tr.sample(clock.Add(-time.Minute), nil) // 时钟回拨
	if s := tr.snapshot()["u"]; s.UpBps < 0 || s.DownBps < 0 {
		t.Fatalf("negative elapsed: %+v", s)
	}
}
