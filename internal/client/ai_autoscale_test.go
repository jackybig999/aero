// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestDesiredSlots(t *testing.T) {
	for _, c := range []struct{ active, per, min, max, want int }{
		{0, 4, 3, 6, 3},    // 空闲：起步条数
		{12, 4, 3, 6, 3},   // 12/4=3
		{13, 4, 3, 6, 4},   // 向上取整
		{24, 4, 3, 6, 6},   // 刚好到上限
		{100, 4, 3, 6, 6},  // 不超过上限
		{5, 4, 3, 2, 2},    // 上限小于起步：以上限为准（调用方会把 min 夹到上限）
		{10, 0, 1, 16, 10}, // perSlot 非法按 1
	} {
		if got := desiredSlots(c.active, c.per, min(c.min, c.max), c.max); got != c.want {
			t.Errorf("desiredSlots(%d,%d,%d,%d) = %d, want %d", c.active, c.per, c.min, c.max, got, c.want)
		}
	}
}

func TestFlowTableActiveAndPinnedCounts(t *testing.T) {
	tb := newTCPFlowTable()
	now := time.Now()
	tb.now = func() time.Time { return now }
	key := func(p uint16) tcpFlowKey {
		return tcpFlowKey{dst: netip.MustParseAddr("203.0.113.9"), dport: 443, sport: p}
	}
	tb.set(key(1), flowReliable, 1)
	tb.set(key(2), flowReliable, 1)
	tb.set(key(3), flowReliable, 2)
	tb.set(key(4), flowDefault, 0) // default 不计
	now = now.Add(20 * time.Second)
	tb.set(key(5), flowAI, 3)
	if got := tb.activeCount(5 * time.Second); got != 1 {
		t.Errorf("activeCount(5s) = %d, want 1（只有 20 秒后新建的那条）", got)
	}
	if got := tb.activeCount(time.Minute); got != 4 {
		t.Errorf("activeCount(1m) = %d, want 4（default 流不计）", got)
	}
	if got := tb.pinnedCount(1, time.Minute); got != 2 {
		t.Errorf("pinnedCount(gen1) = %d, want 2", got)
	}
	if got := tb.pinnedCount(1, 10*time.Second); got != 0 {
		t.Errorf("pinnedCount(gen1, 10s) = %d, want 0（都超过 10 秒没有包）", got)
	}
	if got := tb.pinnedCount(9, time.Minute); got != 0 {
		t.Errorf("没有流的代次应为 0，got %d", got)
	}
}

// 自动增减：连上时开满上限 6 条；空闲且槽位上没有流时从最高槽位起逐条回收到 3 条；连接多了再加开回 6 条。
func TestAIAutoScaleShrinksWhenIdleAndGrowsOnDemand(t *testing.T) {
	t.Setenv(rAutoEnv, "1")
	t.Setenv(rSessionsEnv, "")
	origTick, origQuiet, origGap, origWin, origHold := autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold
	autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold = 15*time.Millisecond, 120*time.Millisecond, 30*time.Millisecond, 120*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() {
		autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold = origTick, origQuiet, origGap, origWin, origHold
	})

	h := startAIHarnessSlots(t, bothTransports, true, nil, 6, func(int) error { return nil })
	h.waitState(t, AIChannelUp)
	m := h.waitSlotsUp(t, 6) // 连上时开满上限
	top := h.slotConn(5)     // 之后被回收的槽位 5 的连接必须被关闭（节点据此释放会话与地址）

	// 没有任何流：回收到下限 3 条（槽位 0~2 保留）
	waitUntil(t, "空闲回收到 3 条", func() bool {
		return !m.AILinkUp(5) && !m.AILinkUp(4) && !m.AILinkUp(3) && m.AILinkUp(0) && m.AILinkUp(1) && m.AILinkUp(2)
	})
	h.eng.ai.mu.Lock()
	slots := h.eng.ai.slots
	h.eng.ai.mu.Unlock()
	if slots != 3 {
		t.Fatalf("回收后 slots = %d, want 3", slots)
	}
	waitUntil(t, "被回收槽位的连接被关闭", func() bool {
		select {
		case <-top.closed:
			return true
		default:
			return false
		}
	})
	time.Sleep(150 * time.Millisecond)
	if m.AILinkUp(3) {
		t.Fatal("回收后不应自己又拨起来")
	}

	// 25 条活跃连接 → 加开到上限 6
	gen0 := m.slotGen(0)
	keepAlive := make(chan struct{})
	done := make(chan struct{})
	go func() { // 让这些流在测试期间持续“活跃”
		defer close(done)
		for {
			select {
			case <-keepAlive:
				return
			case <-time.After(20 * time.Millisecond):
				for i := 0; i < 25; i++ {
					m.cls.flows.set(tcpFlowKey{dst: netip.MustParseAddr("203.0.113.9"), dport: 443, sport: uint16(1000 + i)}, flowReliable, gen0)
				}
			}
		}
	}()
	h.waitSlotsUp(t, 6)
	close(keepAlive)
	<-done
	if s, _ := h.eng.AIChannel(); s != AIChannelUp {
		t.Fatalf("自动增减不应改变通道状态，got %q", s)
	}
	if n := m.stats.reliableReset.Load(); n != 0 {
		t.Fatalf("自动增减不应让任何连接收到 RST，reliableReset=%d", n)
	}
	if n := m.stats.aiLinksFailed.Load(); n != 0 {
		t.Fatalf("自动回收不是链路故障，aiLinksFailed=%d", n)
	}
}

// 槽位上还有固定的流：不回收；流静默超过期限后才回收。
func TestAIAutoScaleKeepsSlotWithPinnedFlows(t *testing.T) {
	t.Setenv(rAutoEnv, "1")
	t.Setenv(rSessionsEnv, "")
	origTick, origQuiet, origGap, origWin, origHold := autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold
	autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold = 15*time.Millisecond, 300*time.Millisecond, 20*time.Millisecond, 100*time.Millisecond, 300*time.Millisecond
	origRetry := autoShrinkRetry
	autoShrinkRetry = 100 * time.Millisecond // 被固定的流挡住后很快再查
	t.Cleanup(func() { autoShrinkRetry = origRetry })
	t.Cleanup(func() {
		autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold = origTick, origQuiet, origGap, origWin, origHold
	})

	h := startAIHarnessSlots(t, bothTransports, true, nil, 6, func(int) error { return nil })
	h.waitState(t, AIChannelUp)
	m := h.waitSlotsUp(t, 6)
	// 一条流固定在最高槽位 5 上并持续有包（每 20ms 刷新一次）：直到它静默为止，槽位 5 都不能被回收
	gen5 := m.slotGen(5)
	pinned := tcpFlowKey{dst: netip.MustParseAddr("203.0.113.77"), dport: 443, sport: 4000}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			m.cls.flows.set(pinned, flowReliable, gen5)
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	time.Sleep(900 * time.Millisecond) // 远超 hold（300ms）与 quiet（300ms）：若不看固定的流，槽位 5 早被回收
	if !m.AILinkUp(5) {
		close(stop)
		<-done
		t.Fatal("槽位 5 上还有活跃的固定流，不应被回收")
	}
	close(stop)
	<-done
	waitUntil(t, "流静默超过期限后回收到 3 条", func() bool { return !m.AILinkUp(5) && !m.AILinkUp(4) && !m.AILinkUp(3) })
}

// 突发之间的短暂回落（短于 autoShrinkHold）不回收；回落持续超过它才回收。
func TestAIAutoScaleHoldPreventsFlapping(t *testing.T) {
	t.Setenv(rAutoEnv, "1")
	t.Setenv(rSessionsEnv, "")
	origTick, origQuiet, origGap, origWin, origHold := autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold
	autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold = 15*time.Millisecond, 20*time.Millisecond, 10*time.Millisecond, 60*time.Millisecond, 1200*time.Millisecond
	t.Cleanup(func() {
		autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold = origTick, origQuiet, origGap, origWin, origHold
	})

	h := startAIHarnessSlots(t, bothTransports, true, nil, 6, func(int) error { return nil })
	h.waitState(t, AIChannelUp)
	m := h.waitSlotsUp(t, 6)
	gen0 := m.slotGen(0)
	key := func(i int) tcpFlowKey {
		return tcpFlowKey{dst: netip.MustParseAddr("203.0.113.9"), dport: 443, sport: uint16(3000 + i)}
	}
	burst := func(d time.Duration) {
		end := time.Now().Add(d)
		for time.Now().Before(end) {
			for i := 0; i < 25; i++ {
				m.cls.flows.set(key(i), flowReliable, gen0)
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
	clear := func() {
		for i := 0; i < 25; i++ {
			m.cls.flows.remove(key(i))
		}
	}
	burst(200 * time.Millisecond) // 需求高：计时清零
	clear()
	time.Sleep(250 * time.Millisecond) // 回落 250ms < hold 1200ms
	if !m.AILinkUp(5) {
		t.Fatal("回落短于 hold 就回收了槽位 5（来回抖动）")
	}
	burst(100 * time.Millisecond) // 又来一波：计时清零
	clear()
	time.Sleep(250 * time.Millisecond)
	if !m.AILinkUp(5) {
		t.Fatal("第二次短暂回落后槽位 5 不应被回收")
	}
	waitUntil(t, "回落持续超过 hold 后回收", func() bool { return !m.AILinkUp(5) })
}

// 回退开关 AERO_R_AUTO=0：按上限一次开满，不起自动协程。
func TestAIAutoScaleDisabledOpensAllSlots(t *testing.T) {
	t.Setenv(rAutoEnv, "0")
	t.Setenv(rSessionsEnv, "")
	h := startAIHarnessSlots(t, bothTransports, true, nil, 6, func(int) error { return nil })
	h.waitState(t, AIChannelUp)
	h.waitSlotsUp(t, 6)
}

// 上限不超过起步条数时不需要自动增减：直接开满。
func TestAIAutoScaleSkippedWhenCapAtMostInitial(t *testing.T) {
	t.Setenv(rAutoEnv, "1")
	t.Setenv(rSessionsEnv, "")
	h := startAIHarnessSlots(t, bothTransports, true, nil, 2, func(int) error { return nil })
	h.waitState(t, AIChannelUp)
	h.waitSlotsUp(t, 2)
}

// 有槽位还没接入（拨号失败、重拨中）时不回收其他槽位：先等恢复稳定。
func TestAIAutoScaleDoesNotShrinkWhileASlotIsDown(t *testing.T) {
	t.Setenv(rAutoEnv, "1")
	t.Setenv(rSessionsEnv, "")
	origTick, origQuiet, origGap, origWin, origHold := autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold
	autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold = 15*time.Millisecond, 20*time.Millisecond, 10*time.Millisecond, 60*time.Millisecond, 30*time.Millisecond
	t.Cleanup(func() {
		autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold = origTick, origQuiet, origGap, origWin, origHold
	})

	var failing atomic.Bool
	failing.Store(true)
	h := startAIHarnessSlots(t, bothTransports, true, nil, 6, func(idx int) error {
		if idx == 4 && failing.Load() {
			return errors.New("transient dial failure")
		}
		return nil
	})
	h.waitState(t, AIChannelUp)
	m := h.waitSlotsUp(t, 4)
	time.Sleep(400 * time.Millisecond) // 远超 hold：若不加保护，槽位 5 早已被回收
	if !m.AILinkUp(5) {
		t.Fatal("槽位 4 还没接入时不应回收槽位 5")
	}
	failing.Store(false) // 槽位 4 恢复后才允许逐条回收
	waitUntil(t, "恢复后回收到 3 条", func() bool { return !m.AILinkUp(5) && !m.AILinkUp(4) && !m.AILinkUp(3) })
}

// 回收分两步：回收中的链路不再接新连接，但已固定的流照常走；回收期间又有流固定上去则恢复。
func TestAIAutoScaleDrainAbortsWhenAFlowPinsDuringDrain(t *testing.T) {
	t.Setenv(rAutoEnv, "1")
	t.Setenv(rSessionsEnv, "")
	origTick, origQuiet, origGap, origWin, origHold, origRetry := autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold, autoShrinkRetry
	autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold, autoShrinkRetry = 250*time.Millisecond, 10*time.Second, 10*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond, 10*time.Second
	t.Cleanup(func() {
		autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold, autoShrinkRetry = origTick, origQuiet, origGap, origWin, origHold, origRetry
	})
	h := startAIHarnessSlots(t, bothTransports, true, nil, 6, func(int) error { return nil })
	h.waitState(t, AIChannelUp)
	m := h.waitSlotsUp(t, 6)
	draining := func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		l := m.slots[5]
		return l != nil && l.draining
	}
	waitUntil(t, "槽位 5 进入回收中", draining)
	// 回收中：新连接不会被选到槽位 5（gens 里没有它），已有的链路仍在 links 里
	ls := m.set.Load()
	if len(ls.gens) != 5 || len(ls.links) != 6 {
		t.Fatalf("回收中应有 5 条可接新连接、6 条链路，got gens=%d links=%d", len(ls.gens), len(ls.links))
	}
	// 回收期间一条流固定到槽位 5（模拟在途写入刚把它固定上去）
	m.cls.flows.set(tcpFlowKey{dst: netip.MustParseAddr("203.0.113.88"), dport: 443, sport: 5000}, flowReliable, m.slotGen(5))
	waitUntil(t, "发现固定的流后恢复", func() bool { return !draining() })
	time.Sleep(300 * time.Millisecond)
	if !m.AILinkUp(5) {
		t.Fatal("有固定的流时槽位 5 不应被撤下")
	}
	if n := m.stats.reliableReset.Load(); n != 0 {
		t.Fatalf("reliableReset=%d", n)
	}
}

// 拨号期间槽位被回收：拨到的连接直接关闭，不接入、不重拨。
func TestAIAutoScaleStaleDialIsClosedNotAttached(t *testing.T) {
	t.Setenv(rAutoEnv, "0") // 固定上限开满；手动模拟“拨号期间槽位被回收”，不起控制协程
	t.Setenv(rSessionsEnv, "")
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	h := startAIHarnessSlots(t, bothTransports, true, nil, 6, func(idx int) error {
		if idx == 5 {
			select {
			case started <- struct{}{}:
			default:
			}
			<-release // 槽位 5 的拨号卡住，直到测试放行
		}
		return nil
	})
	h.waitState(t, AIChannelUp)
	m := h.waitSlotsUp(t, 5)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("槽位 5 的拨号没有开始")
	}
	h.eng.ai.mu.Lock()
	h.eng.ai.slots = 5 // 此刻槽位 5 被回收
	h.eng.ai.mu.Unlock()
	close(release)
	time.Sleep(300 * time.Millisecond)
	if m.AILinkUp(5) {
		t.Fatal("拨号期间被回收的槽位不应接入")
	}
	if got := h.dialsOf(5); got != 1 {
		t.Fatalf("槽位 5 拨号 %d 次，want 1（不重拨）", got)
	}
	if g := m.linkGen.Load(); g != 5 {
		t.Fatalf("linkGen=%d：槽位 5 曾被接入又撤下（会让刚固定上去的流收到 RST），应从未接入（want 5）", g)
	}
	select {
	case <-h.slotConn(5).closed:
	default:
		t.Fatal("拨到的连接应被关闭")
	}
	if m.stats.reliableReset.Load() != 0 {
		t.Fatal("不应有 RST")
	}
}

// 回收分两步：标记回收中之后，至少等两个检查周期才真正撤下（让在途的写入先结束）。
func TestAIAutoScaleDrainWaitsTwoTicksBeforeRemoval(t *testing.T) {
	t.Setenv(rAutoEnv, "1")
	t.Setenv(rSessionsEnv, "")
	origTick, origQuiet, origGap, origWin, origHold, origRetry := autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold, autoShrinkRetry
	autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold, autoShrinkRetry = 100*time.Millisecond, 50*time.Millisecond, 10*time.Millisecond, 50*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() {
		autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold, autoShrinkRetry = origTick, origQuiet, origGap, origWin, origHold, origRetry
	})
	h := startAIHarnessSlots(t, bothTransports, true, nil, 6, func(int) error { return nil })
	h.waitState(t, AIChannelUp)
	m := h.waitSlotsUp(t, 6)
	var t0 time.Time
	waitUntil(t, "槽位 5 进入回收中", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		if l := m.slots[5]; l != nil && l.draining {
			if t0.IsZero() {
				t0 = time.Now()
			}
			return true
		}
		return false
	})
	waitUntil(t, "槽位 5 被撤下", func() bool { return !m.AILinkUp(5) })
	if d := time.Since(t0); d < 150*time.Millisecond {
		t.Fatalf("回收中到撤下只隔了 %v，应至少两个检查周期（200ms）", d)
	}
}

// 回收中的槽位被重拨成了新链路（新链路没有回收中标记）：第二步不能把这条新链路撤掉，应恢复后重新开始。
func TestAIAutoScaleDrainDoesNotRemoveAReplacedLink(t *testing.T) {
	t.Setenv(rAutoEnv, "1")
	t.Setenv(rSessionsEnv, "")
	origTick, origQuiet, origGap, origWin, origHold, origRetry := autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold, autoShrinkRetry
	autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold, autoShrinkRetry = 200*time.Millisecond, 50*time.Millisecond, 10*time.Millisecond, 50*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() {
		autoScaleTick, autoShrinkQuiet, autoShrinkGap, autoActiveWin, autoShrinkHold, autoShrinkRetry = origTick, origQuiet, origGap, origWin, origHold, origRetry
	})
	h := startAIHarnessSlots(t, bothTransports, true, nil, 6, func(int) error { return nil })
	h.waitState(t, AIChannelUp)
	m := h.waitSlotsUp(t, 6)
	waitUntil(t, "槽位 5 进入回收中", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		l := m.slots[5]
		return l != nil && l.draining
	})
	oldGen := m.slotGen(5)
	if err := m.AttachAI(5, newFakeConn(), netip.AddrFrom4([4]byte{10, 88, 128, 99})); err != nil { // 模拟该槽位失败后被重拨成新链路
		t.Fatal(err)
	}
	if m.slotGen(5) == oldGen {
		t.Fatal("夹具错误：新链路代次应不同")
	}
	// 第二步在 2 个周期（400ms）之后才会判定；有代次检查时它恢复后重新开始，新链路至少再活 400ms
	time.Sleep(520 * time.Millisecond)
	if !m.AILinkUp(5) {
		t.Fatal("回收中的槽位被替换成新链路后，不应被沿用旧的回收判定撤掉")
	}
}
