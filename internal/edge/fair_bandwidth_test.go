// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"context"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// 自适应公平（ADR-0024）：用 synctest 虚拟时钟模拟“每 10ms 发一块”的用户，统计各自实际通过的字节。

type fairLoad struct {
	key    string
	perSec int // 期望的发送速率（bytes/s）
	passed atomic.Int64
	waited atomic.Int64 // 累计等待的纳秒
}

// run 在 dur 内按 perSec 发送；warm 之后才开始计数（让控制器先收敛）。
func (f *fairLoad) run(l *BandwidthLimiter, dur, warm time.Duration, wg *sync.WaitGroup) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		const step = 10 * time.Millisecond
		chunk := f.perSec / 100
		start := time.Now()
		for time.Since(start) < dur {
			time.Sleep(step)
			t0 := time.Now()
			_ = l.TakeContext(context.Background(), f.key, chunk)
			if time.Since(start) >= warm {
				f.passed.Add(int64(chunk))
				f.waited.Add(int64(time.Since(t0)))
			}
		}
	}()
}

// 用户少、聚合速率低于触发线：任何人都不被限速（零等待）。
func TestFairNoLimitBelowTrigger(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(0, 1_000_000)
		a := &fairLoad{key: "uid:a", perSec: 400_000}
		b := &fairLoad{key: "uid:b", perSec: 300_000} // 合计 70% < 85%
		var wg sync.WaitGroup
		a.run(l, 20*time.Second, 0, &wg)
		b.run(l, 20*time.Second, 0, &wg)
		wg.Wait()
		if a.waited.Load() != 0 || b.waited.Load() != 0 {
			t.Fatalf("未达触发线却被限速：a 等待 %v，b 等待 %v", time.Duration(a.waited.Load()), time.Duration(b.waited.Load()))
		}
		if l.FairStats().Congested {
			t.Fatal("不应进入公平模式")
		}
	})
}

// 拥塞：大流量用户被压到 可用带宽-轻载用量；轻载用户不受影响；管理员只计量不限速且让出的带宽被扣除。
func TestFairSharesWhenCongested(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const total = 1_000_000
		l := NewFairBandwidthLimiter(0, total)
		heavy := &fairLoad{key: "uid:heavy", perSec: 3_000_000}
		light := &fairLoad{key: "uid:light", perSec: 100_000}
		admin := &fairLoad{key: adminKeyPrefix + "boss", perSec: 300_000}
		var wg sync.WaitGroup
		const dur, warm = 30 * time.Second, 10 * time.Second
		heavy.run(l, dur, warm, &wg)
		light.run(l, dur, warm, &wg)
		admin.run(l, dur, warm, &wg)
		wg.Wait()
		secs := (dur - warm).Seconds()

		if !l.FairStats().Congested {
			t.Fatal("聚合速率超过触发线，应处于公平模式")
		}
		if w := admin.waited.Load(); w != 0 {
			t.Fatalf("管理员不应被限速，等待 %v", time.Duration(w))
		}
		if w := light.waited.Load(); w != 0 {
			t.Fatalf("轻载用户不应被限速，等待 %v", time.Duration(w))
		}
		if got := float64(light.passed.Load()) / secs; got < 90_000 {
			t.Fatalf("轻载用户吞吐 %.0f，应约 100000", got)
		}
		// 可用 = 1000000-300000(管理员)=700000，轻载 100000，重载应约 600000
		got := float64(heavy.passed.Load()) / secs
		if got < 600_000*0.85 || got > 600_000*1.15 {
			t.Fatalf("重载用户吞吐 %.0f，期望约 600000（±15%%）", got)
		}
	})
}

// 需求回落后撤销限制（迟滞）：大流量用户停止后聚合速率降到释放线以下。
func TestFairReleasesAfterLoadDrops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(0, 1_000_000)
		heavy := &fairLoad{key: "uid:heavy", perSec: 3_000_000}
		light := &fairLoad{key: "uid:light", perSec: 100_000}
		var wg sync.WaitGroup
		heavy.run(l, 10*time.Second, 0, &wg)
		light.run(l, 20*time.Second, 0, &wg)
		time.Sleep(9 * time.Second)
		if !l.FairStats().Congested {
			t.Fatal("高负载期间应处于公平模式")
		}
		wg.Wait()
		if l.FairStats().Congested {
			t.Fatalf("负载回落后应撤销限制：%+v", l.FairStats())
		}
	})
}

// 固定上限 bw_user 与公平模式可叠加；管理员两者都不受限。
func TestFairAdminExemptFromFixedCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(100_000, 0)
		start := time.Now()
		for i := 0; i < 50; i++ {
			if err := l.TakeContext(context.Background(), adminKeyPrefix+"boss", 100_000); err != nil {
				t.Fatal(err)
			}
		}
		if d := time.Since(start); d != 0 {
			t.Fatalf("管理员不应受 bw_user 限制，等待 %v", d)
		}
		for i := 0; i < 50; i++ { // 普通用户：突发 200KB 后按 100KB/s
			_ = l.TakeContext(context.Background(), "uid:u", 100_000)
		}
		if d := time.Since(start); d < 40*time.Second {
			t.Fatalf("普通用户应受 bw_user 限制，耗时仅 %v", d)
		}
	})
}

// 两个重载用户在拥塞时均分可用带宽（误差 ≤10%）。
func TestFairTwoHeavyUsersSplitEvenly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(0, 1_000_000)
		a := &fairLoad{key: "uid:a", perSec: 3_000_000}
		b := &fairLoad{key: "uid:b", perSec: 2_000_000}
		var wg sync.WaitGroup
		a.run(l, 40*time.Second, 15*time.Second, &wg)
		b.run(l, 40*time.Second, 15*time.Second, &wg)
		wg.Wait()
		ga, gb := float64(a.passed.Load())/25, float64(b.passed.Load())/25
		for name, g := range map[string]float64{"a": ga, "b": gb} {
			if g < 500_000*0.9 || g > 500_000*1.1 {
				t.Fatalf("用户 %s 吞吐 %.0f，期望约 500000（±10%%）", name, g)
			}
		}
	})
}

// 拥塞期间新加入的用户直接按水位限速，不能先跑满一个周期；原有大户让出份额。
func TestFairNewcomerDuringCongestion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(0, 1_000_000)
		old := &fairLoad{key: "uid:old", perSec: 3_000_000}
		var wg sync.WaitGroup
		old.run(l, 40*time.Second, 0, &wg)
		time.Sleep(15 * time.Second)
		if !l.FairStats().Congested {
			t.Fatal("应已进入公平模式")
		}
		late := &fairLoad{key: "uid:late", perSec: 3_000_000}
		late.run(l, 25*time.Second, 5*time.Second, &wg) // 前 5 秒是收敛期
		wg.Wait()
		// 新用户入场后的稳态：两人各约 500000；新用户第一秒不能跑出远超水位的量
		got := float64(late.passed.Load()) / 20
		if got < 500_000*0.85 || got > 500_000*1.15 {
			t.Fatalf("新用户吞吐 %.0f，期望约 500000", got)
		}
	})
}

// 轻载用户突然加量：拥塞时也被限制在水位内，大户不会因此被饿死。
func TestFairLightUserSpikesStayWithinLevel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(0, 1_000_000)
		heavy := &fairLoad{key: "uid:heavy", perSec: 3_000_000}
		var wg sync.WaitGroup
		heavy.run(l, 40*time.Second, 20*time.Second, &wg)
		light := &fairLoad{key: "uid:light", perSec: 100_000}
		light.run(l, 15*time.Second, 5*time.Second, &wg)
		time.Sleep(15 * time.Second)
		spike := &fairLoad{key: "uid:light", perSec: 2_000_000} // 同一个用户突然加量
		spike.run(l, 25*time.Second, 5*time.Second, &wg)
		wg.Wait()
		if got := float64(spike.passed.Load()) / 20; got > 500_000*1.15 {
			t.Fatalf("加量后吞吐 %.0f，应被限制在水位约 500000 内", got)
		}
		if got := float64(heavy.passed.Load()) / 20; got < 400_000 {
			t.Fatalf("大户被饿到 %.0f", got)
		}
	})
}

// 固定上限与公平模式叠加，取较小者：6 个大户各 bw_user=200000，合计超过 total，水位 1000000/6≈166667 更低，
// 各自应落在水位附近（而不是固定上限 200000）。
func TestFairStacksWithFixedCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(200_000, 1_000_000)
		var loads []*fairLoad
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			f := &fairLoad{key: "uid:" + string(rune('a'+i)), perSec: 3_000_000}
			loads = append(loads, f)
			f.run(l, 40*time.Second, 15*time.Second, &wg)
		}
		wg.Wait()
		for _, f := range loads {
			got := float64(f.passed.Load()) / 25
			if got < 166_667*0.9 || got > 166_667*1.1 {
				t.Fatalf("%s 吞吐 %.0f，期望约 166667（公平水位低于固定上限）", f.key, got)
			}
		}
	})
}

// 固定上限与公平模式取较小者：3 个大户 bw_user=300000，合计 900000 ≥ 触发线，水位约 333333，
// 固定上限更小，各自应被限制在 300000 内（若取较大者会冲到数 MB）。
func TestFairFixedCapBelowLevelWins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(300_000, 1_000_000)
		var loads []*fairLoad
		var wg sync.WaitGroup
		for _, k := range []string{"uid:a", "uid:b", "uid:c"} {
			f := &fairLoad{key: k, perSec: 3_000_000}
			loads = append(loads, f)
			f.run(l, 40*time.Second, 15*time.Second, &wg)
		}
		wg.Wait()
		for _, f := range loads {
			if got := float64(f.passed.Load()) / 25; got > 330_000 || got < 250_000 {
				t.Fatalf("%s 吞吐 %.0f，期望约 300000（bw_user 比水位更小）", f.key, got)
			}
		}
	})
}

// 拥塞稳态下聚合速率不振荡：每秒的总通过量不超过 total 的 1.25 倍。
func TestFairNoOscillationInSteadyState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const total = 1_000_000
		l := NewFairBandwidthLimiter(0, total)
		var loads []*fairLoad
		var wg sync.WaitGroup
		for _, k := range []string{"uid:a", "uid:b", "uid:c"} {
			f := &fairLoad{key: k, perSec: 3_000_000}
			loads = append(loads, f)
			f.run(l, 60*time.Second, 0, &wg)
		}
		sum := func() int64 {
			var n int64
			for _, f := range loads {
				n += f.passed.Load()
			}
			return n
		}
		time.Sleep(20 * time.Second) // 收敛期
		prev := sum()
		var worst int64
		for i := 0; i < 30; i++ {
			time.Sleep(time.Second)
			cur := sum()
			worst = max(worst, cur-prev)
			prev = cur
		}
		wg.Wait()
		if float64(worst) > total*1.25 {
			t.Fatalf("稳态下某一秒通过 %d 字节，超过 total 的 1.25 倍，疑似振荡", worst)
		}
	})
}

// 其他大户离开后，独占的大户获得整条链路（水位=可用带宽），不会停在原来的份额上。
func TestFairSoleHeavyUserGetsWholeLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(0, 1_000_000)
		a := &fairLoad{key: "uid:a", perSec: 3_000_000}
		b := &fairLoad{key: "uid:b", perSec: 3_000_000}
		var wg sync.WaitGroup
		b.run(l, 20*time.Second, 0, &wg) // b 只在前 20 秒
		a.run(l, 50*time.Second, 30*time.Second, &wg)
		wg.Wait()
		if got := float64(a.passed.Load()) / 20; got < 1_000_000*0.9 {
			t.Fatalf("独占后吞吐 %.0f，应接近整条链路 1000000", got)
		}
	})
}

// 拥塞期间：新建的桶与突然加量的轻载用户立即按水位限速（不能先跑满一个统计周期），
// 且由公平模式引起的限速只给 1 秒突发（不是 2 秒）。
func TestFairNewcomerAndSpikeStartAtLevel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(0, 1_000_000)
		var wg sync.WaitGroup
		for _, f := range []*fairLoad{
			{key: "uid:a", perSec: 3_000_000}, {key: "uid:b", perSec: 3_000_000}, {key: "uid:light", perSec: 100_000},
		} {
			f.run(l, 14*time.Second, 0, &wg)
		}
		time.Sleep(12 * time.Second)
		l.mu.Lock()
		level, congested := l.fair.level, l.fair.congested
		l.mu.Unlock()
		if !congested || level < 300_000 || level > 600_000 {
			t.Fatalf("前置条件不成立：congested=%v level=%.0f", congested, level)
		}
		// 新用户一次要 3MB：突发 1 秒（level 字节），其余按 level 排队 → 约 (3e6-level)/level 秒
		w := l.tryTake("uid:newcomer", 3_000_000).Seconds()
		want := (3_000_000 - level) / level
		if w < want*0.9 || w > want*1.1 {
			t.Fatalf("新用户等待 %.2fs，期望约 %.2fs（拥塞时按水位限速且只有 1 秒突发）", w, want)
		}
		// 轻载用户突然要 3MB：同样立即被限速
		if w := l.tryTake("uid:light", 3_000_000); w <= 0 {
			t.Fatal("轻载用户突然加量应立即受水位限制")
		}
		wg.Wait()
	})
}

// 一次测速或单秒突发不进入公平模式；连续两个周期达到触发线才进入。
func TestFairNeedsConsecutiveTicksToEnter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(0, 1_000_000)
		l.tryTake("uid:a", 1) // 初始化统计周期
		time.Sleep(500 * time.Millisecond)
		l.tryTake("uid:a", 950_000) // 一秒内 95% 的突发
		time.Sleep(500 * time.Millisecond)
		l.tryTake("uid:a", 1) // 触发第一次统计
		if l.FairStats().Congested {
			t.Fatal("只有一个周期达到触发线，不应进入公平模式")
		}
		time.Sleep(time.Second)
		l.tryTake("uid:a", 1) // 第二次统计：低用量，计数清零
		time.Sleep(500 * time.Millisecond)
		l.tryTake("uid:a", 950_000)
		time.Sleep(500 * time.Millisecond)
		l.tryTake("uid:a", 1)
		if l.FairStats().Congested {
			t.Fatal("两次突发之间有低用量周期，计数应清零，不应进入公平模式")
		}
		time.Sleep(time.Second)
		l.tryTake("uid:a", 1) // 低周期：计数清零
		// 第一个高周期之后还不能进入；第二个连续的高周期才进入
		high := func() {
			time.Sleep(500 * time.Millisecond)
			l.tryTake("uid:a", 950_000)
			time.Sleep(500 * time.Millisecond)
			l.tryTake("uid:a", 1)
		}
		high()
		if l.FairStats().Congested {
			t.Fatal("只有一个高周期，不应进入公平模式")
		}
		high()
		if !l.FairStats().Congested {
			t.Fatalf("连续两个周期达到触发线，应进入公平模式：%+v", l.FairStats())
		}
	})
}

// 白盒：被自己的限速压着的用户（用量贴近当前速率，但略低于份额的 95%）不能被当作“不受约束”，
// 否则水位会跳到“全员不限”。两个用户用量 460000、当前速率 470000，份额 500000：水位应为 500000。
func TestFairSelfLimitedUsersAreConstrained(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(0, 1_000_000)
		now := time.Now()
		l.fair.lastTick = now.Add(-time.Second)
		l.fair.congested = true
		l.fair.overTicks = fairEnterTicks
		for _, k := range []string{"uid:a", "uid:b"} {
			l.buckets[k] = &bandwidthBucket{last: now, bytes: 460_000, curRate: 470_000, fairRate: 470_000}
		}
		l.mu.Lock()
		l.tickLocked(now)
		level := l.fair.level
		l.mu.Unlock()
		if level < 499_000 || level > 501_000 {
			t.Fatalf("level = %.0f，期望 500000（自限速用户按受约束处理）", level)
		}
	})
}

// 进入/撤销公平模式各打一行日志（只含聚合数，不含用户标识），状态不变时不重复打印。
func TestFairLogsOnlyOnTransitions(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(0, 1_000_000)
		heavy := &fairLoad{key: "uid:secret-user-id", perSec: 3_000_000}
		var wg sync.WaitGroup
		heavy.run(l, 12*time.Second, 0, &wg)
		time.Sleep(20 * time.Second) // 负载在 12 秒时结束，之后空闲
		l.tryTake("uid:other", 1)    // 触发一次统计，撤销公平模式
		time.Sleep(2 * time.Second)
		l.tryTake("uid:other", 1)
		wg.Wait()
	})
	out := buf.String()
	if n := strings.Count(out, "fair sharing ON"); n != 1 {
		t.Errorf("ON 日志 %d 行，期望 1：\n%s", n, out)
	}
	if n := strings.Count(out, "fair sharing OFF"); n != 1 {
		t.Errorf("OFF 日志 %d 行，期望 1：\n%s", n, out)
	}
	if strings.Contains(out, "secret-user-id") {
		t.Errorf("日志不得含用户标识：\n%s", out)
	}
}

// 65536 个桶（容量上限）时一次统计周期的耗时（持全局锁）：基准测试，用来确认每秒一次的遍历开销可以接受。
func BenchmarkFairTick65536Buckets(b *testing.B) {
	l := NewFairBandwidthLimiter(0, 70_000_000) // 65536 个用户各 1000 B/s ≈ 65.5MB/s，保持在拥塞态
	now := time.Now()
	for i := 0; i < defaultMaxBandwidthBuckets; i++ {
		l.buckets["uid:"+strconv.Itoa(i)] = &bandwidthBucket{last: now, bytes: float64(i % 5000)}
	}
	l.fair.lastTick = now
	l.fair.congested = true
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		now = now.Add(time.Second)
		for _, bk := range l.buckets {
			bk.last = now
			bk.bytes = 1000
		}
		l.mu.Lock()
		l.tickLocked(now)
		l.mu.Unlock()
	}
}

// captureBWLog 把标准 log 接到缓冲区，返回读取函数（测试结束自动恢复）。
func captureBWLog(t *testing.T) func() string {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return buf.String
}

// 只有管理员把出口跑满：聚合达触发线，但没有任何普通用户被限速，日志不得说 “fair sharing ON”，
// 状态里 Congested 为真、ActiveUsers 为 0，管理员照常不受限。
func TestFairAdminOnlySaturationDoesNotClaimFairSharing(t *testing.T) {
	out := captureBWLog(t)
	var stats FairStats
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(0, 1_000_000)
		admin := &fairLoad{key: adminKeyPrefix + "boss", perSec: 3_000_000}
		var wg sync.WaitGroup
		admin.run(l, 12*time.Second, 0, &wg)
		time.Sleep(8 * time.Second)
		stats = l.FairStats() // 满载期间
		wg.Wait()
		if got := admin.passed.Load(); got < 3_000_000*11 {
			t.Fatalf("管理员不应被限速：12 秒只通过 %d 字节", got)
		}
		time.Sleep(20 * time.Second) // 负载结束，撤销
		l.tryTake("uid:other", 1)
		time.Sleep(2 * time.Second)
		l.tryTake("uid:other", 1)
	})
	if !stats.Congested || stats.ActiveUsers != 0 {
		t.Fatalf("满载期间应为 Congested 且无普通用户，实际 %+v", stats)
	}
	text := out()
	if strings.Contains(text, "fair sharing") {
		t.Errorf("只有管理员流量时不得出现 fair sharing 日志：\n%s", text)
	}
	if strings.Count(text, "egress busy:") != 1 || !strings.Contains(text, "admin traffic only") {
		t.Errorf("应有且仅有一行 “egress busy” 说明仅管理员流量：\n%s", text)
	}
	if strings.Count(text, "egress busy ended") != 1 {
		t.Errorf("期末应有一行 “egress busy ended”：\n%s", text)
	}
}

// 管理员与普通用户同时跑满：照常进入公平限速，只打一次 ON（含活跃用户数），期末打 OFF。
func TestFairAdminAndUserBothSaturating(t *testing.T) {
	out := captureBWLog(t)
	synctest.Test(t, func(t *testing.T) {
		l := NewFairBandwidthLimiter(0, 4_000_000)
		admin := &fairLoad{key: adminKeyPrefix + "boss", perSec: 1_000_000}
		user := &fairLoad{key: "uid:u1", perSec: 8_000_000}
		var wg sync.WaitGroup
		admin.run(l, 20*time.Second, 5*time.Second, &wg)
		user.run(l, 20*time.Second, 10*time.Second, &wg)
		wg.Wait()
		time.Sleep(20 * time.Second)
		l.tryTake("uid:other", 1)
		time.Sleep(2 * time.Second)
		l.tryTake("uid:other", 1)
		// 普通用户被压到“总带宽 − 管理员用量”附近（约 3MB/s），而不是想要的 8MB/s
		if rate := float64(user.passed.Load()) / 10; rate > 3_600_000 {
			t.Errorf("普通用户应被限速到约 3MB/s，实际 %.0f B/s", rate)
		}
		if rate := float64(admin.passed.Load()) / 15; rate < 900_000 {
			t.Errorf("管理员不应被限速，实际 %.0f B/s", rate)
		}
	})
	text := out()
	if strings.Count(text, "fair sharing ON") != 1 || !strings.Contains(text, "1 active user(s)") {
		t.Errorf("应有且仅有一行 ON，含 1 个活跃用户：\n%s", text)
	}
	if strings.Count(text, "fair sharing OFF") != 1 || strings.Contains(text, "egress busy") {
		t.Errorf("期末应为一行 OFF，且不出现 egress busy：\n%s", text)
	}
}
