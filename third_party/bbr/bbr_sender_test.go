package bbr

// AERO 写的单元测试（上游原测试依赖 testify，未带入）。

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
	"github.com/quic-go/quic-go/monotime"
)

const (
	testMTU  = congestion.ByteCount(1252)
	testRTT  = 100 * time.Millisecond
	linkRate = 2_500_000 // 字节/秒
	linkBDP  = congestion.ByteCount(linkRate / 10)
)

type fixedRTT time.Duration

func (r fixedRTT) MinRTT() time.Duration { return time.Duration(r) }

type testPacket struct {
	pn    congestion.PacketNumber
	ackAt time.Duration
}

// testLink 是一条无丢包、缓冲不限的瓶颈链路，每毫秒走一步。
type testLink struct {
	b        *bbrSender
	start    monotime.Time
	now      time.Duration
	linkFree time.Duration
	pn       congestion.PacketNumber
	inflight congestion.ByteCount
	out      []testPacket
}

func newTestLink() *testLink {
	b := newBbrSender(testMTU)
	b.SetRTTStatsProvider(fixedRTT(testRTT))
	return &testLink{b: b, start: monotime.Now()}
}

func (l *testLink) at() monotime.Time { return l.start.Add(l.now + time.Second) }

// run 跑 d 时长；appRate>0 时应用每秒只给这么多字节。onStep 可为 nil。
func (l *testLink) run(d time.Duration, appRate int, onStep func()) {
	var credit float64
	for end := l.now + d; l.now < end; l.now += time.Millisecond {
		credit = min(credit+float64(appRate)/1000, float64(4*testMTU))
		for l.b.CanSend(l.inflight) && l.b.HasPacingBudget(l.at()) && (appRate == 0 || credit >= float64(testMTU)) {
			credit -= float64(testMTU)
			l.pn++
			l.b.OnPacketSent(l.at(), l.inflight, l.pn, testMTU, true)
			l.inflight += testMTU
			l.linkFree = max(l.linkFree, l.now) + time.Duration(testMTU)*time.Second/linkRate
			l.out = append(l.out, testPacket{l.pn, l.linkFree + testRTT})
		}
		var acked []congestion.AckedPacketInfo
		for len(l.out) > 0 && l.out[0].ackAt <= l.now {
			acked = append(acked, congestion.AckedPacketInfo{PacketNumber: l.out[0].pn, BytesAcked: testMTU})
			l.out = l.out[1:]
		}
		if len(acked) > 0 {
			prior := l.inflight
			l.inflight -= congestion.ByteCount(len(acked)) * testMTU
			least := l.pn + 1
			if len(l.out) > 0 {
				least = l.out[0].pn
			}
			l.b.OnCongestionEvent(prior, l.at(), acked, nil, least)
		}
		if onStep != nil {
			onStep()
		}
	}
}

func estimate(b *bbrSender) int { return int(b.bandwidthEstimate() / BytesPerSecond) }

func TestStartupConvergesToProbeBw(t *testing.T) {
	l := newTestLink()
	if l.b.mode != bbrModeStartup || l.b.GetCongestionWindow() != initialCongestionWindowPackets*testMTU {
		t.Fatalf("初始状态 mode=%d cwnd=%d", l.b.mode, l.b.GetCongestionWindow())
	}
	l.run(5*time.Second, 0, nil)
	if l.b.mode != bbrModeProbeBw || !l.b.isAtFullBandwidth {
		t.Fatalf("5 秒后 mode=%d full=%v", l.b.mode, l.b.isAtFullBandwidth)
	}
	if e := estimate(l.b); e < linkRate*9/10 || e > linkRate*11/10 {
		t.Fatalf("带宽估计 %d，链路 %d", e, linkRate)
	}
	if w := l.b.GetCongestionWindow(); w < linkBDP*3/2 || w > linkBDP*3 {
		t.Fatalf("cwnd %d，BDP %d", w, linkBDP)
	}
}

func TestProbeRttAfterMinRttExpires(t *testing.T) {
	l := newTestLink()
	var entries int
	var stayed time.Duration
	var inProbe, left, drained bool
	l.run(25*time.Second, 0, func() {
		if l.b.mode == bbrModeProbeRtt {
			if !inProbe {
				inProbe, drained = true, false
				entries++
			}
			stayed += time.Millisecond
			w := l.b.GetCongestionWindow()
			if w < linkBDP*4/10 || w > linkBDP*6/10 {
				t.Fatalf("PROBE_RTT 中 cwnd %d", w)
			}
			drained = drained || l.inflight <= w+testMTU
		} else if inProbe {
			inProbe = false
			left = l.b.mode == bbrModeProbeBw
			if !drained {
				t.Fatal("在途量没降到窗口就离开了 PROBE_RTT")
			}
		}
	})
	if entries == 0 || !left {
		t.Fatalf("entries=%d left=%v", entries, left)
	}
	// 每次：排空、200ms、至少一个往返
	if limit := time.Duration(entries) * (probeRttTime + 4*testRTT); stayed > limit {
		t.Fatalf("PROBE_RTT 共停留 %v（%d 次），上限 %v", stayed, entries, limit)
	}
}

// PROBE_RTT 窗口取“过期前 min_rtt”与当前值算出的半个 BDP 中较小者，下限 4 个包，恢复期窗口仍生效。
func TestProbeRttCongestionWindow(t *testing.T) {
	l := newTestLink()
	l.run(5*time.Second, 0, nil)
	b := l.b
	before := b.halfBdp()
	b.maybeUpdateMinRtt(b.minRttTimestamp.Add(minRttExpiry+time.Second), 3*testRTT)
	b.mode = bbrModeProbeRtt
	if w := b.GetCongestionWindow(); w != before {
		t.Fatalf("过期样本抬高 min_rtt 后 cwnd %d，应按旧值 %d", w, before)
	}
	b.minRtt = testRTT / 2
	if w := b.GetCongestionWindow(); w != b.halfBdp() || w >= before {
		t.Fatalf("min_rtt 变小后 cwnd %d，半个 BDP %d，旧值 %d", w, b.halfBdp(), before)
	}
	b.recoveryState, b.recoveryWindow = bbrRecoveryStateConservation, b.minCongestionWindow+testMTU
	if w := b.GetCongestionWindow(); w != b.recoveryWindow {
		t.Fatalf("恢复期 cwnd %d，恢复窗口 %d", w, b.recoveryWindow)
	}
	b.recoveryState = bbrRecoveryStateNotInRecovery
	b.minRtt = time.Millisecond
	if w := b.GetCongestionWindow(); w != b.minCongestionWindow {
		t.Fatalf("小 BDP 时 cwnd %d，下限 %d", w, b.minCongestionWindow)
	}
}

// 空闲超过 min_rtt 有效期后恢复发送：首包在途量为 0，应重置采样起点且不进 PROBE_RTT。
func TestResumeAfterIdleSkipsProbeRtt(t *testing.T) {
	l := newTestLink()
	l.run(5*time.Second, 0, nil)
	l.run(12*time.Second, 1, nil) // 应用只给 1 字节/秒：排空后静默
	if l.inflight != 0 {
		t.Fatalf("空闲后仍有在途 %d", l.inflight)
	}
	resumedAt := l.at()
	l.run(time.Millisecond, 0, nil)
	if !l.b.exitingQuiescence || l.b.sampler.lastAckedPacketSentTime != resumedAt {
		t.Fatalf("exitingQuiescence=%v A0=%v 恢复时刻=%v", l.b.exitingQuiescence, l.b.sampler.lastAckedPacketSentTime, resumedAt)
	}
	l.run(time.Second, 0, func() {
		if l.b.mode == bbrModeProbeRtt {
			t.Fatalf("恢复发送后进了 PROBE_RTT")
		}
	})
}

func TestAppLimitedSamplesKeepEstimate(t *testing.T) {
	l := newTestLink()
	l.run(5*time.Second, 0, nil)
	before := estimate(l.b)
	l.run(4*time.Second, linkRate/10, nil)
	// 留 2% 余量：起始相位随机，旧最大值可能刚好出窗
	if after := estimate(l.b); after < before*98/100 {
		t.Fatalf("应用受限后带宽估计从 %d 掉到 %d", before, after)
	}
}

// 连接上报应用受限：在途量不足一个 BDP 才算。
func TestApplicationLimitedReport(t *testing.T) {
	l := newTestLink()
	l.run(5*time.Second, 0, nil)
	b := l.b
	b.sampler.isAppLimited = false
	b.OnApplicationLimited(b.getTargetCongestionWindow(1))
	if b.sampler.isAppLimited {
		t.Fatal("在途量达到 BDP 时应忽略")
	}
	b.OnApplicationLimited(testMTU * 2)
	if !b.sampler.isAppLimited || b.sampler.endOfAppLimitedPhase != l.pn {
		t.Fatalf("isAppLimited=%v end=%d 最后发送=%d", b.sampler.isAppLimited, b.sampler.endOfAppLimitedPhase, l.pn)
	}
}

func TestLossEntersAndLeavesRecovery(t *testing.T) {
	l := newTestLink()
	l.run(5*time.Second, 0, nil)
	lost := l.out[0]
	l.out = l.out[1:]
	prior := l.inflight
	l.inflight -= testMTU
	l.b.OnCongestionEvent(prior, l.at(), []congestion.AckedPacketInfo{{PacketNumber: l.out[0].pn, BytesAcked: testMTU}},
		[]congestion.LostPacketInfo{{PacketNumber: lost.pn, BytesLost: testMTU}}, l.out[1].pn)
	l.inflight -= testMTU
	l.out = l.out[1:]
	if l.b.recoveryState != bbrRecoveryStateConservation {
		t.Fatalf("recoveryState=%d", l.b.recoveryState)
	}
	if w := l.b.GetCongestionWindow(); w > prior {
		t.Fatalf("恢复期 cwnd %d 大于丢包前在途 %d", w, prior)
	}
	l.run(2*time.Second, 0, nil)
	if l.b.recoveryState != bbrRecoveryStateNotInRecovery {
		t.Fatalf("一轮无丢包后仍在恢复：%d", l.b.recoveryState)
	}
}

// 乱序：后发的包先确认时，先发未确认的包的发送状态要留到它被确认。
func TestReorderedAckIsStillSampled(t *testing.T) {
	l := newTestLink()
	l.run(5*time.Second, 0, nil)
	first, late := l.out[0].pn, l.out[10].pn
	before := l.b.sampler.TotalBytesAcked()
	prior := l.inflight
	l.b.OnCongestionEvent(prior, l.at(), []congestion.AckedPacketInfo{{PacketNumber: late, BytesAcked: testMTU}}, nil, first)
	l.b.OnCongestionEvent(prior-testMTU, l.at().Add(time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: first, BytesAcked: testMTU}}, nil, l.out[1].pn)
	if got := l.b.sampler.TotalBytesAcked() - before; got != 2*testMTU {
		t.Fatalf("两个包应都计入确认，实际 %d 字节", got)
	}
}

func TestSetMaxDatagramSize(t *testing.T) {
	b := newBbrSender(testMTU)
	b.SetMaxDatagramSize(1452)
	if b.GetCongestionWindow() != initialCongestionWindowPackets*1452 || b.minCongestionWindow != minCongestionWindowPackets*1452 {
		t.Fatalf("cwnd=%d min=%d", b.GetCongestionWindow(), b.minCongestionWindow)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("数据报变小应 panic")
		}
	}()
	b.SetMaxDatagramSize(testMTU)
}

func TestWindowedFilterExpiresBest(t *testing.T) {
	f := NewWindowedFilter(roundTripCount(10), MaxFilter[int])
	f.Update(100, 1)
	f.Update(50, 5)
	f.Update(30, 8)
	if f.GetBest() != 100 {
		t.Fatalf("best=%d", f.GetBest())
	}
	f.Update(20, 12) // 100 出窗，次优顶上
	if f.GetBest() != 50 {
		t.Fatalf("过期后 best=%d", f.GetBest())
	}
}

func TestPacketNumberIndexedQueue(t *testing.T) {
	q := newPacketNumberIndexedQueue[int](2)
	for _, pn := range []congestion.PacketNumber{3, 4, 7, 8, 9} {
		v := int(pn)
		if !q.Emplace(pn, &v) {
			t.Fatalf("插入 %d 失败", pn)
		}
	}
	v := 5
	if q.Emplace(5, &v) {
		t.Fatal("乱序插入应拒绝")
	}
	if q.GetEntry(5) != nil || q.GetEntry(7) == nil || *q.GetEntry(7) != 7 {
		t.Fatal("读取结果不对")
	}
	q.RemoveUpTo(8)
	if q.GetEntry(7) != nil || q.GetEntry(8) == nil || q.FirstPacket() != 8 || q.LastPacket() != 9 {
		t.Fatalf("删除后 first=%d last=%d", q.FirstPacket(), q.LastPacket())
	}
	q.RemoveUpTo(100)
	if !q.IsEmpty() {
		t.Fatal("应为空")
	}
}
