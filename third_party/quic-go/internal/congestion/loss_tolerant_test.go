// AERO fork (ADR-0019): 对随机丢包不敏感的发送方的测试。

package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
)

func newTestLossTolerantSender() *testCubicSender {
	s := newTestCubicSender(true) // CUBIC 增长曲线
	s.sender.lossTolerant = true
	return s
}

// growTo 在没有丢包的情况下把窗口涨到至少 packets 个包（慢启动，每个确认加一个包）。
func (s *testCubicSender) growTo(t *testing.T, packets int) {
	t.Helper()
	for range 2000 {
		if s.sender.GetCongestionWindow() >= protocol.ByteCount(packets)*maxDatagramSize {
			return
		}
		n := s.SendAvailableSendWindow()
		s.AckNPackets(n)
	}
	t.Fatalf("窗口没能涨到 %d 个包: %d", packets, s.sender.GetCongestionWindow()/maxDatagramSize)
}

func TestLossStatsRatio(t *testing.T) {
	var s lossStats
	require.Zero(t, s.ratio())
	s.onLost() // 样本不足：按 lossMinSamples 计，一次丢包不会变成 100%
	require.InDelta(t, 1.0/lossMinSamples, s.ratio(), 1e-9)
	for range 99 {
		s.onAcked()
	}
	require.InDelta(t, 1.0/100, s.ratio(), 1e-9)
	// 窗口满了以后衰减，计数不会无限增长
	for range 10000 {
		s.onAcked()
	}
	require.Less(t, s.acked+s.lost, float64(lossWindowSamples)+1)
	require.Less(t, s.ratio(), 0.001)
}

func TestRTTInflated(t *testing.T) {
	var rtt utils.RTTStats
	require.False(t, rttInflated(&rtt, 0), "没有样本时不判为膨胀")
	rtt.UpdateRTT(190*time.Millisecond, 0)
	require.False(t, rttInflated(&rtt, 0))
	// 抖动 10ms：余量 max(190/4=47ms, 25ms) 之内，不算膨胀
	rtt.UpdateRTT(200*time.Millisecond, 0)
	require.False(t, rttInflated(&rtt, 0))
	// 持续高 RTT（排队）：平滑 RTT 越过余量
	for range 40 {
		rtt.UpdateRTT(300*time.Millisecond, 0)
	}
	require.True(t, rttInflated(&rtt, 0))
}

// 核心：1% 的随机丢包、RTT 稳定时，窗口不会被压低（上游的 Reno 每次丢包都乘 0.7）。
func TestLossTolerantIgnoresRandomLoss(t *testing.T) {
	lossy := newTestLossTolerantSender()
	reno := newTestCubicSender(false) // 上游行为
	lossy.growTo(t, 150)
	reno.growTo(t, 150)
	before := lossy.sender.GetCongestionWindow()

	for round := range 200 {
		for _, s := range []*testCubicSender{lossy, reno} {
			n := s.SendAvailableSendWindow()
			if round%3 == 0 && n > 0 { // 约 1%：每三轮丢一个包
				s.LoseNPackets(1)
				n--
			}
			s.AckNPackets(n)
		}
	}
	require.GreaterOrEqual(t, lossy.sender.GetCongestionWindow(), before, "随机丢包不应降窗口")
	require.False(t, lossy.sender.InRecovery())
	require.Less(t, reno.sender.GetCongestionWindow(), lossy.sender.GetCongestionWindow()/2, "对照：上游行为窗口被压得很低")
	// 统计仍然记录丢包
	require.NotZero(t, lossy.sender.connStats.PacketsLost.Load())
}

// RTT 膨胀（瓶颈在排队）时，丢包仍然要降窗口：真拥塞时必须退让。
func TestLossTolerantBacksOffWhenQueueBuilds(t *testing.T) {
	s := newTestLossTolerantSender()
	s.growTo(t, 150)
	s.rttStats.UpdateRTT(60*time.Millisecond, 0) // 最小 RTT
	for range 60 {
		s.rttStats.UpdateRTT(200*time.Millisecond, 0) // 排队：平滑 RTT 远高于最小 RTT
	}
	s.fillFloor(200 * time.Millisecond)
	require.True(t, rttInflated(s.rttStats, s.sender.recentRTT.min()))
	before := s.sender.GetCongestionWindow()
	n := s.SendAvailableSendWindow()
	s.LoseNPackets(1)
	s.AckNPackets(n - 1)
	require.Less(t, float64(s.sender.GetCongestionWindow()), float64(before)*0.75, "排队时丢包应按原行为降窗")
}

// 把发送方放进拥塞避免阶段（退出慢启动），窗口约为 packets 个包。
func (s *testCubicSender) enterCongestionAvoidance(t *testing.T, packets int) {
	t.Helper()
	s.growTo(t, packets)
	s.sender.slowStartThreshold = s.sender.congestionWindow
	require.False(t, s.sender.InSlowStart())
}

// primeLossRatio 直接把丢包统计设为窗口大小下的指定丢包率（不经过发送/确认流程，用来构造“已有一定丢包率”的状态）。
func (s *testCubicSender) primeLossRatio(t *testing.T, ratio float64) {
	t.Helper()
	s.sender.outcomes = lossStats{acked: float64(lossWindowSamples) * (1 - ratio), lost: float64(lossWindowSamples) * ratio}
}

// 丢包率介于两个阈值之间（没有排队）：只轻降到约 0.85 倍，并且 CUBIC 的增长曲线从降低后的窗口重新开始：
// 一个往返后窗口不会弹回降之前的值。
func TestLossTolerantMildCutBetweenThresholds(t *testing.T) {
	s := newTestLossTolerantSender()
	s.enterCongestionAvoidance(t, 150)
	s.primeLossRatio(t, 0.40) // 高于 lossTolerantRatio，低于 lossHardRatio；再来一次丢包仍在这一档
	before := s.sender.GetCongestionWindow()

	n := s.SendAvailableSendWindow()
	s.LoseNPackets(1)
	after := s.sender.GetCongestionWindow()
	require.InDelta(t, float64(before)*lossMildCutFactor, float64(after), float64(maxDatagramSize), "应轻降到约 0.85 倍")
	require.Greater(t, s.sender.cubic.lastMaxCongestionWindow, protocol.ByteCount(0), "lastMax 应更新")
	require.True(t, s.sender.cubic.epoch.IsZero(), "epoch 应重置")

	// 同一批里再丢包：不再重复轻降
	s.LoseNPackets(1)
	require.Equal(t, after, s.sender.GetCongestionWindow(), "同一批只轻降一次")

	// 确认这一批剩下的包，再发满、确认一个窗口（大约一个往返）：窗口不应回到降之前的值。
	// 没有重置 CUBIC 的 epoch 与 lastMax 时，窗口一个往返后就回到降之前（审核实测 217739 → 185078 → 217742）。
	s.AckNPackets(n - 2)
	m := s.SendAvailableSendWindow()
	s.AckNPackets(m)
	require.Less(t, float64(s.sender.GetCongestionWindow()), float64(before)*0.97, "增长曲线应从降低后的窗口开始，一个往返不会回到原值")
}

// 同一批丢包里丢包率继续升高到 lossHardRatio 以上：从轻降升级为原行为的降窗，不能只降 0.85 就结束。
func TestLossTolerantEscalatesToFullCutWithinABatch(t *testing.T) {
	s := newTestLossTolerantSender()
	s.enterCongestionAvoidance(t, 150)
	before := s.sender.GetCongestionWindow()
	n := s.SendAvailableSendWindow()
	s.LoseNPackets(n * 3 / 5) // 一批里丢 60%
	require.Less(t, float64(s.sender.GetCongestionWindow()), float64(before)*0.75, "严重丢包应按原行为降到约 0.7 倍以下")
}

// ECN-CE 标记（lostBytes == 0）始终按原行为降窗，不受丢包容忍影响（RFC 9002 §7.1）。
func TestLossTolerantECNAlwaysCuts(t *testing.T) {
	s := newTestLossTolerantSender()
	s.enterCongestionAvoidance(t, 150)
	s.primeLossRatio(t, 0) // 统计里没有丢包
	before := s.sender.GetCongestionWindow()
	s.SendAvailableSendWindow()
	s.sender.OnCongestionEvent(s.packetNumber-1, 0, s.bytesInFlight)
	require.Less(t, float64(s.sender.GetCongestionWindow()), float64(before)*0.75, "ECN 应按原行为降窗")
	require.Zero(t, s.sender.outcomes.lost, "ECN 事件不计入丢包统计")
}

// 丢包率很高（超过 lossHardRatio）时，即使 RTT 没膨胀也按原行为降窗口。
func TestLossTolerantBacksOffOnHighLossRate(t *testing.T) {
	s := newTestLossTolerantSender()
	s.growTo(t, 150)
	before := s.sender.GetCongestionWindow()
	// 统计窗口里已经有 60% 的丢包（高于 lossHardRatio）：再来一次丢包就按原行为降窗
	s.primeLossRatio(t, 0.60)
	n := s.SendAvailableSendWindow()
	s.LoseNPackets(1)
	s.AckNPackets(n - 1)
	require.Less(t, float64(s.sender.GetCongestionWindow()), float64(before)*0.75, "高丢包率应按原行为降到约 0.7 倍以下，而不是只轻降")
}

// 默认（lossTolerant=false）行为与上游完全一致：随机丢包照样降窗口。
func TestLossTolerantDisabledKeepsUpstreamBehavior(t *testing.T) {
	s := newTestCubicSender(false)
	s.growTo(t, 150)
	before := s.sender.GetCongestionWindow()
	n := s.SendAvailableSendWindow()
	s.LoseNPackets(1)
	s.AckNPackets(n - 1)
	require.Less(t, s.sender.GetCongestionWindow(), before)
	require.False(t, s.sender.lossTolerant)
}

func TestNewLossTolerantSenderUsesCubicGrowth(t *testing.T) {
	var clock mockClock
	rtt := utils.RTTStats{}
	c := NewLossTolerantSender(&clock, &rtt, &utils.ConnectionStats{}, protocol.InitialPacketSize, nil)
	require.True(t, c.lossTolerant)
	require.False(t, c.reno, "增长曲线用 CUBIC，不是 Reno")
}

// 观测计数（2.1.5）：只读，不改行为。RTT 膨胀且丢包率低于 30%：事件与“没有膨胀就不会降窗”各记一次，同一批丢失不重复记。
func TestLossTolerantInflationCounters(t *testing.T) {
	s := newTestLossTolerantSender()
	s.enterCongestionAvoidance(t, 150)
	s.rttStats.UpdateRTT(60*time.Millisecond, 0)
	for range 60 {
		s.rttStats.UpdateRTT(200*time.Millisecond, 0)
	}
	s.fillFloor(200 * time.Millisecond)
	require.True(t, rttInflated(s.rttStats, s.sender.recentRTT.min()))
	s.primeLossRatio(t, 0.01)
	n := s.SendAvailableSendWindow()
	s.LoseNPackets(3) // 同一批：只有第一个越过 NewReno 去重
	s.AckNPackets(n - 3)
	require.EqualValues(t, 1, s.sender.connStats.LossyInflatedLosses.Load())
	require.EqualValues(t, 1, s.sender.connStats.LossyInflatedCuts.Load())
}

// 没有排队（RTT 稳定）的随机丢包：不计入。
func TestLossTolerantInflationCountersIgnoreRandomLoss(t *testing.T) {
	s := newTestLossTolerantSender()
	s.enterCongestionAvoidance(t, 150)
	s.rttStats.UpdateRTT(60*time.Millisecond, 0)
	require.False(t, rttInflated(s.rttStats, s.sender.recentRTT.min()))
	n := s.SendAvailableSendWindow()
	s.LoseNPackets(1)
	s.AckNPackets(n - 1)
	require.Zero(t, s.sender.connStats.LossyInflatedLosses.Load())
	require.Zero(t, s.sender.connStats.LossyInflatedCuts.Load())
}

// RTT 膨胀、丢包率 ≥ 30%：记事件，但不算“没有膨胀就完全不会降窗”（30%~50% 没有膨胀也会轻降，≥50% 本来就降）。
func TestLossTolerantInflationCountersHighLossRatio(t *testing.T) {
	for _, ratio := range []float64{0.4, 0.6} {
		s := newTestLossTolerantSender()
		s.enterCongestionAvoidance(t, 150)
		s.rttStats.UpdateRTT(60*time.Millisecond, 0)
		for range 60 {
			s.rttStats.UpdateRTT(200*time.Millisecond, 0)
		}
		s.fillFloor(200 * time.Millisecond)
		s.primeLossRatio(t, ratio)
		n := s.SendAvailableSendWindow()
		s.LoseNPackets(1)
		s.AckNPackets(n - 1)
		require.EqualValues(t, 1, s.sender.connStats.LossyInflatedLosses.Load(), "ratio=%v", ratio)
		require.Zero(t, s.sender.connStats.LossyInflatedCuts.Load(), "ratio=%v", ratio)
	}
}

// 默认（非 lossy）发送方不计数；ECN-CE（lostBytes == 0）也不计数。
func TestLossTolerantInflationCountersOnlyForLossy(t *testing.T) {
	s := newTestCubicSender(true)
	s.growTo(t, 100)
	s.rttStats.UpdateRTT(60*time.Millisecond, 0)
	for range 60 {
		s.rttStats.UpdateRTT(200*time.Millisecond, 0)
	}
	s.fillFloor(200 * time.Millisecond)
	n := s.SendAvailableSendWindow()
	s.LoseNPackets(1)
	s.AckNPackets(n - 1)
	require.Zero(t, s.sender.connStats.LossyInflatedLosses.Load())

	l := newTestLossTolerantSender()
	l.growTo(t, 100)
	l.rttStats.UpdateRTT(60*time.Millisecond, 0)
	for range 60 {
		l.rttStats.UpdateRTT(200*time.Millisecond, 0)
	}
	l.sender.OnCongestionEvent(l.packetNumber, 0, l.bytesInFlight) // ECN-CE
	require.Zero(t, l.sender.connStats.LossyInflatedLosses.Load())
}

// fillFloor 把 RTT 下沿设成 d，模拟最近一个往返里的样本都是 d（持续排队）。
func (s *testCubicSender) fillFloor(d time.Duration) {
	s.sender.recentRTT = rttFloor{}
	s.sender.recentRTT.add(s.clock.Now(), d, time.Second)
}

// ackWithRTT 确认 n 个包，RTT 样本为 d，走与真实路径相同的记录逻辑。
func (s *testCubicSender) ackWithRTT(d time.Duration, n int) {
	s.rttStats.UpdateRTT(d, 0)
	for range n {
		s.ackedPacketNumber++
		s.sender.OnPacketAcked(s.ackedPacketNumber, maxDatagramSize, s.bytesInFlight, s.clock.Now())
	}
	s.bytesInFlight -= protocol.ByteCount(n) * maxDatagramSize
	s.clock.Advance(time.Millisecond)
}

func TestRTTFloor(t *testing.T) {
	var f rttFloor
	var clock mockClock
	clock.Advance(time.Second)
	window := 100 * time.Millisecond
	require.Zero(t, f.min())
	f.add(clock.Now(), 0, window) // 无效样本不记
	require.Zero(t, f.min())
	f.add(clock.Now(), 200*time.Millisecond, window)
	f.add(clock.Now(), 300*time.Millisecond, window)
	require.Equal(t, 200*time.Millisecond, f.min())
	clock.Advance(window) // 进入下一段：上一段的最小值仍然有效
	f.add(clock.Now(), 300*time.Millisecond, window)
	require.Equal(t, 200*time.Millisecond, f.min())
	clock.Advance(window) // 再下一段：最早的样本过期，下沿抬高
	f.add(clock.Now(), 310*time.Millisecond, window)
	require.Equal(t, 300*time.Millisecond, f.min())
	clock.Advance(3 * window) // 空闲很久：旧样本全部作废
	f.add(clock.Now(), 500*time.Millisecond, window)
	require.Equal(t, 500*time.Millisecond, f.min())
}

// 换路径后旧的 RTT 下沿作废。
func TestLossTolerantMigrationResetsRTTFloor(t *testing.T) {
	s := newTestLossTolerantSender()
	s.fillFloor(200 * time.Millisecond)
	s.sender.OnConnectionMigration()
	require.Zero(t, s.sender.recentRTT.min())
}

// 延迟毛刺：一部分样本很高、平滑 RTT 被抬过余量，但下沿没动 —— 随机丢包仍然不降窗口。
func TestLossTolerantIgnoresRTTSpikes(t *testing.T) {
	s := newTestLossTolerantSender()
	s.enterCongestionAvoidance(t, 150)
	s.rttStats.UpdateRTT(60*time.Millisecond, 0)
	n := s.SendAvailableSendWindow()
	s.ackWithRTT(60*time.Millisecond, 10)
	s.ackWithRTT(300*time.Millisecond, 10)
	s.ackWithRTT(300*time.Millisecond, 10)
	require.Greater(t, s.rttStats.SmoothedRTT(), 100*time.Millisecond, "前提：平滑 RTT 已被毛刺抬高")
	s.primeLossRatio(t, 0.01)
	before := s.sender.GetCongestionWindow()
	s.LoseNPackets(1)
	s.ackWithRTT(60*time.Millisecond, n-31)
	require.GreaterOrEqual(t, s.sender.GetCongestionWindow(), before, "毛刺不是排队，不应降窗口")
	require.Zero(t, s.sender.connStats.LossyInflatedLosses.Load())
}

// 持续排队（经真实的确认路径）：一个往返以上的样本全部抬高后，丢包要降窗口。
func TestLossTolerantBacksOffAfterSustainedQueue(t *testing.T) {
	s := newTestLossTolerantSender()
	s.enterCongestionAvoidance(t, 150)
	s.rttStats.UpdateRTT(60*time.Millisecond, 0)
	n := s.SendAvailableSendWindow()
	for range 8 { // 每轮前进 100ms，远超两个往返的窗口
		s.ackWithRTT(200*time.Millisecond, 5)
		s.clock.Advance(100 * time.Millisecond)
	}
	s.primeLossRatio(t, 0.01)
	before := s.sender.GetCongestionWindow()
	s.LoseNPackets(1)
	s.ackWithRTT(200*time.Millisecond, n-41)
	require.Less(t, float64(s.sender.GetCongestionWindow()), float64(before)*0.75)
	require.EqualValues(t, 1, s.sender.connStats.LossyInflatedCuts.Load())
}
