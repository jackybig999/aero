// AERO fork (ADR-0019): CUBIC 增长路径的回归测试。上游固定用 Reno，这条路径由本 fork 启用。

package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

const growthTestRTT = 200 * time.Millisecond

// newCASender 返回处于拥塞避免、窗口为 packets 个包的 lossy 发送方（最大窗口不设限到测试够不着）。
func newCASender(packets int) *testCubicSender {
	s := newTestLossTolerantSender()
	s.rttStats.UpdateRTT(growthTestRTT, 0)
	s.clock.Advance(time.Hour)
	s.sender.congestionWindow = protocol.ByteCount(packets) * maxDatagramSize
	s.sender.slowStartThreshold = s.sender.congestionWindow
	return s
}

// ackStep 在当前时刻确认 n 个包，确认前的在途字节为窗口减去 shortfall 个包。
func (s *testCubicSender) ackStep(n, shortfall int) {
	prior := s.sender.GetCongestionWindow() - protocol.ByteCount(shortfall)*maxDatagramSize
	for range n {
		s.ackedPacketNumber++
		s.sender.OnPacketAcked(s.ackedPacketNumber, maxDatagramSize, prior, s.clock.Now())
	}
}

func (s *testCubicSender) windowPackets() int {
	return int(s.sender.GetCongestionWindow() / maxDatagramSize)
}

// 发送节奏与确认合并使在途量经常比窗口少几个包（RFC 9002 §7.8：这不是应用受限）。
// 曲线计时不能因此清零，否则窗口几乎不再增长。
func TestCubicGrowsDespiteSmallShortfalls(t *testing.T) {
	s := newCASender(300)
	for i := range 1000 { // 10 秒
		shortfall := maxBurstPackets + 2
		if i%10 == 0 {
			shortfall = 0
		}
		s.ackStep(10, shortfall)
		s.clock.Advance(10 * time.Millisecond)
	}
	require.Greater(t, s.windowPackets(), 500, "10 秒后窗口应明显增长")
}

// 真正的应用受限时段不计入曲线时间（RFC 9438 §4.2、§5.8）：受限很久之后不能一下跳上去。
// 三种受限：几乎空闲、长期只用七成窗口、完全没有确认。
func TestCubicAppLimitedPeriodExcludedFromGrowth(t *testing.T) {
	for name, limited := range map[string]func(*testCubicSender){
		"nearly_idle": func(s *testCubicSender) {
			for range 600 { // 60 秒只用到很少的窗口
				s.ackStep(1, s.windowPackets()-2)
				s.clock.Advance(100 * time.Millisecond)
			}
		},
		"seventy_percent": func(s *testCubicSender) {
			for range 600 {
				s.ackStep(10, s.windowPackets()*3/10)
				s.clock.Advance(100 * time.Millisecond)
			}
		},
		"silent": func(s *testCubicSender) { // 一分钟什么都没发，然后重新开始发
			s.clock.Advance(time.Minute)
			s.sender.OnPacketSent(s.clock.Now(), maxDatagramSize, s.packetNumber, maxDatagramSize, true)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newCASender(300)
			for range 100 { // 1 秒正常发送，建立 epoch
				s.ackStep(10, 0)
				s.clock.Advance(10 * time.Millisecond)
			}
			before := s.windowPackets()
			limited(s)
			require.Equal(t, before, s.windowPackets(), "应用受限时不增长")
			for range 10 { // 恢复发送后的 0.1 秒
				s.ackStep(10, 0)
				s.clock.Advance(10 * time.Millisecond)
			}
			require.Less(t, s.windowPackets()-before, 10, "受限时间被算进了曲线时间")
		})
	}
}

// 扣除空闲时间后，曲线应接着原来的进度走，而不是从头开始（从头开始 2 秒只能涨几个包）。
func TestCubicResumesCurveAfterIdle(t *testing.T) {
	s := newCASender(300)
	for range 500 { // 5 秒，曲线已进入加速段
		s.ackStep(10, 0)
		s.clock.Advance(10 * time.Millisecond)
	}
	s.clock.Advance(time.Minute)
	s.sender.OnPacketSent(s.clock.Now(), maxDatagramSize, s.packetNumber, maxDatagramSize, true)
	before := s.windowPackets()
	for range 200 { // 恢复后 2 秒
		s.ackStep(10, 0)
		s.clock.Advance(10 * time.Millisecond)
	}
	require.Greater(t, s.windowPackets()-before, 40, "曲线进度丢失")
}

// 长时间不降窗（lossy 模式下很常见）时曲线值不能整数溢出。
func TestCubicNoOverflowAfterLongEpoch(t *testing.T) {
	var clock mockClock
	clock.Advance(time.Hour)
	cubic := NewCubic(&clock)
	cwnd := 300 * maxDatagramSize
	cwnd = cubic.CongestionWindowAfterAck(maxDatagramSize, cwnd, growthTestRTT, clock.Now())
	for _, elapsed := range []time.Duration{10, 26, 33, 40, 60, 600, 3600} {
		at := clock.Now().Add(elapsed * time.Second)
		next := cubic.CongestionWindowAfterAck(2*maxDatagramSize, cwnd, growthTestRTT, at)
		require.Greater(t, next, cwnd, "epoch 经过 %d 秒后窗口应继续增长", elapsed)
		require.LessOrEqual(t, next, cwnd+maxDatagramSize, "增长受本次确认字节数的一半限制")
		cwnd = next
	}
}
