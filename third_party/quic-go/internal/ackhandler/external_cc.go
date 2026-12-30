package ackhandler

// AERO 补丁：把 congestion.CongestionControl 适配成内部 SendAlgorithm。
// 握手确认后才接管：三个包号空间的包号会重复，外部控制器只应看到 1-RTT 包。

import (
	"github.com/quic-go/quic-go/congestion"
	internalcc "github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

type externalCC struct {
	cc    congestion.CongestionControl
	h     *sentPacketHandler
	acked []congestion.AckedPacketInfo
	lost  []congestion.LostPacketInfo
}

var _ internalcc.SendAlgorithm = &externalCC{}

// SetControllerFactory 由连接在建立时调用；h 不是真实实现（测试替身）时忽略。
func SetControllerFactory(h SentPacketHandler, f congestion.Factory) {
	if s, ok := h.(*sentPacketHandler); ok {
		s.ccFactory = f
	}
}

// OnApplicationLimited 由连接在发送循环里没有东西可打包时调用（此时窗口和 pacing 都放行）；内置发送方不需要。
func OnApplicationLimited(h SentPacketHandler) {
	if s, ok := h.(*sentPacketHandler); ok && s.external != nil {
		s.external.cc.OnApplicationLimited(s.bytesInFlight)
	}
}

func (h *sentPacketHandler) useExternalCC() {
	if h.ccFactory == nil {
		return
	}
	cc := h.ccFactory(h.maxDatagramSize)
	cc.SetRTTStatsProvider(h.rttStats)
	h.external = &externalCC{cc: cc, h: h}
	h.congestion = h.external
}

func (h *sentPacketHandler) flushExternalCC(priorInFlight protocol.ByteCount, now monotime.Time) {
	a := h.external
	if a == nil || (len(a.acked) == 0 && len(a.lost) == 0) {
		return
	}
	// 发送历史里第一个包就是最小未了结包；历史空了则是下一个要分配的包号。
	leastUnacked := h.hist.FirstPacketNumber()
	if leastUnacked == protocol.InvalidPacketNumber {
		leastUnacked, _ = h.PeekPacketNumber(protocol.PacketNumberSpaceAppData)
	}
	a.cc.OnCongestionEvent(priorInFlight, now, a.acked, a.lost, leastUnacked)
	a.acked, a.lost = a.acked[:0], a.lost[:0]
}

func (a *externalCC) TimeUntilSend() monotime.Time           { return a.cc.TimeUntilSend() }
func (a *externalCC) HasPacingBudget(now monotime.Time) bool { return a.cc.HasPacingBudget(now) }
func (a *externalCC) OnPacketSent(t monotime.Time, pn protocol.PacketNumber, n protocol.ByteCount, retransmittable bool) {
	// 控制器要的是发送前的在途量：调用方已把 ack-eliciting 包计入，这里减掉本包。
	inFlight := a.h.bytesInFlight
	if retransmittable {
		inFlight -= n
	}
	a.cc.OnPacketSent(t, inFlight, pn, n, retransmittable)
}
func (a *externalCC) CanSend(inFlight protocol.ByteCount) bool { return a.cc.CanSend(inFlight) }
func (a *externalCC) GetCongestionWindow() protocol.ByteCount  { return a.cc.GetCongestionWindow() }
func (a *externalCC) MaybeExitSlowStart()                      {}
func (a *externalCC) OnPacketAcked(pn protocol.PacketNumber, n, _ protocol.ByteCount, _ monotime.Time) {
	a.acked = append(a.acked, congestion.AckedPacketInfo{PacketNumber: pn, BytesAcked: n})
}

// 丢包在 flushExternalCC 里按批上报（需要字节数，见 sent_packet_handler.go 的 detectLostPackets）。
func (a *externalCC) OnCongestionEvent(protocol.PacketNumber)                          {}
func (a *externalCC) OnECNCongestionEvent(protocol.PacketNumber, int64, monotime.Time) {}
func (a *externalCC) OnSpuriousLoss(protocol.PacketNumber)                             {}
func (a *externalCC) SetMaxDatagramSize(s protocol.ByteCount)                          { a.cc.SetMaxDatagramSize(s) }
