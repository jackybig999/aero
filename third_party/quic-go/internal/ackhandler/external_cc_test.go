package ackhandler

// AERO 补丁的测试：外部拥塞控制适配层（external_cc.go）。

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
	internalcc "github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

type ccBatch struct {
	prior        protocol.ByteCount
	acked, lost  []protocol.PacketNumber
	leastUnacked protocol.PacketNumber
}

type recordingCC struct {
	sent     []protocol.PacketNumber
	inFlight []protocol.ByteCount // 每次 OnPacketSent 收到的在途量
	batches  []ccBatch
	idle     []protocol.ByteCount // 每次 OnApplicationLimited 收到的在途量
}

func (c *recordingCC) SetRTTStatsProvider(congestion.RTTStatsProvider) {}
func (c *recordingCC) TimeUntilSend() monotime.Time                    { return 0 }
func (c *recordingCC) HasPacingBudget(monotime.Time) bool              { return true }
func (c *recordingCC) CanSend(protocol.ByteCount) bool                 { return true }
func (c *recordingCC) SetMaxDatagramSize(protocol.ByteCount)           {}
func (c *recordingCC) GetCongestionWindow() protocol.ByteCount         { return 1 << 20 }
func (c *recordingCC) OnApplicationLimited(n protocol.ByteCount) {
	c.idle = append(c.idle, n)
}
func (c *recordingCC) OnPacketSent(_ monotime.Time, inFlight protocol.ByteCount, pn protocol.PacketNumber, _ protocol.ByteCount, _ bool) {
	c.sent = append(c.sent, pn)
	c.inFlight = append(c.inFlight, inFlight)
}
func (c *recordingCC) OnCongestionEvent(prior protocol.ByteCount, _ monotime.Time, acked []congestion.AckedPacketInfo, lost []congestion.LostPacketInfo, leastUnacked protocol.PacketNumber) {
	b := ccBatch{prior: prior, leastUnacked: leastUnacked}
	for _, p := range acked {
		b.acked = append(b.acked, p.PacketNumber)
	}
	for _, p := range lost {
		b.lost = append(b.lost, p.PacketNumber)
	}
	c.batches = append(c.batches, b)
}

func TestExternalCongestionControlAdapter(t *testing.T) {
	sph := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, false, true,
		internalcc.AlgorithmNewReno, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger)
	var controllers []*recordingCC
	SetControllerFactory(sph, func(protocol.ByteCount) congestion.CongestionControl {
		c := &recordingCC{}
		controllers = append(controllers, c)
		return c
	})

	now := monotime.Now()
	var packets packetTracker
	send := func(at monotime.Time, level protocol.EncryptionLevel, mtuProbe bool) protocol.PacketNumber {
		pn := sph.PopPacketNumber(level.PacketNumberSpace())
		sph.SentPacket(at, pn, protocol.InvalidPacketNumber, nil, []Frame{packets.NewPingFrame(pn)}, level, protocol.ECNNon, 1200, mtuProbe, false)
		return pn
	}
	ack := func(at monotime.Time, pn protocol.PacketNumber) {
		_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.Encryption1RTT, at)
		require.NoError(t, err)
	}

	// 握手确认前不接管
	send(now, protocol.EncryptionHandshake, false)
	OnApplicationLimited(sph)
	require.Empty(t, controllers)
	sph.DropPackets(protocol.EncryptionHandshake, now)
	require.Len(t, controllers, 1)
	cc := controllers[0]
	// 接管后不再打 ECT：外部控制器不响应 ECN-CE
	require.Equal(t, protocol.ECNNon, sph.ECNMode(true))

	// 同一个 ACK 里的确认与丢包合成一批；MTU 探测包丢失不上报
	probe := send(now, protocol.Encryption1RTT, true)
	var pns []protocol.PacketNumber
	for range 5 {
		pns = append(pns, send(now, protocol.Encryption1RTT, false))
	}
	require.Equal(t, append([]protocol.PacketNumber{probe}, pns...), cc.sent)
	// 在途量是发送前的值，不含本包（采样器靠 0 识别空闲后的首包）
	require.Equal(t, []protocol.ByteCount{0, 1200, 2400, 3600, 4800, 6000}, cc.inFlight)
	// 只带 ACK 的包不计入在途量，看到的是当前值
	ackOnly := sph.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	sph.SentPacket(now, ackOnly, 0, nil, nil, protocol.Encryption1RTT, protocol.ECNNon, 50, false, false)
	require.Equal(t, protocol.ByteCount(7200), cc.inFlight[len(cc.inFlight)-1])
	OnApplicationLimited(sph)
	require.Equal(t, []protocol.ByteCount{7200}, cc.idle)
	ack(now.Add(100*time.Millisecond), pns[4])
	require.Len(t, cc.batches, 1)
	require.Equal(t, protocol.ByteCount(6*1200), cc.batches[0].prior)
	require.Equal(t, []protocol.PacketNumber{pns[4]}, cc.batches[0].acked)
	require.Contains(t, cc.batches[0].lost, pns[0])
	require.NotContains(t, cc.batches[0].lost, probe)
	// pns[2] 还没确认也没判丢，是最小未了结包
	require.Equal(t, pns[2], cc.batches[0].leastUnacked)

	// 丢包定时器单独触发：只有丢失
	require.NoError(t, sph.OnLossDetectionTimeout(now.Add(time.Second)))
	require.Len(t, cc.batches, 2)
	require.Empty(t, cc.batches[1].acked)
	require.Contains(t, cc.batches[1].lost, pns[3])
	require.ElementsMatch(t, pns[:4], append(cc.batches[0].lost, cc.batches[1].lost...))
	require.Equal(t, ackOnly, cc.batches[1].leastUnacked)

	// 连接迁移后换新的控制器，旧的不再收到事件
	sph.MigratedPath(now.Add(time.Second), 1200, true)
	require.Len(t, controllers, 2)
	require.Equal(t, protocol.ECNNon, sph.ECNMode(true))
	pn := send(now.Add(time.Second), protocol.Encryption1RTT, false)
	ack(now.Add(1100*time.Millisecond), pn)
	require.Len(t, cc.batches, 2)
	require.Equal(t, []protocol.PacketNumber{pn}, controllers[1].sent)
	require.Len(t, controllers[1].batches, 1)
	// 发送历史清空时给下一个要分配的包号
	next, _ := sph.PeekPacketNumber(protocol.PacketNumberSpaceAppData)
	require.Equal(t, next, controllers[1].batches[0].leastUnacked)
}
