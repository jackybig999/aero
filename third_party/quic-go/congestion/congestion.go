// Package congestion 是外部拥塞控制模块的接入接口（AERO 补丁）。
// 接口形状取自 apernet/quic-go 的 congestion/interface.go（MIT），只留本仓库用到的方法。
package congestion

import (
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/monotime"
)

type (
	ByteCount    = protocol.ByteCount
	PacketNumber = protocol.PacketNumber
)

const (
	InitialPacketSize          = protocol.InitialPacketSize
	MaxPacketBufferSize        = protocol.MaxPacketBufferSize
	MaxCongestionWindowPackets = protocol.MaxCongestionWindowPackets
)

// MinPacingDelay 与 quic-go 自带 pacer 的最小间隔一致。
const MinPacingDelay = time.Millisecond

type AckedPacketInfo struct {
	PacketNumber PacketNumber
	BytesAcked   ByteCount
}

type LostPacketInfo struct {
	PacketNumber PacketNumber
	BytesLost    ByteCount
}

type RTTStatsProvider interface {
	MinRTT() time.Duration
}

type CongestionControl interface {
	SetRTTStatsProvider(provider RTTStatsProvider)
	TimeUntilSend() monotime.Time
	HasPacingBudget(now monotime.Time) bool
	// OnPacketSent 的 bytesInFlight 是发送前的在途字节数，不含本包。
	OnPacketSent(sentTime monotime.Time, bytesInFlight ByteCount, packetNumber PacketNumber, bytes ByteCount, isRetransmittable bool)
	CanSend(bytesInFlight ByteCount) bool
	// OnCongestionEvent 按批上报同一事件里的确认与丢包；priorInFlight 是处理前的在途字节数。
	// leastUnacked 是本事件处理后仍可能被上报确认或丢包的最小包号，更小的包不会再出现。
	OnCongestionEvent(priorInFlight ByteCount, eventTime monotime.Time, ackedPackets []AckedPacketInfo, lostPackets []LostPacketInfo, leastUnacked PacketNumber)
	// OnApplicationLimited 表示拥塞窗口和 pacing 都放行、但连接此刻没有可发的数据（含被流控挡住）。
	// quic-go 几乎没有发送缓冲，应用两次写入之间的微秒空当也会调用，是否算数由控制器决定。
	OnApplicationLimited(bytesInFlight ByteCount)
	SetMaxDatagramSize(size ByteCount)
	GetCongestionWindow() ByteCount
}

// Factory 为一条连接（或迁移后的新路径）建一个控制器。
type Factory func(initialMaxDatagramSize ByteCount) CongestionControl
