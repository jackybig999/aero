package utils

import "sync/atomic"

// ConnectionStats stores stats for the connection. See the public
// ConnectionStats struct in connection.go for more information
type ConnectionStats struct {
	BytesSent       atomic.Uint64
	PacketsSent     atomic.Uint64
	BytesReceived   atomic.Uint64
	PacketsReceived atomic.Uint64
	BytesLost       atomic.Uint64
	PacketsLost     atomic.Uint64

	// AERO fork（ADR-0019，2.1.5 观测）：lossy 发送方只读计数，不影响拥塞行为。
	// LossyInflatedLosses：因 RTT 膨胀（判为排队）而绕过丢包容忍的丢包事件数（经 NewReno 同批去重，每个都按原行为降窗）；
	// LossyInflatedCuts：其中丢包率低于 lossTolerantRatio、即“没有膨胀就完全不会降窗”的次数。
	LossyInflatedLosses atomic.Uint64
	LossyInflatedCuts   atomic.Uint64
}
