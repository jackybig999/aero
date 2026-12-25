// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"github.com/aero-protocol/aero/third_party/bbr"
	"github.com/quic-go/quic-go/congestion"
)

// newBBR 是本端 QUIC 发送方（只决定上行；下行由节点决定）。没有运行时开关。
func newBBR(size congestion.ByteCount) congestion.CongestionControl {
	return bbr.NewBbrSender(bbr.DefaultClock{}, size, bbr.ProfileStandard)
}
