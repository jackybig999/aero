// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"os"

	"github.com/aero-protocol/aero/third_party/bbr"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
)

// CongestionControlEnv 选择本端 QUIC 发送方：bbr（默认）或 cubic（quic-go 自带的 NewReno，用于回退）。
// 每一端只决定自己发出的数据：客户端的设置影响上行，服务端的设置影响下行（下载）。
const CongestionControlEnv = "AERO_CONGESTION_CONTROL"

// congestionControl 返回本端实际使用的发送方名字。
func congestionControl() string {
	if os.Getenv(CongestionControlEnv) == "cubic" {
		return "cubic"
	}
	return "bbr"
}

func applyCongestionControl(cfg *quic.Config) {
	if congestionControl() == "cubic" {
		return
	}
	cfg.NewCongestionController = newBBR
}

func newBBR(size congestion.ByteCount) congestion.CongestionControl {
	return bbr.NewBbrSender(bbr.DefaultClock{}, size, bbr.ProfileStandard)
}
