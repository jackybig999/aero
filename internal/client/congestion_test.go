// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"

	"github.com/quic-go/quic-go"
)

// 没有运行时开关，漏装会静默退回 quic-go 自带的 NewReno，所以在这里钉住拨号时实际用的配置。
func TestDialUsesBBR(t *testing.T) {
	var got *quic.Config
	SetQUICDialHook(func(_ context.Context, _ net.PacketConn, _ net.Addr, _ *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
		got = cfg
		return nil, errors.New("stop")
	})
	defer SetQUICDialHook(nil)
	cfg := DefaultTransportConfig("127.0.0.1:443", "node.example.com")
	cfg.RemoteUDPAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	cfg.PacketConnFactory = func(context.Context, string) (net.PacketConn, error) {
		return net.ListenPacket("udp4", "127.0.0.1:0")
	}
	_, _ = dialOnce(context.Background(), cfg)
	if got == nil || got.NewCongestionController == nil {
		t.Fatalf("客户端拨号没有装 BBR: %+v", got)
	}
}
