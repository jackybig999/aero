// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// closed 行必须带脱敏后的 peer=，且不得出现明文源地址。
func TestQstatClosedLineHasMaskedPeer(t *testing.T) {
	m := newPeerMasker()
	peer := m.Peer(&net.UDPAddr{IP: net.ParseIP("198.51.100.23"), Port: 4433})
	line := qstatClosedLine("edge", 443, peer, quic.ConnectionStats{
		PacketsSent: 200, PacketsLost: 10, PacketsReceived: 150,
		MinRTT: 20 * time.Millisecond, SmoothedRTT: 30 * time.Millisecond,
	})
	if !strings.Contains(line, " closed port=443 peer=") {
		t.Fatalf("closed 行缺少 peer=: %q", line)
	}
	if !peerHexRe.MatchString(line) || strings.Contains(line, "198.51.100.23") {
		t.Fatalf("closed 行的源地址未脱敏: %q", line)
	}
	if !strings.Contains(line, "sent=200 lost=10 (5.00%)") {
		t.Fatalf("closed 行统计字段不对: %q", line)
	}
}
