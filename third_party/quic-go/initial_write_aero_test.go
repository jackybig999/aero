//go:build linux || windows || darwin

package quic

// AERO 补丁的测试：握手初期直接写套接字的路径同样不能因发送缓冲暂时用尽而拆连接。

import (
	"fmt"
	"testing"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/udp"
	"github.com/quic-go/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestSendQueueTransientInitialDirectWrite(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	sender := NewMockSender(mockCtrl)
	tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptSender(sender))

	buf := udp.GetPacketBuffer()
	buf.Data = buf.Data[:tc.conn.config.initialPacketSize()]
	packet := &coalescedPacket{buffer: buf, longHdrPackets: []*longHeaderPacket{{
		header: &wire.ExtendedHeader{Header: wire.Header{Type: protocol.PacketTypeInitial}},
		length: buf.Len(),
	}}}
	tc.sendConn.EXPECT().Write(buf.Data, uint16(0), protocol.ECT0).Return(fmt.Errorf("sendmsg: %w", platformNoBufsErr))

	require.NoError(t, tc.conn.sendPackedCoalescedPacket(packet, protocol.ECT0, monotime.Now()))
	// 只丢这一个包：不把初始包长降到最小值
	require.Equal(t, uint32(estimateMaxPayloadSize(tc.conn.config.initialPacketSize())), tc.conn.maxPayloadSizeEstimate.Load())
	require.NotNil(t, tc.conn.mtuDiscoverer)
}
