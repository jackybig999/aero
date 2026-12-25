//go:build linux || windows || darwin

package quic

import (
	"errors"
	"fmt"
	"testing"
	"testing/synctest"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/udp"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// AERO 修改的测试：系统发送缓冲暂时用尽（ENOBUFS / WSAENOBUFS）只丢一个包，不能让发送循环退出。
func TestSendQueueTransientWriteErrorKeepsRunning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		c := NewMockSendConn(mockCtrl)
		q := newSendQueue(c)

		wrapped := fmt.Errorf("write udp4: %w", platformNoBufsErr)
		require.True(t, udp.IsTransientSendErr(wrapped))
		require.False(t, udp.IsTransientSendErr(errors.New("other")))

		var got []string
		gomock.InOrder(
			c.EXPECT().Write([]byte("lost"), gomock.Any(), gomock.Any()).DoAndReturn(
				func(b []byte, _ uint16, _ protocol.ECN) error { got = append(got, string(b)); return wrapped }),
			c.EXPECT().Write([]byte("next"), gomock.Any(), gomock.Any()).DoAndReturn(
				func(b []byte, _ uint16, _ protocol.ECN) error { got = append(got, string(b)); return nil }),
		)

		errChan := make(chan error, 1)
		go func() { errChan <- q.Run() }()

		q.Send(getPacketWithContents([]byte("lost")), 4, protocol.ECNNon)
		q.Send(getPacketWithContents([]byte("next")), 4, protocol.ECNNon)
		synctest.Wait()

		select {
		case err := <-errChan:
			t.Fatalf("Run 不应因瞬时发送错误退出: %v", err)
		default:
		}
		require.Equal(t, []string{"lost", "next"}, got)

		q.Close()
		synctest.Wait()
		require.NoError(t, <-errChan)
	})
}
