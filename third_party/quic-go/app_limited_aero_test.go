// AERO fork: 没有可发数据时要告诉外部拥塞控制器，否则它把发得少当成链路慢。

package quic

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
	"github.com/quic-go/quic-go/monotime"

	"github.com/stretchr/testify/require"
)

type idleCountingCC struct{ idle *atomic.Int64 }

func (c idleCountingCC) SetRTTStatsProvider(congestion.RTTStatsProvider) {}
func (c idleCountingCC) TimeUntilSend() monotime.Time                    { return 0 }
func (c idleCountingCC) HasPacingBudget(monotime.Time) bool              { return true }
func (c idleCountingCC) CanSend(congestion.ByteCount) bool               { return true }
func (c idleCountingCC) SetMaxDatagramSize(congestion.ByteCount)         {}
func (c idleCountingCC) GetCongestionWindow() congestion.ByteCount       { return 1 << 20 }
func (c idleCountingCC) OnApplicationLimited(congestion.ByteCount)       { c.idle.Add(1) }
func (c idleCountingCC) OnPacketSent(monotime.Time, congestion.ByteCount, congestion.PacketNumber, congestion.ByteCount, bool) {
}
func (c idleCountingCC) OnCongestionEvent(congestion.ByteCount, monotime.Time, []congestion.AckedPacketInfo, []congestion.LostPacketInfo, congestion.PacketNumber) {
}

// Linux 上默认走 GSO 发送循环，关掉 GSO 走另一条。
func TestAeroAppLimitedReportedWhenNothingToSend(t *testing.T) {
	for _, c := range []struct{ name, disableGSO string }{{"gso", "false"}, {"no-gso", "true"}} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("QUIC_GO_DISABLE_GSO", c.disableGSO)
			// 显式持有两端的 Transport：Close 会等它的 goroutine 退出
			newTransport := func() *Transport {
				sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				require.NoError(t, err)
				tr := &Transport{Conn: sock}
				t.Cleanup(func() {
					require.NoError(t, tr.Close())
					require.NoError(t, sock.Close())
				})
				return tr
			}
			server, client := newTransport(), newTransport()
			ln, err := server.Listen(aeroTestTLS(t), nil)
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			var idle atomic.Int64
			conn, err := client.Dial(ctx, ln.Addr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"t"}},
				&Config{NewCongestionController: func(congestion.ByteCount) congestion.CongestionControl { return idleCountingCC{&idle} }})
			require.NoError(t, err)
			defer conn.CloseWithError(0, "")
			if c.disableGSO == "false" && !conn.conn.capabilities().GSO {
				t.Skip("本机不支持 GSO")
			}

			str, err := conn.OpenUniStreamSync(ctx)
			require.NoError(t, err)
			// 握手确认后控制器才接管，所以隔一会儿写一次
			require.Eventually(t, func() bool {
				if _, err := str.Write(make([]byte, 4096)); err != nil {
					return false
				}
				return idle.Load() > 0
			}, 5*time.Second, 20*time.Millisecond)
		})
	}
}
