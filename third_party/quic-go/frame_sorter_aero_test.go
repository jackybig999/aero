// AERO fork: 大量空洞时的接收上限与记账。

package quic

import (
	"math/rand/v2"
	"testing"

	"github.com/quic-go/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

const aeroFrame = 1200

// 整包数据之间的空洞（正常丢包）超过 1000 个时继续接收，直到 20000。
func TestFrameSorterManyGapsWithFullFrames(t *testing.T) {
	s := newFrameSorter()
	data := make([]byte, aeroFrame)
	// 第 k 次写入后有 k+1 个空洞
	for i := range protocol.MaxStreamFrameSorterGapsBulk - 1 {
		require.NoError(t, s.Push(data, protocol.ByteCount(i)*2*aeroFrame+aeroFrame, nil), "第 %d 个", i)
	}
	require.Equal(t, protocol.MaxStreamFrameSorterGapsBulk, s.gaps.Len())
	err := s.Push(data, protocol.ByteCount(protocol.MaxStreamFrameSorterGapsBulk)*2*aeroFrame+aeroFrame, nil)
	require.EqualError(t, err, "too many gaps in received data")
}

// 极小帧制造的空洞仍在 1000 处拒绝，即使前面垫了大量连续未读数据。
func TestFrameSorterTinyFramesStillRejected(t *testing.T) {
	s := newFrameSorter()
	require.NoError(t, s.Push(make([]byte, 4<<20), 0, nil))
	base := protocol.ByteCount(4 << 20)
	var err error
	n := 0
	for ; err == nil && n < 2*protocol.MaxStreamFrameSorterGaps; n++ {
		err = s.Push([]byte("x"), base+protocol.ByteCount(n)*2000+1000, nil)
	}
	require.EqualError(t, err, "too many gaps in received data")
	require.LessOrEqual(t, n, protocol.MaxStreamFrameSorterGaps+1)
}

// 乱序到达、重复、部分重叠之后读出的内容正确，缓存字节记账归零。
func TestFrameSorterAccountingAfterReordering(t *testing.T) {
	const total = 3 << 20
	src := make([]byte, total)
	for i := range src {
		src[i] = byte(i * 7)
	}
	type seg struct{ off, n int }
	var segs []seg
	for off := 0; off < total; off += aeroFrame {
		segs = append(segs, seg{off, min(aeroFrame, total-off)})
	}
	for range 500 { // 重复与跨段重叠
		off := rand.IntN(total - 4000)
		segs = append(segs, seg{off, 1 + rand.IntN(3000)})
	}
	rand.Shuffle(len(segs), func(i, j int) { segs[i], segs[j] = segs[j], segs[i] })

	s := newFrameSorter()
	for _, sg := range segs {
		require.NoError(t, s.Push(src[sg.off:sg.off+sg.n], protocol.ByteCount(sg.off), nil))
	}
	var got []byte
	for {
		_, data, done := s.Pop()
		if data == nil {
			break
		}
		got = append(got, data...)
		if done != nil {
			done()
		}
	}
	require.Equal(t, src, got)
	require.Zero(t, s.queuedBytes)
	require.Empty(t, s.queue)
}

// 索引必须始终与链表一致：随机写入（乱序、重叠、重复）后逐项核对。
func TestFrameSorterGapIndexMatchesList(t *testing.T) {
	for round := range 30 {
		s := newFrameSorter()
		for i := range 3000 {
			off := protocol.ByteCount(rand.IntN(8 << 20)) // 整包大小的数据，空洞上千（跨多个分块）
			require.NoError(t, s.Push(make([]byte, 600+rand.IntN(600)), off, nil), "round %d push %d", round, i)
			if i%500 == 499 {
				s.Pop()
			}
		}
		e := s.gaps.Front()
		for _, c := range s.index.chunks {
			require.NotEmpty(t, c)
			require.LessOrEqual(t, len(c), gapChunkMax)
			for _, got := range c {
				require.True(t, got == e, "round %d: 索引与链表不一致", round)
				e = e.Next()
			}
		}
		require.Nil(t, e, "索引比链表少")
		require.Greater(t, len(s.index.chunks), 1, "应覆盖分块拆分")
	}
}

// 2 万个空洞时，落在靠后位置的重复小帧不能有线性代价。
func BenchmarkFrameSorterManyGapsDuplicate(b *testing.B) {
	s := newFrameSorter()
	data := make([]byte, aeroFrame)
	for i := range protocol.MaxStreamFrameSorterGapsBulk - 1 {
		if err := s.Push(data, protocol.ByteCount(i)*2*aeroFrame+aeroFrame, nil); err != nil {
			b.Fatal(err)
		}
	}
	at := protocol.ByteCount(protocol.MaxStreamFrameSorterGapsBulk-100)*2*aeroFrame + aeroFrame
	x := []byte("x")
	for b.Loop() {
		_ = s.Push(x, at, nil)
	}
}
