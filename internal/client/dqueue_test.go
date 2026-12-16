// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"
)

// gateConn 是测试用的底层连接：每次 WritePacket 先记录包，再等 gate 放行（用来把发送协程卡住，制造排队）。
type gateConn struct {
	mu     sync.Mutex
	got    [][]byte
	gate   chan struct{}
	err    error  // 非 nil 时 WritePacket 返回它
	icmp   []byte // 非 nil 时 WritePacket 返回它（一次）
	closed chan struct{}
	once   sync.Once
}

func newGateConn() *gateConn {
	return &gateConn{gate: make(chan struct{}, 1024), closed: make(chan struct{})}
}

func (g *gateConn) ReadPacket([]byte) (int, error) { <-g.closed; return 0, errors.New("closed") }
func (g *gateConn) Close() error                   { g.once.Do(func() { close(g.closed) }); return nil }
func (g *gateConn) WritePacket(b []byte) ([]byte, error) {
	g.mu.Lock()
	g.got = append(g.got, append([]byte(nil), b...))
	err, ic := g.err, g.icmp
	g.icmp = nil
	g.mu.Unlock()
	select {
	case <-g.gate:
	case <-g.closed:
	}
	return ic, err
}
func (g *gateConn) count() int { g.mu.Lock(); defer g.mu.Unlock(); return len(g.got) }
func (g *gateConn) tags() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := make([]byte, 0, len(g.got))
	for _, p := range g.got {
		s = append(s, p[len(p)-1]) // 最后一个字节是测试用的标记
	}
	return string(s)
}

// mkPkt 造一个 IPv4 包：proto 为协议号，total 为总长度，最后一个字节是标记。
func mkPkt(proto byte, total int, tag byte) []byte {
	b := make([]byte, total)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(total))
	b[9] = proto
	b[total-1] = tag
	return b
}

func prioWaitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("等待超时：%s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestLatencySensitive(t *testing.T) {
	v6 := func(next byte, total int) []byte {
		b := make([]byte, total)
		b[0] = 0x60
		b[6] = next
		return b
	}
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"ICMP", mkPkt(1, 84, 0), true},
		{"小 UDP", mkPkt(17, 120, 0), true},
		{"边界 UDP 300 字节", mkPkt(17, prioSmallUDP, 0), true},
		{"大 UDP", mkPkt(17, prioSmallUDP+1, 0), false},
		{"小 TCP（纯 ACK）", mkPkt(6, 60, 0), false},
		{"大 TCP", mkPkt(6, 1200, 0), false},
		{"ICMPv6", v6(58, 80), true},
		{"小 UDP over IPv6", v6(17, 100), true},
		{"大 UDP over IPv6", v6(17, 1000), false},
		{"过短的包", []byte{0x45, 0}, false},
	}
	for _, c := range cases {
		if got := latencySensitive(c.pkt); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// 排队时高优先级先发：第一个包被卡在底层写入里，之后入队的低、高优先级包，放行后高优先级先出。
func TestPrioConnHighBeforeLow(t *testing.T) {
	g := newGateConn()
	q := newPrioConn(g)
	defer q.Close()

	q.WritePacket(mkPkt(6, 1200, 'a')) // 低，被发送协程取走后卡在底层
	prioWaitFor(t, "第一个包到达底层", func() bool { return g.count() == 1 })
	q.WritePacket(mkPkt(6, 1200, 'b'))
	q.WritePacket(mkPkt(6, 1200, 'c'))
	q.WritePacket(mkPkt(17, 100, 'X')) // 高
	q.WritePacket(mkPkt(1, 84, 'Y'))   // 高
	for range 5 {
		g.gate <- struct{}{}
	}
	prioWaitFor(t, "5 个包全部发出", func() bool { return g.count() == 5 })
	if got := g.tags(); got != "aXYbc" {
		t.Fatalf("发送顺序 = %q，期望 aXYbc（高优先级先于排在前面的低优先级包）", got)
	}
}

// 低优先级不被饿死：高优先级连续很多个时，每 prioHiBurst 个后插入一个低优先级包。
func TestPrioConnLowNotStarved(t *testing.T) {
	g := newGateConn()
	q := newPrioConn(g)
	defer q.Close()

	q.WritePacket(mkPkt(6, 1200, '0'))
	prioWaitFor(t, "第一个包到达底层", func() bool { return g.count() == 1 })
	q.WritePacket(mkPkt(6, 1200, 'L'))
	n := prioHiBurst + 3
	for range n {
		q.WritePacket(mkPkt(17, 100, 'H'))
	}
	for range n + 2 {
		g.gate <- struct{}{}
	}
	prioWaitFor(t, "全部发出", func() bool { return g.count() == n+2 })
	got := g.tags()
	want := "0" + string(repeatByte('H', prioHiBurst)) + "L" + string(repeatByte('H', 3))
	if got != want {
		t.Fatalf("发送顺序 = %q，期望 %q", got, want)
	}
}

func repeatByte(c byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = c
	}
	return b
}

// 低优先级队列满时丢新包，不影响高优先级；WritePacket 不阻塞。
func TestPrioConnTailDropKeepsHigh(t *testing.T) {
	g := newGateConn()
	q := newPrioConn(g)
	defer q.Close()

	q.WritePacket(mkPkt(6, 1200, '0'))
	prioWaitFor(t, "第一个包到达底层", func() bool { return g.count() == 1 })
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range prioLoCap + 50 {
			q.WritePacket(mkPkt(6, 1200, 'L'))
		}
		q.WritePacket(mkPkt(17, 100, 'H'))
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("WritePacket 在底层卡住时阻塞了")
	}
	if got := q.loDropped.Load(); got != 50 {
		t.Fatalf("低优先级丢包 = %d，期望 50", got)
	}
	if got := q.hiDropped.Load(); got != 0 {
		t.Fatalf("高优先级丢包 = %d，期望 0", got)
	}
}

// 底层写入失败后，下一次 WritePacket 把错误交给泵（泵据此断开重拨）。
func TestPrioConnPropagatesWriteError(t *testing.T) {
	g := newGateConn()
	boom := errors.New("write failed")
	g.err = boom
	g.gate <- struct{}{}
	q := newPrioConn(g)
	defer q.Close()

	q.WritePacket(mkPkt(6, 1200, 'a'))
	prioWaitFor(t, "错误传到 WritePacket", func() bool {
		_, err := q.WritePacket(mkPkt(6, 1200, 'b'))
		return errors.Is(err, boom)
	})
}

// 底层返回的 ICMP 回包（如 Packet Too Big）在下一次 WritePacket 时交给泵。
func TestPrioConnReturnsICMPReply(t *testing.T) {
	g := newGateConn()
	g.icmp = []byte("icmp-reply")
	g.gate <- struct{}{}
	q := newPrioConn(g)
	defer q.Close()

	q.WritePacket(mkPkt(6, 1200, 'a'))
	prioWaitFor(t, "ICMP 回包被带回", func() bool {
		ic, err := q.WritePacket(mkPkt(6, 1200, 'b'))
		return err == nil && string(ic) == "icmp-reply"
	})
}

// Close 可重复调用，关闭后写入返回错误，发送协程退出。
func TestPrioConnClose(t *testing.T) {
	g := newGateConn()
	q := newPrioConn(g)
	q.WritePacket(mkPkt(6, 1200, 'a'))
	prioWaitFor(t, "第一个包到达底层", func() bool { return g.count() == 1 })
	q.WritePacket(mkPkt(6, 1200, 'b'))
	if err := q.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := q.Close(); err != nil {
		t.Fatalf("第二次 Close: %v", err)
	}
	if _, err := q.WritePacket(mkPkt(6, 1200, 'c')); err == nil {
		t.Fatal("关闭后 WritePacket 应返回错误")
	}
}

// mkUDPFlow 造一个带端口与目的地址的 IPv4 UDP 包；最后一个字节是标记。
func mkUDPFlow(dstLast byte, sport, dport uint16, total int, tag byte) []byte {
	b := mkPkt(17, total, tag)
	b[16], b[17], b[18], b[19] = 8, 8, 8, dstLast
	binary.BigEndian.PutUint16(b[20:22], sport)
	binary.BigEndian.PutUint16(b[22:24], dport)
	return b
}

// 同一条 UDP 流里出现过大包后，它的小包也走低优先级（不越过同流排队的大包）；别的流的小包仍是高优先级。
func TestPrioConnBulkFlowSmallPacketsStayLow(t *testing.T) {
	g := newGateConn()
	q := newPrioConn(g)
	defer q.Close()

	q.WritePacket(mkPkt(6, 1200, '0')) // 卡住发送协程
	prioWaitFor(t, "第一个包到达底层", func() bool { return g.count() == 1 })
	q.WritePacket(mkUDPFlow(1, 5000, 443, 1200, 'B'))  // 大包，登记 5000→8.8.8.1:443 为大流量
	q.WritePacket(mkUDPFlow(1, 5000, 443, 100, 's'))   // 同流小包：应排在 B 之后
	q.WritePacket(mkUDPFlow(2, 6000, 27015, 100, 'G')) // 别的流的小包（游戏）：高优先级
	for range 4 {
		g.gate <- struct{}{}
	}
	prioWaitFor(t, "全部发出", func() bool { return g.count() == 4 })
	if got := g.tags(); got != "0GBs" {
		t.Fatalf("发送顺序 = %q，期望 0GBs（同流小包 s 不越过大包 B，别的流 G 先发）", got)
	}
}

// 登记过期后，小包恢复高优先级。
func TestPrioConnBulkFlowExpires(t *testing.T) {
	g := newGateConn()
	q := newPrioConn(g)
	defer q.Close()
	cur := time.Unix(1000, 0)
	q.bulkMu.Lock()
	q.now = func() time.Time { return cur }
	q.bulkMu.Unlock()

	if q.bulkFlow(mkUDPFlow(1, 5000, 443, 1200, 'B')) != true {
		t.Fatal("大包应登记其所在的流")
	}
	if !q.bulkFlow(mkUDPFlow(1, 5000, 443, 100, 's')) {
		t.Fatal("登记期内同流小包应视为大流量")
	}
	cur = cur.Add(prioBulkLinger + time.Second)
	if q.bulkFlow(mkUDPFlow(1, 5000, 443, 100, 's')) {
		t.Fatal("登记过期后同流小包应恢复高优先级")
	}
}

// stuckConn 的写入永远卡住且 Close 不能唤醒（模拟共用 QUIC 连接、路径已断的情形）。
type stuckConn struct{ block chan struct{} }

func (s *stuckConn) ReadPacket([]byte) (int, error)     { <-s.block; return 0, errors.New("closed") }
func (s *stuckConn) WritePacket([]byte) ([]byte, error) { <-s.block; return nil, nil }
func (s *stuckConn) Close() error                       { return nil }

// 底层写入卡住时 Close 也要在有限时间内返回。
func TestPrioConnCloseBoundedWhenWriteStuck(t *testing.T) {
	s := &stuckConn{block: make(chan struct{})}
	defer close(s.block)
	q := newPrioConn(s)
	q.WritePacket(mkPkt(6, 1200, 'a'))
	time.Sleep(20 * time.Millisecond) // 让发送协程进入卡住的写入
	done := make(chan struct{})
	go func() { q.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(prioCloseWait + 2*time.Second):
		t.Fatal("Close 在底层写入卡住时没有在上限内返回")
	}
}
