// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// mkTermTCP 造一个带有效校验和的 IPv4 TCP 包。
func mkTermTCP(src [4]byte, sport uint16, dst [4]byte, dport uint16, flags byte, seq, ack uint32, payload []byte) []byte {
	total := 40 + len(payload)
	b := make([]byte, total)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(total))
	b[8] = 64
	b[9] = 6
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	binary.BigEndian.PutUint16(b[20:22], sport)
	binary.BigEndian.PutUint16(b[22:24], dport)
	binary.BigEndian.PutUint32(b[24:28], seq)
	binary.BigEndian.PutUint32(b[28:32], ack)
	b[32] = 5 << 4
	b[33] = flags
	binary.BigEndian.PutUint16(b[34:36], 65535)
	copy(b[40:], payload)
	fixIPv4TCPChecksums(b, 20)
	return b
}

// checksumsOK 独立校验 IP 头与 TCP 校验和（对包含校验和字段的整体求和应得 0xffff）。
func checksumsOK(p []byte) bool {
	ihl := int(p[0]&0x0f) * 4
	if csumFold(csumAdd(0, p[:ihl])) != 0xffff {
		return false
	}
	tcp := p[ihl:int(binary.BigEndian.Uint16(p[2:4]))]
	var ph [12]byte
	copy(ph[0:4], p[12:16])
	copy(ph[4:8], p[16:20])
	ph[9] = 6
	binary.BigEndian.PutUint16(ph[10:12], uint16(len(tcp)))
	return csumFold(csumAdd(csumAdd(0, ph[:]), tcp)) == 0xffff
}

func newTestTerm() *tcpTerm {
	t := newTCPTerm(context.Background(), nil, func() time.Duration { return time.Second })
	t.ready = true
	t.tunIP = [4]byte{10, 88, 1, 2}
	t.peerIP = [4]byte{10, 88, 255, 254}
	t.lport = 40000
	return t
}

var (
	appIP  = [4]byte{10, 88, 1, 2}
	webIP  = [4]byte{93, 184, 216, 34}
	termSY = byte(0x02)
)

func TestRewriteIPv4TCPChecksums(t *testing.T) {
	for _, n := range []int{0, 1, 7, 100, 1183} { // 含奇数长度载荷
		p := mkTermTCP(appIP, 50000, webIP, 443, 0x18, 1000, 2000, make([]byte, n))
		for i := range p[40:] {
			p[40+i] = byte(i * 7)
		}
		fixIPv4TCPChecksums(p, 20)
		if !checksumsOK(p) {
			t.Fatalf("造包的校验和就不对（载荷 %d）", n)
		}
		out := rewriteIPv4TCP(p, 20, [4]byte{10, 88, 255, 254}, 12345, [4]byte{10, 88, 1, 2}, 40000)
		if !checksumsOK(out) {
			t.Fatalf("改写后校验和无效（载荷 %d）", n)
		}
		if out[12] != 10 || out[15] != 254 || binary.BigEndian.Uint16(out[20:22]) != 12345 || binary.BigEndian.Uint16(out[22:24]) != 40000 {
			t.Fatalf("改写字段不对: %v", out[:24])
		}
		if string(out[40:]) != string(p[40:]) || binary.BigEndian.Uint32(out[24:28]) != 1000 {
			t.Fatal("载荷与序号不应变")
		}
		if &out[0] == &p[0] {
			t.Fatal("应返回副本，不能改动原包")
		}
	}
}

func TestTermUplinkDownlinkRoundTrip(t *testing.T) {
	tt := newTestTerm()
	syn := mkTermTCP(appIP, 50000, webIP, 443, termSY, 100, 0, nil)
	up, ok := tt.Handle(syn)
	if !ok || !checksumsOK(up) {
		t.Fatalf("SYN 应被处理且校验和有效: ok=%v", ok)
	}
	m := binary.BigEndian.Uint16(up[20:22])
	if [4]byte(up[12:16]) != tt.peerIP || [4]byte(up[16:20]) != tt.tunIP || binary.BigEndian.Uint16(up[22:24]) != tt.lport || m < termMinPort || m == tt.lport {
		t.Fatalf("上行应改写为 peer:%d → tun:%d，得到 %v:%d → %v:%d", m, tt.lport, up[12:16], m, up[16:20], binary.BigEndian.Uint16(up[22:24]))
	}
	if up[33] != termSY {
		t.Fatal("标志位应保持")
	}
	// 同一条流的后续包用同一个映射端口
	up2, ok := tt.Handle(mkTermTCP(appIP, 50000, webIP, 443, 0x10, 101, 5, nil))
	if !ok || binary.BigEndian.Uint16(up2[20:22]) != m {
		t.Fatal("同一条流应使用同一个映射端口")
	}
	// 另一条流得到不同端口
	upOther, _ := tt.Handle(mkTermTCP(appIP, 50001, webIP, 443, termSY, 1, 0, nil))
	if binary.BigEndian.Uint16(upOther[20:22]) == m {
		t.Fatal("不同的流不应共用映射端口")
	}

	// 下行：内核的 SYN-ACK（tun:lport → peer:m）应被改写回 web:443 → app:50000
	reply := mkTermTCP(tt.tunIP, tt.lport, tt.peerIP, m, 0x12, 5000, 101, nil)
	down, ok := tt.Handle(reply)
	if !ok || !checksumsOK(down) {
		t.Fatalf("下行应被处理且校验和有效: ok=%v", ok)
	}
	if [4]byte(down[12:16]) != webIP || binary.BigEndian.Uint16(down[20:22]) != 443 || [4]byte(down[16:20]) != appIP || binary.BigEndian.Uint16(down[22:24]) != 50000 {
		t.Fatalf("下行应改写为 web:443 → app:50000，得到 %v:%d → %v:%d", down[12:16], binary.BigEndian.Uint16(down[20:22]), down[16:20], binary.BigEndian.Uint16(down[22:24]))
	}
	// 未知映射端口的迟到回包：吞掉
	if out, ok := tt.Handle(mkTermTCP(tt.tunIP, tt.lport, tt.peerIP, 9, 0x10, 1, 1, nil)); !ok || out != nil {
		t.Fatal("未知映射端口的下行包应被丢弃（处理且无输出）")
	}
	// 目的是虚拟对端但源端口不是监听口：不是内核回包，不处理
	if _, ok := tt.Handle(mkTermTCP(tt.tunIP, 1234, tt.peerIP, m, 0x10, 1, 1, nil)); ok {
		t.Fatal("源端口不是监听口的包不应当作回包处理")
	}
}

func TestTermPassThrough(t *testing.T) {
	tt := newTestTerm()
	udp := mkPkt(17, 60, 0)
	frag := mkTermTCP(appIP, 1, webIP, 443, termSY, 1, 0, nil)
	binary.BigEndian.PutUint16(frag[6:8], 0x2000) // MF
	toPool := mkTermTCP(appIP, 1, [4]byte{10, 88, 0, 1}, 53, termSY, 1, 0, nil)
	toSelf := mkTermTCP(appIP, 1, appIP, 80, termSY, 1, 0, nil)
	v6 := append([]byte{0x60}, make([]byte, 60)...)
	for name, p := range map[string][]byte{"UDP": udp, "分片": frag, "目的在隧道地址池内": toPool, "目的是 TUN 自己": toSelf, "IPv6": v6, "过短": {0x45, 0, 0}} {
		if out, ok := tt.Handle(p); ok || out != nil {
			t.Errorf("%s：不应处理", name)
		}
	}
	tt.ready = false
	if _, ok := tt.Handle(mkTermTCP(appIP, 1, webIP, 443, termSY, 1, 0, nil)); ok {
		t.Error("未就绪时不应处理（TCP 走原路径）")
	}
}

func TestTermRSTForUnknownFlow(t *testing.T) {
	tt := newTestTerm()
	// 带 ACK 的数据包：RST 序号取其确认号，不带 ACK 标志
	p := mkTermTCP(appIP, 50000, webIP, 443, 0x18, 700, 900, []byte("abc"))
	out, ok := tt.Handle(p)
	if !ok || !checksumsOK(out) || out[33] != 0x04 || binary.BigEndian.Uint32(out[24:28]) != 900 {
		t.Fatalf("应回 RST（seq=对方 ack）: ok=%v flags=%#x", ok, out[33])
	}
	if [4]byte(out[12:16]) != webIP || [4]byte(out[16:20]) != appIP || binary.BigEndian.Uint16(out[20:22]) != 443 || binary.BigEndian.Uint16(out[22:24]) != 50000 {
		t.Fatal("RST 应来自原目的地、发给应用")
	}
	// 不带 ACK 的包：RST+ACK，确认号 = 序号 + 载荷长度
	out, _ = tt.Handle(mkTermTCP(appIP, 50000, webIP, 443, 0x08, 700, 0, []byte("abc")))
	if out[33] != 0x14 || binary.BigEndian.Uint32(out[28:32]) != 703 || binary.BigEndian.Uint32(out[24:28]) != 0 {
		t.Fatalf("无 ACK 时应回 RST+ACK（ack=seq+len）: flags=%#x ack=%d", out[33], binary.BigEndian.Uint32(out[28:32]))
	}
	if tt.rstSent.Load() != 2 {
		t.Fatalf("rstSent = %d", tt.rstSent.Load())
	}
}

func TestTermMappedPortsUniqueAndSkipListener(t *testing.T) {
	tt := newTestTerm()
	tt.lport = termMinPort // 监听端口恰好是第一个候选：必须被跳过
	seen := map[uint16]bool{}
	for i := 0; i < 3000; i++ {
		out, ok := tt.Handle(mkTermTCP(appIP, uint16(20000+i), webIP, 443, termSY, 1, 0, nil))
		if !ok {
			t.Fatalf("第 %d 条流未被处理", i)
		}
		m := binary.BigEndian.Uint16(out[20:22])
		if m == tt.lport || seen[m] || m < termMinPort {
			t.Fatalf("映射端口 %d 重复、等于监听端口或过小", m)
		}
		seen[m] = true
	}
}

func TestTermSweepExpiry(t *testing.T) {
	tt := newTestTerm()
	cur := time.Unix(1_000_000, 0)
	tt.now = func() time.Time { return cur }
	tt.Handle(mkTermTCP(appIP, 1, webIP, 443, termSY, 1, 0, nil)) // 一直没被 accept
	tt.Handle(mkTermTCP(appIP, 2, webIP, 443, termSY, 1, 0, nil)) // 已 accept、仍在转发
	tt.Handle(mkTermTCP(appIP, 3, webIP, 443, termSY, 1, 0, nil)) // 已结束
	k1, k2, k3 := termKey{appIP, 1, webIP, 443}, termKey{appIP, 2, webIP, 443}, termKey{appIP, 3, webIP, 443}
	tt.flows[k2].accepted = true
	tt.flows[k3].accepted = true
	tt.markClosed(tt.flows[k3])

	cur = cur.Add(termPendingTTL - 5*time.Second)
	tt.sweep()
	if _, ok := tt.flows[k3]; !ok {
		t.Error("已结束的流在隔离期内（映射端口不能复用）应保留")
	}
	if _, ok := tt.flows[k1]; !ok {
		t.Error("等待 accept 的流在 TTL 内应保留")
	}
	cur = cur.Add(10 * time.Second) // 超过 TTL
	tt.sweep()
	if _, ok := tt.flows[k1]; ok {
		t.Error("一直没被 accept 的流超过 TTL 应删除")
	}
	if _, ok := tt.flows[k2]; !ok {
		t.Error("正在转发的流不应被清掉")
	}
	cur = cur.Add(termClosedLinger)
	tt.sweep()
	if _, ok := tt.flows[k3]; ok {
		t.Error("已结束的流超过隔离期应删除")
	}
	if len(tt.byPort) != 1 {
		t.Errorf("映射端口表应与流表同步清理，剩 %d", len(tt.byPort))
	}
	// 源端口复用：旧流已结束 → 新 SYN 重新分配
	tt.markClosed(tt.flows[k2])
	if out, ok := tt.Handle(mkTermTCP(appIP, 2, webIP, 443, termSY, 9, 0, nil)); !ok || out == nil || tt.flows[k2].closedAt != (time.Time{}) {
		t.Error("旧流已结束时同四元组的 SYN 应开始新的流")
	}
}

// 真实回环：内核接受连接 → 按映射端口找到原目的地 → 拨远端并转发；拨号失败对应用复位；Close 立即结束转发。
func TestTermServeAndClose(t *testing.T) {
	var gotTarget string
	remoteSide := make(chan net.Conn, 1)
	tt := newTCPTerm(context.Background(), func(_ context.Context, target string) (net.Conn, error) {
		gotTarget = target
		a, b := net.Pipe()
		remoteSide <- b
		return a, nil
	}, func() time.Duration { return 2 * time.Second })
	if err := tt.Start(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	tt.mu.Lock()
	tt.peerIP = [4]byte{127, 0, 0, 1} // 回环测试：对端就是本机
	lport := tt.lport
	tt.mu.Unlock()

	// 预先占一个本地端口作为“映射端口”，登记流之后再连接
	l0, _ := net.Listen("tcp4", "127.0.0.1:0")
	m := uint16(l0.Addr().(*net.TCPAddr).Port)
	l0.Close()
	key := termKey{appIP, 50000, webIP, 443}
	f := &termFlow{key: key, mapped: m, last: time.Now()}
	tt.mu.Lock()
	tt.flows[key], tt.byPort[m] = f, f
	tt.mu.Unlock()

	c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(m)}, Timeout: 3 * time.Second}).Dial("tcp4", net.JoinHostPort("127.0.0.1", itoa(lport)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	remote := <-remoteSide
	defer remote.Close()
	if gotTarget != "93.184.216.34:443" {
		t.Fatalf("远端拨号目标 = %q，应为原目的地", gotTarget)
	}
	go func() { // 远端：回显
		buf := make([]byte, 64)
		n, _ := remote.Read(buf)
		_, _ = remote.Write(append([]byte("echo:"), buf[:n]...))
	}()
	_, _ = c.Write([]byte("hello"))
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "echo:hello" {
		t.Fatalf("经转发的往返 = %q, %v", buf[:n], err)
	}

	// Close 要让正在转发的连接立刻结束（不能一直等到对端关闭）
	done := make(chan struct{})
	go func() { tt.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close 被还在转发的连接卡住")
	}
	if tt.Ready() {
		t.Fatal("Close 之后不应再终结 TCP")
	}
	if tt.accepted.Load() != 1 {
		t.Fatalf("accepted = %d", tt.accepted.Load())
	}
}

func TestTermDialFailureResetsApp(t *testing.T) {
	tt := newTCPTerm(context.Background(), func(context.Context, string) (net.Conn, error) {
		return nil, errors.New("node unreachable")
	}, func() time.Duration { return time.Second })
	if err := tt.Start(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	defer tt.Close()
	tt.mu.Lock()
	tt.peerIP = [4]byte{127, 0, 0, 1}
	lport := tt.lport
	tt.mu.Unlock()
	l0, _ := net.Listen("tcp4", "127.0.0.1:0")
	m := uint16(l0.Addr().(*net.TCPAddr).Port)
	l0.Close()
	key := termKey{appIP, 50000, webIP, 443}
	f := &termFlow{key: key, mapped: m, last: time.Now()}
	tt.mu.Lock()
	tt.flows[key], tt.byPort[m] = f, f
	tt.mu.Unlock()

	// 服务端接受后立刻复位（SetLinger(0)）：复位可能在客户端 connect 返回之前到达，所以“拨号就被复位”与“读到复位”都算通过。
	c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(m)}, Timeout: 3 * time.Second}).Dial("tcp4", net.JoinHostPort("127.0.0.1", itoa(lport)))
	if err == nil {
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Read(make([]byte, 8)); err == nil {
			t.Fatal("拨号失败时应让应用的连接失败（复位或关闭）")
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for tt.dialFailed.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if tt.dialFailed.Load() != 1 {
		t.Fatalf("dialFailed = %d", tt.dialFailed.Load())
	}
}

func itoa(p uint16) string { return strconv.Itoa(int(p)) }

// tcpTermConn：已处理的包不再发往内层，回注包经返回值带回；未处理的透传。
func TestTCPTermConnRouting(t *testing.T) {
	g := newGateConn()
	for range 4 {
		g.gate <- struct{}{}
	}
	tt := newTestTerm()
	c := &tcpTermConn{IPPacketConn: g, t: tt}
	inj, err := c.WritePacket(mkTermTCP(appIP, 50000, webIP, 443, termSY, 1, 0, nil))
	if err != nil || len(inj) == 0 || g.count() != 0 {
		t.Fatalf("被终结的 TCP 包应经返回值回注、不进内层: inj=%d inner=%d err=%v", len(inj), g.count(), err)
	}
	if _, err := c.WritePacket(mkUDPFlow(1, 1000, 3074, 100, 'u')); err != nil || g.count() != 1 {
		t.Fatalf("UDP 应透传到内层: inner=%d err=%v", g.count(), err)
	}
	g.Close()
}

// 数据泵集成：被终结的上行包经返回值回注到 TUN（不发往远端）；内核的回包（目的是私网里的虚拟对端）
// 要在“私网目的地一律丢弃”的上行过滤之前被拦截并改写回应用。
func TestPumpTerminatesTCPAndInterceptsKernelReplies(t *testing.T) {
	dev := newMockIPv6TunDevice()
	inner := newMockIPv6PacketConn()
	tt := newTestTerm()
	pump := NewIPDataPump(context.Background(), dev, &tcpTermConn{IPPacketConn: inner, t: tt}, nil, nil)
	pump.Start()
	defer func() { _ = pump.Close() }()

	dev.inCh <- mkTermTCP(appIP, 50000, webIP, 443, termSY, 100, 0, nil)
	var up []byte
	select {
	case up = <-dev.outCh:
	case <-time.After(2 * time.Second):
		t.Fatal("被终结的 SYN 应被改写后回注到 TUN")
	}
	if [4]byte(up[16:20]) != tt.tunIP || binary.BigEndian.Uint16(up[22:24]) != tt.lport || !checksumsOK(up) {
		t.Fatalf("回注的包应发往本机监听口且校验和有效: %v", up[:24])
	}
	select {
	case got := <-inner.outCh:
		t.Fatalf("被终结的包不应发往远端: %x", got[:28])
	case <-time.After(100 * time.Millisecond):
	}

	m := binary.BigEndian.Uint16(up[20:22])
	dev.inCh <- mkTermTCP(tt.tunIP, tt.lport, tt.peerIP, m, 0x12, 5000, 101, nil) // 内核的 SYN-ACK，目的地址是私网虚拟对端
	select {
	case down := <-dev.outCh:
		if [4]byte(down[12:16]) != webIP || binary.BigEndian.Uint16(down[20:22]) != 443 || [4]byte(down[16:20]) != appIP || !checksumsOK(down) {
			t.Fatalf("回包应被改写成来自原目的地: %v", down[:24])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("内核的回包被上行过滤丢弃了（应在过滤之前被拦截）")
	}
}

// ---- 复审后的加固 ----

// 自检地址（另一个候选对端）按普通流终结；其他隧道地址池内的地址仍不终结。
func TestTermProbeAddressIsTerminated(t *testing.T) {
	tt := newTestTerm()
	tt.probeIP = [4]byte{10, 88, 255, 253}
	if out, ok := tt.Handle(mkTermTCP(appIP, 50000, tt.probeIP, 9, termSY, 1, 0, nil)); !ok || out == nil || [4]byte(out[16:20]) != tt.tunIP {
		t.Fatal("发往自检地址的 SYN 应被终结（改写给监听口）")
	}
	if _, ok := tt.Handle(mkTermTCP(appIP, 50001, [4]byte{10, 88, 0, 1}, 53, termSY, 1, 0, nil)); ok {
		t.Fatal("其他隧道地址池内的地址不应终结")
	}
}

// 流表满：新连接被拒绝（回 RST），而不是放行去走 D 后在中途被复位。
func TestTermFullTableRejectsNewConnection(t *testing.T) {
	tt := newTestTerm()
	for i := 0; i < termFlowMax; i++ {
		var k termKey
		binary.BigEndian.PutUint32(k.src[:], uint32(i))
		tt.flows[k] = &termFlow{key: k}
	}
	out, ok := tt.Handle(mkTermTCP(appIP, 50000, webIP, 443, termSY, 77, 0, nil))
	if !ok || out == nil || out[33]&0x04 == 0 || !checksumsOK(out) {
		t.Fatalf("流表满时 SYN 应得到 RST: ok=%v", ok)
	}
	if tt.flowFull.Load() != 1 {
		t.Fatalf("flowFull = %d", tt.flowFull.Load())
	}
}

// 没有这条流的 RST 直接丢弃，不回 RST（RFC 9293 §3.10.7.1）。
func TestTermIncomingRSTWithoutFlowIsDropped(t *testing.T) {
	tt := newTestTerm()
	if out, ok := tt.Handle(mkTermTCP(appIP, 50000, webIP, 443, 0x04, 5, 0, nil)); !ok || out != nil {
		t.Fatalf("无流的 RST 应被丢弃（处理且无输出）: ok=%v out=%v", ok, out != nil)
	}
	if tt.rstSent.Load() != 0 {
		t.Fatal("不应回 RST")
	}
}

// 换地址后新监听口开不出来：旧状态必须整体停止，不能继续把包改写给已经失效的旧地址。
func TestTermStartFailureStopsOldState(t *testing.T) {
	tt := newTCPTerm(context.Background(), nil, func() time.Duration { return time.Second })
	if err := tt.Start(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	defer tt.Shutdown()
	if !tt.Ready() {
		t.Fatal("第一次 Start 后应就绪")
	}
	if err := tt.Start(netip.MustParseAddr("192.0.2.77")); err == nil { // 本机没有这个地址
		t.Skip("本机竟然能绑定 192.0.2.77，无法构造失败场景")
	}
	if tt.Ready() {
		t.Fatal("新监听口失败后应整体停止（Ready=false），TCP 回到走 D")
	}
}

// 自检：失败就整体停止；通过则保持。
func TestTermVerify(t *testing.T) {
	tt := newTestTerm()
	tt.probe = func(time.Duration) error { return nil }
	if !tt.Verify(time.Second) || !tt.Ready() {
		t.Fatal("自检通过应保持终结")
	}
	// 偶发超时（前两次失败、第三次成功）：不应关闭终结
	calls := 0
	tt.probe = func(time.Duration) error {
		calls++
		if calls < 3 {
			return errors.New("transient timeout")
		}
		return nil
	}
	if !tt.Verify(time.Second) || !tt.Ready() || calls != 3 {
		t.Fatalf("前两次偶发失败、第三次通过应保持终结: calls=%d ready=%v", calls, tt.Ready())
	}
	// 每次都失败（防火墙悄悄丢包）：返回 false 并停止终结
	calls = 0
	tt.probe = func(time.Duration) error { calls++; return errors.New("syn dropped by firewall") }
	if tt.Verify(time.Second) || tt.Ready() || calls != termVerifyAttempts {
		t.Fatalf("自检一直失败应返回 false 并停止终结: calls=%d", calls)
	}
	if tt.Verify(time.Second) {
		t.Fatal("已停止后不应再通过")
	}
}

// 自检连接被内核接受并立即关闭，不去拨远端。
func TestTermServeProbeDoesNotDial(t *testing.T) {
	dialed := false
	tt := newTCPTerm(context.Background(), func(context.Context, string) (net.Conn, error) {
		dialed = true
		return nil, errors.New("must not dial")
	}, func() time.Duration { return time.Second })
	if err := tt.Start(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	defer tt.Shutdown()
	tt.mu.Lock()
	tt.peerIP = [4]byte{127, 0, 0, 1}
	tt.probeIP = [4]byte{10, 88, 255, 253}
	lport := tt.lport
	tt.mu.Unlock()
	l0, _ := net.Listen("tcp4", "127.0.0.1:0")
	m := uint16(l0.Addr().(*net.TCPAddr).Port)
	l0.Close()
	key := termKey{appIP, 50000, tt.probeIP, 9}
	f := &termFlow{key: key, mapped: m, last: time.Now()}
	tt.mu.Lock()
	tt.flows[key], tt.byPort[m] = f, f
	tt.mu.Unlock()
	c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(m)}, Timeout: 3 * time.Second}).Dial("tcp4", net.JoinHostPort("127.0.0.1", itoa(lport)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("自检连接应被服务端立即关闭")
	}
	if dialed {
		t.Fatal("自检连接不应拨远端")
	}
}

// Shutdown 让清扫协程退出（不留协程直到进程结束）。
func TestTermShutdownStopsSweeper(t *testing.T) {
	tt := newTCPTerm(context.Background(), nil, func() time.Duration { return time.Second })
	if err := tt.Start(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	done := tt.sweepDone
	tt.Shutdown()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown 之后清扫协程应退出")
	}
}

// 映射端口随机分配（端口不可预测），且仍不重复。
func TestTermMappedPortsAreRandom(t *testing.T) {
	tt := newTestTerm()
	sequential := 0
	var prev uint16
	for i := 0; i < 40; i++ {
		out, _ := tt.Handle(mkTermTCP(appIP, uint16(30000+i), webIP, 443, termSY, 1, 0, nil))
		m := binary.BigEndian.Uint16(out[20:22])
		if i > 0 && m == prev+1 {
			sequential++
		}
		prev = m
	}
	if sequential > 5 {
		t.Fatalf("映射端口看起来是顺序分配的（%d/39 连续）", sequential)
	}
}

// 自检连接的上行（目的是私网里的自检地址）同样要在上行过滤之前被接手，否则自检永远超时。
func TestPumpInterceptsProbeUplinkBeforePrivateFilter(t *testing.T) {
	dev := newMockIPv6TunDevice()
	inner := newMockIPv6PacketConn()
	tt := newTestTerm()
	tt.probeIP = [4]byte{10, 88, 255, 253}
	pump := NewIPDataPump(context.Background(), dev, &tcpTermConn{IPPacketConn: inner, t: tt}, nil, nil)
	pump.Start()
	defer func() { _ = pump.Close() }()

	dev.inCh <- mkTermTCP(appIP, 50000, tt.probeIP, 9, termSY, 1, 0, nil)
	select {
	case up := <-dev.outCh:
		if [4]byte(up[16:20]) != tt.tunIP || binary.BigEndian.Uint16(up[22:24]) != tt.lport || !checksumsOK(up) {
			t.Fatalf("自检 SYN 应被改写给监听口: %v", up[:24])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("发往自检地址的包被上行过滤丢弃了（应在过滤之前被接手）")
	}
}

// ---- 诊断统计、SYN 补发、端口隔离（真机“新连接慢”的排查与缓解）----

func TestTermStatsCountSynRetransAndSynAckLatency(t *testing.T) {
	tt := newTestTerm()
	cur := time.Unix(1_000_000, 0)
	tt.now = func() time.Time { return cur }
	out, _ := tt.Handle(mkTermTCP(appIP, 50000, webIP, 443, termSY, 100, 0, nil))
	m := binary.BigEndian.Uint16(out[20:22])
	cur = cur.Add(1 * time.Second) // 应用 1 秒后重传 SYN：说明第一个没有得到回应
	tt.Handle(mkTermTCP(appIP, 50000, webIP, 443, termSY, 100, 0, nil))
	cur = cur.Add(40 * time.Millisecond)
	tt.Handle(mkTermTCP(tt.tunIP, tt.lport, tt.peerIP, m, 0x12, 5000, 101, nil)) // 内核的 SYN-ACK
	tt.Handle(mkTermTCP(tt.tunIP, tt.lport, tt.peerIP, m, 0x12, 5000, 101, nil)) // 重复的 SYN-ACK 不重复计时

	line := tt.stats.line(3)
	for _, want := range []string{"新连接 1", "SYN 重传 1", "1040/1040ms", "活跃 3"} {
		if !strings.Contains(line, want) {
			t.Errorf("统计行缺少 %q:\n%s", want, line)
		}
	}
	if again := tt.stats.line(0); again != "" {
		t.Errorf("输出后窗口应清零，没有活动时不输出，得到 %q", again)
	}
}

func TestReasonOf(t *testing.T) {
	cases := []struct {
		err      error
		want     string
		rejected bool
	}{
		{&EdgeRejectError{Status: 502, Code: "connection_refused"}, "502 connection_refused", true},
		{&EdgeRejectError{Status: 503}, "503", true},
		{fmt.Errorf("wrapped: %w", &EdgeRejectError{Status: 403, Code: "destination_ip_prohibited"}), "403 destination_ip_prohibited", true},
		{context.DeadlineExceeded, "timeout", false},
		{errors.New("open h3 request stream: session is draining"), "open h3 request stream", false},
	}
	for _, c := range cases {
		got, rej := reasonOf(c.err)
		if got != c.want || rej != c.rejected {
			t.Errorf("%v: got (%q,%v) want (%q,%v)", c.err, got, rej, c.want, c.rejected)
		}
	}
}

// 抢先发送的连接被节点拒绝：对应用只是“连接被关闭”，必须在统计里留下原因（以前完全静默）。
func TestTermServeCountsRemoteRejectionOnRead(t *testing.T) {
	rej := &EdgeRejectError{Status: 503, Code: "connection_limit_exceeded"}
	tt := newTCPTerm(context.Background(), func(context.Context, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { _ = a.Close() }()
		return &failReadConn{Conn: b, err: rej}, nil
	}, func() time.Duration { return time.Second })
	if err := tt.Start(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	defer tt.Shutdown()
	tt.mu.Lock()
	tt.peerIP = [4]byte{127, 0, 0, 1}
	lport := tt.lport
	tt.mu.Unlock()
	l0, _ := net.Listen("tcp4", "127.0.0.1:0")
	m := uint16(l0.Addr().(*net.TCPAddr).Port)
	l0.Close()
	key := termKey{appIP, 50000, webIP, 443}
	f := &termFlow{key: key, mapped: m, last: time.Now()}
	tt.mu.Lock()
	tt.flows[key], tt.byPort[m] = f, f
	tt.mu.Unlock()
	c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(m)}, Timeout: 3 * time.Second}).Dial("tcp4", net.JoinHostPort("127.0.0.1", itoa(lport)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.stats.mu.Lock()
		n := tt.stats.rejects["503 connection_limit_exceeded"]
		nr := tt.stats.noResponse
		tt.stats.mu.Unlock()
		if n == 1 && nr == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("应记录一次节点拒绝与一次无响应结束: %+v", tt.stats.rejects)
}

// failReadConn 的 Read 一直返回给定错误（模拟抢先发送后才发现节点拒绝）。
type failReadConn struct {
	net.Conn
	err error
}

func (c *failReadConn) Read([]byte) (int, error) { return 0, c.err }

func TestTermSynReinjectedWhenNoSynAck(t *testing.T) {
	prev1, prev2 := termReinjectFirst, termReinjectSecond
	termReinjectFirst, termReinjectSecond = 30*time.Millisecond, 30*time.Millisecond
	defer func() { termReinjectFirst, termReinjectSecond = prev1, prev2 }()

	tt := newTestTerm()
	var mu sync.Mutex
	var got [][]byte
	tt.SetInjector(func(b []byte) { mu.Lock(); got = append(got, b); mu.Unlock() })
	first, _ := tt.Handle(mkTermTCP(appIP, 50000, webIP, 443, termSY, 100, 0, nil))
	time.Sleep(300 * time.Millisecond) // 一直没有 SYN-ACK：补发最多 termReinjectMax 次
	mu.Lock()
	n := len(got)
	mu.Unlock()
	if n != termReinjectMax {
		t.Fatalf("没有 SYN-ACK 时应补发 %d 次，得到 %d", termReinjectMax, n)
	}
	for _, b := range got {
		if !checksumsOK(b) || string(b) != string(first) {
			t.Fatal("补发的应是同一个改写后的 SYN（校验和有效）")
		}
	}
	if tt.stats.line(0) == "" {
		t.Fatal("补发应计入统计")
	}

	// 有 SYN-ACK 之后不再补发
	got = nil
	out, _ := tt.Handle(mkTermTCP(appIP, 50001, webIP, 443, termSY, 1, 0, nil))
	m := binary.BigEndian.Uint16(out[20:22])
	tt.Handle(mkTermTCP(tt.tunIP, tt.lport, tt.peerIP, m, 0x12, 5000, 2, nil))
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	n = len(got)
	mu.Unlock()
	if n != 0 {
		t.Fatalf("已有 SYN-ACK 不应补发，得到 %d", n)
	}
}

// 已结束的连接的映射端口在隔离期内不能被新连接复用（Windows 的 TIME_WAIT 里新 SYN 会被忽略，卡 1~3 秒）。
func TestTermClosedPortNotReusedDuringQuarantine(t *testing.T) {
	tt := newTestTerm()
	out, _ := tt.Handle(mkTermTCP(appIP, 40000, webIP, 443, termSY, 1, 0, nil))
	m := binary.BigEndian.Uint16(out[20:22])
	tt.markClosed(tt.flows[termKey{appIP, 40000, webIP, 443}])
	for i := 0; i < 5000; i++ {
		o, _ := tt.Handle(mkTermTCP(appIP, uint16(10000+i), webIP, 443, termSY, 1, 0, nil))
		if binary.BigEndian.Uint16(o[20:22]) == m {
			t.Fatalf("第 %d 个新连接复用了隔离期内的映射端口 %d", i, m)
		}
	}
	// 隔离期过后才回收
	tt.now = func() time.Time { return time.Now().Add(termClosedLinger + time.Second) }
	tt.sweep()
	if _, used := tt.byPort[m]; used {
		t.Fatal("隔离期过后映射端口应被回收")
	}
}

// 流表满时，先回收已结束的流，而不是拒绝新连接。
func TestTermFullTableReclaimsClosedFlows(t *testing.T) {
	tt := newTestTerm()
	old := time.Now().Add(-2 * time.Minute)
	for i := 0; i < termFlowMax; i++ {
		var k termKey
		binary.BigEndian.PutUint32(k.src[:], uint32(i))
		tt.flows[k] = &termFlow{key: k, closedAt: old}
	}
	out, ok := tt.Handle(mkTermTCP(appIP, 50000, webIP, 443, termSY, 1, 0, nil))
	if !ok || out == nil || out[33]&0x04 != 0 {
		t.Fatalf("表里都是已结束的流时，新连接应被接受（先回收）: ok=%v flags=%#x", ok, out[33])
	}
	if len(tt.flows) >= termFlowMax {
		t.Fatalf("应已回收已结束的流，现有 %d", len(tt.flows))
	}
}

// ---- 复审后的加固（2.0.1）----

// deadlineConn 记录 SetDeadline，且不实现 CloseWrite。
type deadlineConn struct {
	net.Conn
	mu sync.Mutex
	dl time.Time
}

func (d *deadlineConn) SetDeadline(t time.Time) error {
	d.mu.Lock()
	d.dl = t
	d.mu.Unlock()
	return nil
}

// 内层连接不支持半关闭时，保持 relayTraffic 原有的 30 秒兜底（statConn 与 trackedConn 都不能把它吞掉）。
func TestCloseWriteFallsBackToDeadlineWhenInnerHasNone(t *testing.T) {
	for name, mk := range map[string]func(net.Conn) interface{ CloseWrite() error }{
		"statConn":    func(c net.Conn) interface{ CloseWrite() error } { return &statConn{Conn: c} },
		"trackedConn": func(c net.Conn) interface{ CloseWrite() error } { return &trackedConn{Conn: c, onClose: func() {}} },
	} {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		dc := &deadlineConn{Conn: a}
		before := time.Now()
		if err := mk(dc).CloseWrite(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		dc.mu.Lock()
		got := dc.dl
		dc.mu.Unlock()
		if got.Before(before.Add(25*time.Second)) || got.After(before.Add(35*time.Second)) {
			t.Fatalf("%s：内层没有 CloseWrite 时应设约 30 秒的 deadline，得到 %v", name, got.Sub(before))
		}
	}
}

// 内层支持半关闭（CONNECT-TCP 的 FINAL_DATA）时应真正透传。
type cwConn struct {
	net.Conn
	called atomic.Bool
}

func (c *cwConn) CloseWrite() error { c.called.Store(true); return nil }

func TestCloseWritePassesThroughToInner(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	cw := &cwConn{Conn: a}
	if err := (&trackedConn{Conn: &statConn{Conn: cw}, onClose: func() {}}).CloseWrite(); err != nil || !cw.called.Load() {
		t.Fatalf("半关闭应一路透传到内层: err=%v called=%v", err, cw.called.Load())
	}
}

// 表满且无法回收时，每个新 SYN 不应都去遍历 6 万项：至多每秒一次。
func TestTermFullTableReclaimIsRateLimited(t *testing.T) {
	tt := newTestTerm()
	cur := time.Unix(2_000_000, 0)
	tt.now = func() time.Time { return cur }
	for i := 0; i < termFlowMax; i++ {
		var k termKey
		binary.BigEndian.PutUint32(k.src[:], uint32(i))
		tt.flows[k] = &termFlow{key: k, last: cur} // 都是活跃流：回收不掉
	}
	tt.Handle(mkTermTCP(appIP, 50000, webIP, 443, termSY, 1, 0, nil))
	first := tt.lastReclaim
	if first.IsZero() {
		t.Fatal("表满时应尝试回收一次")
	}
	cur = cur.Add(300 * time.Millisecond)
	tt.Handle(mkTermTCP(appIP, 50001, webIP, 443, termSY, 1, 0, nil))
	if !tt.lastReclaim.Equal(first) {
		t.Fatal("1 秒内不应再次遍历回收")
	}
	cur = cur.Add(time.Second)
	tt.Handle(mkTermTCP(appIP, 50002, webIP, 443, termSY, 1, 0, nil))
	if tt.lastReclaim.Equal(first) {
		t.Fatal("超过 1 秒后应允许再次回收")
	}
}

// 我们自己取消（runCtx）造成的读错误、读超时，不是远端故障，不能记进“其他拨号错误”。
func TestFinishFlowIgnoresCancelAndTimeoutReadErrors(t *testing.T) {
	for name, e := range map[string]error{"canceled": context.Canceled, "deadline": context.DeadlineExceeded, "eof": io.EOF} {
		tt := newTestTerm()
		sc := &statConn{}
		sc.rdErr.Store(&e)
		tt.finishFlow(&termFlow{}, sc, "x:1", 0, time.Now())
		tt.stats.mu.Lock()
		bad := len(tt.stats.dialErr) + len(tt.stats.rejects)
		tt.stats.mu.Unlock()
		if bad != 0 {
			t.Errorf("%s 不应记为拨号错误或拒绝", name)
		}
	}
	tt := newTestTerm()
	sc := &statConn{}
	var e error = &EdgeRejectError{Status: 502, Code: "connection_refused"}
	sc.rdErr.Store(&e)
	tt.finishFlow(&termFlow{}, sc, "x:1", 0, time.Now())
	if tt.stats.rejects["502 connection_refused"] != 1 {
		t.Fatal("节点拒绝应被记录")
	}
}
