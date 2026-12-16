// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TUN 内用操作系统内核栈终结 TCP（ADR-0029）。
//
// 问题：应用自己的 TCP 若跨越整段长往返、有随机丢包的链路，吞吐被它的拥塞控制压死（与带宽无关）。
// 做法：数据泵从 TUN 读到应用发出的 IPv4 TCP 包后，改写成“发往本机监听口”的包并回注给 TUN（交给内核）；
// 内核在 TUN 地址上的本地监听口完成握手与收发；内核的回包同样经 TUN 出来，改写回“来自原目的地”的包注回给应用。
// 被接受的每个连接转成一条 H3 CONNECT 流（RFC 9114 §4.4）。全程只做地址、端口与校验和的改写，
// 不实现 TCP（不是用户态协议栈，ADR-0012），外层始终是 HTTP/3（不降级，PROJECT_RULES.md:74）。
//
// 地址约定：应用的包是 app(A:ap) → 目的(D:dp)。上行改写为 peer(P:m) → tun(T:lport)，m 是为该流分配的映射端口；
// 内核对 P:m 的回包 tun(T:lport) → peer(P:m) 经 TUN 出来，按 m 找到流，改写回 D:dp → A:ap。
// 监听口只绑在 TUN 自己的地址上（不写系统代理、防火墙、注册表）。

const (
	// 以下数值是估算，待实测校正。
	termFlowMax        = 60000             // 流表上限（也受映射端口数限制）
	termPendingTTL     = 60 * time.Second  // SYN 之后一直没被 accept 的流
	termClosedLinger   = 240 * time.Second // 连接结束后保留：吸收收尾的 ACK/FIN，并让映射端口在内核 TIME_WAIT（Windows 默认至少 120 秒）期间不被复用——复用会让新 SYN 被内核忽略，卡 1~3 秒
	termSweepEvery     = 10 * time.Second
	termMinPort        = 1024
	termVerifyAttempts = 3 // 自检最多尝试次数
)

type termKey struct {
	src   [4]byte
	sport uint16
	dst   [4]byte
	dport uint16
}

type termFlow struct {
	key        termKey
	mapped     uint16
	last       time.Time
	accepted   bool
	closedAt   time.Time // 非零：连接已结束，到期后删除
	injectedAt time.Time // 第一个 SYN 回注给内核的时间
	synAckSeen bool      // 已看到内核的 SYN-ACK
	reinjects  int       // 已补发 SYN 的次数
	synPkt     []byte    // 回注给内核的 SYN（补发用）
}

type tcpTerm struct {
	// dial 为每个被接受的连接拨出远端流（生产为 Engine.DialTCP）；timeout 返回单次拨号上限；ctx 随引擎。
	dial    func(ctx context.Context, target string) (net.Conn, error)
	timeout func() time.Duration
	ctx     context.Context
	now     func() time.Time

	mu          sync.Mutex
	ready       bool
	tunIP       [4]byte
	peerIP      [4]byte
	lport       uint16
	ln          *net.TCPListener
	flows       map[termKey]*termFlow
	conns       map[*net.TCPConn]struct{} // 正在转发的内核侧连接：Close 时一并关闭，转发协程随之退出
	byPort      map[uint16]*termFlow
	gen         uint64        // 每次 Start 递增：旧监听口的接受协程据此退出
	probeIP     [4]byte       // 自检用的目的地址（另一个候选对端地址，不会是真实主机）
	shutdown    chan struct{} // Shutdown 时关闭：清扫协程随之退出
	shutOnce    sync.Once
	sweepDone   chan struct{}
	probe       func(timeout time.Duration) error // 自检拨号；测试可替换
	injector    func([]byte)                      // 把包异步回注给 TUN（SYN 补发用）；由引擎在数据泵就绪后设置
	stats       termStats
	lastReclaim time.Time       // 上次因表满而遍历回收的时间（限频）
	runCtx      context.Context // 本次 Start 的上下文：Close 取消它，正在转发的连接（含远端流）随之关闭
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	sweeper     sync.Once

	accepted   atomic.Uint64
	dialFailed atomic.Uint64
	rstSent    atomic.Uint64
	flowFull   atomic.Uint64
}

func newTCPTerm(ctx context.Context, dial func(context.Context, string) (net.Conn, error), timeout func() time.Duration) *tcpTerm {
	return &tcpTerm{
		dial: dial, timeout: timeout, ctx: ctx, now: time.Now,
		flows: make(map[termKey]*termFlow), conns: make(map[*net.TCPConn]struct{}), byPort: make(map[uint16]*termFlow),
		shutdown: make(chan struct{}),
	}
}

// termPeerCandidates 是“虚拟对端”的候选地址：落在隧道地址池里、平时没人用；路由规划把它们作为 /32 挂到 TUN 上。
func termPeerCandidates() []netip.Addr {
	return []netip.Addr{netip.AddrFrom4([4]byte{10, 88, 255, 254}), netip.AddrFrom4([4]byte{10, 88, 255, 253})}
}

// pickPeer 选与 TUN 地址不同的第一个候选作虚拟对端（内核对它的回包会走 TUN），另一个候选用作自检的目的地址。
func pickPeer(tun netip.Addr) (peer, probe netip.Addr) {
	c := termPeerCandidates()
	if c[0] != tun {
		return c[0], c[1]
	}
	return c[1], c[0]
}

// Start 在 tunIP 上开监听口并开始终结 TCP；可重复调用（换地址时先关旧的、清空流表）。
func (t *tcpTerm) Start(tunIP netip.Addr) error {
	tunIP = tunIP.Unmap()
	if !tunIP.Is4() {
		return net.InvalidAddrError("tcp termination needs an IPv4 TUN address")
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: tunIP.AsSlice(), Port: 0})
	if err != nil {
		// 换地址后开不出新监听口：旧监听口与旧地址已经失效，不能继续把包改写给它——整体停止，TCP 回到走 D。
		t.mu.Lock()
		t.closeLocked()
		t.mu.Unlock()
		return err
	}
	t.mu.Lock()
	t.closeLocked()
	t.gen++
	gen := t.gen
	t.runCtx, t.cancel = context.WithCancel(t.ctx)
	t.ln = ln
	t.lport = uint16(ln.Addr().(*net.TCPAddr).Port)
	t.tunIP = tunIP.As4()
	peer, probe := pickPeer(tunIP)
	t.peerIP, t.probeIP = peer.As4(), probe.As4()
	t.ready = true
	t.wg.Add(1)
	t.mu.Unlock()
	go t.acceptLoop(ln, gen)
	t.sweeper.Do(func() { t.sweepDone = make(chan struct{}); go t.sweepLoop() })
	return nil
}

// Verify 用一次真实握手验证整条链路（应用 → TUN → 数据泵改写 → 内核监听口 → 回包 → 数据泵改写 → 应用）：
// 从本机 TUN 地址向自检地址发起连接，必须在 timeout 内完成。失败（例如防火墙悄悄丢掉了回注的 SYN）就整体停止，
// TCP 回到走 D 数据报，并返回 false。须在数据泵已经运行之后调用。
func (t *tcpTerm) Verify(timeout time.Duration) bool {
	t.mu.Lock()
	ok := t.ready
	probe := t.probe
	t.mu.Unlock()
	if !ok {
		return false
	}
	if probe == nil {
		probe = t.dialProbe
	}
	// 最多 3 次：高负载或刚起来的机器上一次超时不应让终结永久关闭；防火墙真的丢包时三次都会失败（总计约 10 秒）。
	var err error
	for i := 0; i < termVerifyAttempts; i++ {
		begin := time.Now()
		if err = probe(timeout); err == nil {
			if i > 0 || time.Since(begin) > 500*time.Millisecond {
				// 本机握手本该是毫秒级：慢或要重试，说明回注的包在本机丢过，是“新连接慢”的直接证据
				log.Printf("[TERM] 自检第 %d 次通过，用时 %dms（本机握手应是毫秒级；偏慢说明回注的 SYN 丢过）", i+1, time.Since(begin).Milliseconds())
			}
			return true
		}
		log.Printf("[TERM] 自检第 %d 次失败，用时 %dms: %v", i+1, time.Since(begin).Milliseconds(), err)
		if i+1 < termVerifyAttempts {
			time.Sleep(500 * time.Millisecond)
		}
	}
	log.Printf("[TERM] 自检失败（%d 次均未通过：%v）：TUN 内终结 TCP 不可用，TCP 回到走 D 数据报", termVerifyAttempts, err)
	t.Close()
	return false
}

// dialProbe 是自检的真实拨号：源地址取 TUN 地址，目的是自检地址的 9 端口（由 Handle 当作普通终结流处理，serve 直接接受并关闭）。
func (t *tcpTerm) dialProbe(timeout time.Duration) error {
	t.mu.Lock()
	tun, probe := netip.AddrFrom4(t.tunIP), netip.AddrFrom4(t.probeIP)
	t.mu.Unlock()
	d := net.Dialer{Timeout: timeout, LocalAddr: &net.TCPAddr{IP: tun.AsSlice()}}
	c, err := d.Dial("tcp4", net.JoinHostPort(probe.String(), "9"))
	if err != nil {
		return err
	}
	return c.Close()
}

// Shutdown 在 TUN 销毁时调用：先 Close，再让清扫协程退出（之后不可再 Start）。
func (t *tcpTerm) Shutdown() {
	t.Close()
	t.shutOnce.Do(func() { close(t.shutdown) })
}

// Close 关闭监听口并清空流表；之后 Handle 一律不处理（包走原路径）。
func (t *tcpTerm) Close() {
	t.mu.Lock()
	t.closeLocked()
	t.mu.Unlock()
	t.wg.Wait()
	logTermStats(t)
}

func (t *tcpTerm) closeLocked() {
	t.ready = false
	if t.cancel != nil {
		t.cancel()
		t.cancel = nil
	}
	if t.ln != nil {
		_ = t.ln.Close()
		t.ln = nil
	}
	clear(t.flows)
	clear(t.byPort)
	for c := range t.conns {
		_ = c.Close()
	}
	clear(t.conns)
}

// Ready 报告是否正在终结 TCP。
func (t *tcpTerm) Ready() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ready
}

func (t *tcpTerm) acceptLoop(ln *net.TCPListener, gen uint64) {
	defer t.wg.Done()
	for {
		c, err := ln.AcceptTCP()
		if err != nil {
			return // 监听口被关（Close / 换地址）
		}
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			t.serve(c, gen)
		}()
	}
}

// serve 处理一个被内核接受的连接：按映射端口找到原目的地，拨远端流并转发。
func (t *tcpTerm) serve(c *net.TCPConn, gen uint64) {
	defer func() {
		_ = c.Close()
		t.mu.Lock()
		delete(t.conns, c)
		t.mu.Unlock()
	}()
	ra, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	t.mu.Lock()
	var f *termFlow
	if t.gen == gen && t.ready {
		if p4 := ra.IP.To4(); p4 != nil && [4]byte(p4) == t.peerIP {
			f = t.byPort[uint16(ra.Port)]
		}
	}
	if f == nil {
		t.mu.Unlock()
		return
	}
	f.accepted = true
	f.last = t.now()
	runCtx := t.runCtx
	t.conns[c] = struct{}{}
	isProbe := f.key.dst == t.probeIP
	target := net.JoinHostPort(netip.AddrFrom4(f.key.dst).String(), strconv.Itoa(int(f.key.dport)))
	t.mu.Unlock()
	if isProbe { // 自检连接：握手能完成就说明链路通，不拨远端
		t.markClosed(f)
		return
	}
	t.accepted.Add(1)

	acceptedAt := time.Now()
	ctx, cancel := context.WithTimeout(runCtx, t.timeout())
	start := time.Now()
	remote, err := t.dial(ctx, target)
	dial := time.Since(start)
	cancel()
	if err != nil {
		t.dialFailed.Add(1)
		label, rejected := reasonOf(err)
		t.stats.with(func(s *termStats) {
			s.finished++
			if rejected {
				bump(&s.rejects, label)
			} else {
				bump(&s.dialErr, label)
			}
		})
		logProxyDialFailed("tun", target, dial, err)
		if rejected {
			logTermReject(label, target, dial)
		}
		_ = c.SetLinger(0) // 对应用回 RST，让它立刻失败而不是干等
		t.markClosed(f)
		return
	}
	sc := &statConn{Conn: remote}
	defer sc.Close()
	relayMetered("tun", target, dial, c, sc, runCtx)
	t.finishFlow(f, sc, target, dial, acceptedAt)
}

// finishFlow 在转发结束后汇总：首字节时延、字节数，以及“节点在抢先发送之后才拒绝”这类只能在读时发现的失败。
func (t *tcpTerm) finishFlow(f *termFlow, sc *statConn, target string, dial time.Duration, acceptedAt time.Time) {
	down := sc.down.Load()
	var errLabel string
	var rejected bool
	if p := sc.rdErr.Load(); p != nil && down == 0 {
		// 正常结束与我们自己取消、读超时不是远端故障；只有节点拒绝或真正的读错误才记
		if e := *p; !errors.Is(e, io.EOF) && !errors.Is(e, context.Canceled) && !errors.Is(e, context.DeadlineExceeded) && !isTimeoutErr(e) {
			errLabel, rejected = reasonOf(e)
		}
	}
	t.stats.with(func(s *termStats) {
		s.finished++
		s.bytesUp += sc.up.Load()
		s.bytesDown += down
		if fr := sc.firstRd.Load(); fr != 0 {
			s.ttfb.add(time.Unix(0, fr).Sub(acceptedAt))
		} else if down == 0 {
			s.noResponse++
		}
		if errLabel != "" {
			if rejected {
				bump(&s.rejects, errLabel)
			} else {
				bump(&s.dialErr, errLabel)
			}
		}
	})
	if rejected {
		logTermReject(errLabel, target, dial)
	}
	t.markClosed(f)
}

func (t *tcpTerm) markClosed(f *termFlow) {
	t.mu.Lock()
	if f.closedAt.IsZero() {
		f.closedAt = t.now()
	}
	t.mu.Unlock()
}

func (t *tcpTerm) sweepLoop() {
	defer close(t.sweepDone)
	tk := time.NewTicker(termSweepEvery)
	defer tk.Stop()
	stat := time.NewTicker(termStatEvery)
	defer stat.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-t.shutdown:
			return
		case <-tk.C:
			t.sweep()
		case <-stat.C:
			t.mu.Lock()
			active := len(t.conns)
			t.mu.Unlock()
			if l := t.stats.line(active); l != "" {
				log.Print(l)
			}
		}
	}
}

// sweep 删除已结束且过了保留期的流、以及一直没被 accept 的流。
func (t *tcpTerm) sweep() {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, f := range t.flows {
		if (!f.closedAt.IsZero() && now.Sub(f.closedAt) > termClosedLinger) || (!f.accepted && f.closedAt.IsZero() && now.Sub(f.last) > termPendingTTL) {
			delete(t.flows, k)
			if t.byPort[f.mapped] == f {
				delete(t.byPort, f.mapped)
			}
		}
	}
}

// reclaimClosedLocked 删除已结束超过 minAge 的流（调用方持锁）。
func (t *tcpTerm) reclaimClosedLocked(now time.Time, minAge time.Duration) {
	for k, f := range t.flows {
		if !f.closedAt.IsZero() && now.Sub(f.closedAt) > minAge {
			delete(t.flows, k)
			if t.byPort[f.mapped] == f {
				delete(t.byPort, f.mapped)
			}
		}
	}
}

// allocPortLocked 分配一个未被占用、不等于监听端口的映射端口（随机起点再线性探测，端口不可预测）；用尽返回 0。
func (t *tcpTerm) allocPortLocked() uint16 {
	const span = 65536 - termMinPort
	start := rand.N(span)
	for i := 0; i < span; i++ {
		p := uint16(termMinPort + (start+i)%span)
		if p == t.lport {
			continue
		}
		if _, used := t.byPort[p]; !used {
			return p
		}
	}
	return 0
}

// Handle 处理数据泵从 TUN 读到的一个包。返回 (要回注给 TUN 的包, 是否已处理)：
// 已处理表示这个包不再发往远端（改写后的包交给内核/应用，或被丢弃）；未处理的包走原路径。
func (t *tcpTerm) Handle(pkt []byte) ([]byte, bool) {
	ihl := ipv4Header(pkt)
	if ihl == 0 || pkt[9] != 6 {
		return nil, false
	}
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if total < ihl+20 || binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 { // 过短或分片
		return nil, false
	}
	tcp := pkt[ihl:total]
	src, dst := [4]byte(pkt[12:16]), [4]byte(pkt[16:20])
	sport, dport := binary.BigEndian.Uint16(tcp[0:2]), binary.BigEndian.Uint16(tcp[2:4])
	flags := tcp[13]

	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.ready {
		return nil, false
	}
	now := t.now()

	// 下行：内核对虚拟对端的回包 → 改写回“来自原目的地”交给应用。
	if dst == t.peerIP {
		return t.downLocked(pkt[:total], ihl, src, sport, dport, now)
	}

	// 上行：目的在隧道地址池内（网关、DNS 等）或就是 TUN 自己：不终结。
	if (tunPool.Contains(netip.AddrFrom4(dst)) && dst != t.probeIP) || dst == t.tunIP {
		return nil, false
	}
	key := termKey{src: src, sport: sport, dst: dst, dport: dport}
	f := t.flows[key]
	syn := flags&0x02 != 0 && flags&0x10 == 0
	if f != nil && syn && (!f.closedAt.IsZero() || f.accepted) {
		// 源端口复用（新连接沿用了旧四元组）：旧流已结束或在收尾，重新开始
		if !f.closedAt.IsZero() {
			delete(t.flows, key)
			if t.byPort[f.mapped] == f {
				delete(t.byPort, f.mapped)
			}
			f = nil
		}
	}
	if f == nil {
		if flags&0x04 != 0 { // 没有这条流的 RST：按 RFC 9293 §3.10.7.1 直接丢弃，不回 RST
			return nil, true
		}
		if !syn {
			// 没有这条流的中途包（重连、过期、被淘汰）：回 RST，让应用立刻重连
			t.rstSent.Add(1)
			return buildTCPRST(pkt[:total], ihl), true
		}
		if len(t.flows) >= termFlowMax && now.Sub(t.lastReclaim) >= time.Second { // 至多每秒遍历一次（持锁遍历 6 万项，洪泛时不能每个 SYN 都做）
			t.lastReclaim = now
			t.reclaimClosedLocked(now, 30*time.Second) // 满了：先回收已结束超过 30 秒的流（隔离期缩短，换取不拒绝新连接）
		}
		m := uint16(0)
		if len(t.flows) < termFlowMax {
			m = t.allocPortLocked()
		}
		if m == 0 {
			// 流表满或映射端口用尽：拒绝这个新连接（回 RST，应用立刻失败）。不能放行去走 D：
			// 这条连接后续的非 SYN 包找不到流，同样会被复位。
			t.flowFull.Add(1)
			t.rstSent.Add(1)
			return buildTCPRST(pkt[:total], ihl), true
		}
		f = &termFlow{key: key, mapped: m, injectedAt: now}
		t.flows[key] = f
		t.byPort[m] = f
		t.stats.with(func(s *termStats) { s.synNew++ })
		f.last = now
		out := rewriteIPv4TCP(pkt[:total], ihl, t.peerIP, f.mapped, t.tunIP, t.lport)
		f.synPkt = append([]byte(nil), out...)
		t.scheduleReinjectLocked(f, termReinjectFirst)
		return out, true
	}
	if syn && !f.accepted && !f.synAckSeen {
		t.stats.with(func(s *termStats) { s.synRetrans++ }) // 应用在重传 SYN：说明第一个 SYN 没有得到回应
	}
	f.last = now
	return rewriteIPv4TCP(pkt[:total], ihl, t.peerIP, f.mapped, t.tunIP, t.lport), true
}

// downLocked 处理内核对虚拟对端的回包（调用方持锁）：改写回“来自原目的地”交给应用；不是内核回包返回 (nil,false)。
func (t *tcpTerm) downLocked(pkt []byte, ihl int, src [4]byte, sport, dport uint16, now time.Time) ([]byte, bool) {
	if src != t.tunIP || sport != t.lport {
		return nil, false
	}
	f := t.byPort[dport]
	if f == nil {
		return nil, true // 流已删除：内核的迟到回包，丢弃
	}
	f.last = now
	if !f.synAckSeen && pkt[ihl+13]&0x12 == 0x12 { // 内核的 SYN-ACK
		f.synAckSeen = true
		if !f.injectedAt.IsZero() {
			d := now.Sub(f.injectedAt)
			t.stats.with(func(s *termStats) { s.synAck.add(d) })
		}
	}
	return rewriteIPv4TCP(pkt, ihl, f.key.dst, f.key.dport, f.key.src, f.key.sport), true
}

// scheduleReinjectLocked 在 d 之后检查：内核还没回 SYN-ACK 就把回注过的 SYN 再注一次（调用方持锁）。
func (t *tcpTerm) scheduleReinjectLocked(f *termFlow, d time.Duration) {
	if f.reinjects >= termReinjectMax {
		return
	}
	gen := t.gen
	time.AfterFunc(d, func() { t.reinject(f, gen) })
}

func (t *tcpTerm) reinject(f *termFlow, gen uint64) {
	t.mu.Lock()
	inj := t.injector
	if !t.ready || t.gen != gen || inj == nil || f.synAckSeen || f.accepted || !f.closedAt.IsZero() || t.byPort[f.mapped] != f || len(f.synPkt) == 0 {
		t.mu.Unlock()
		return
	}
	f.reinjects++
	pkt := append([]byte(nil), f.synPkt...)
	if f.reinjects < termReinjectMax {
		t.scheduleReinjectLocked(f, termReinjectSecond)
	}
	t.mu.Unlock()
	t.stats.with(func(s *termStats) { s.reinjected++ })
	inj(pkt)
}

// SetInjector 设置异步回注函数（引擎在数据泵就绪后调用）。
func (t *tcpTerm) SetInjector(f func([]byte)) {
	t.mu.Lock()
	t.injector = f
	t.mu.Unlock()
}

// HandleEarly 处理两类要在数据泵的上行过滤（私网目的地一律丢弃等）之前就接手的包：
// ①内核对虚拟对端的回包；②发往自检地址的包（自检连接的上行）。它们的目的地址都在隧道地址池（私网）里，
// 不会也不应走上行过滤。其他包返回 (nil,false)，由泵按原流程处理。
func (t *tcpTerm) HandleEarly(pkt []byte) ([]byte, bool) {
	ihl := ipv4Header(pkt)
	if ihl == 0 || pkt[9] != 6 {
		return nil, false
	}
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if total < ihl+20 || binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
		return nil, false
	}
	t.mu.Lock()
	ready, peer, probe := t.ready, t.peerIP, t.probeIP
	if !ready {
		t.mu.Unlock()
		return nil, false
	}
	dst := [4]byte(pkt[16:20])
	switch dst {
	case peer:
		defer t.mu.Unlock()
		tcp := pkt[ihl:total]
		return t.downLocked(pkt[:total], ihl, [4]byte(pkt[12:16]), binary.BigEndian.Uint16(tcp[0:2]), binary.BigEndian.Uint16(tcp[2:4]), t.now())
	case probe:
		t.mu.Unlock()
		return t.Handle(pkt) // 自检连接的上行：与普通终结流同一条路径
	}
	t.mu.Unlock()
	return nil, false
}

// tcpTermConn 把 tcpTerm 接到数据泵的连接上：TCP 包先交给 tcpTerm，处理了的就不再发往远端。
// 被改写的包经 WritePacket 的返回值回注给 TUN（数据泵本来就把返回的包写回网卡）。
type tcpTermConn struct {
	IPPacketConn
	t *tcpTerm
}

// InterceptEarly 让数据泵在上行过滤之前先处理内核的回包与自检连接的上行（见 tunnel_pump.go 的 earlyInterceptor）。
func (c *tcpTermConn) InterceptEarly(pkt []byte) ([]byte, bool) { return c.t.HandleEarly(pkt) }

func (c *tcpTermConn) WritePacket(b []byte) ([]byte, error) {
	if inj, ok := c.t.Handle(b); ok {
		return inj, nil
	}
	return c.IPPacketConn.WritePacket(b)
}

// ---- 包改写 ----

// rewriteIPv4TCP 返回 pkt 的副本，源/目的地址与端口换成给定值，并重算 IP 头与 TCP 校验和。pkt 须已校验（ihl、总长度）。
func rewriteIPv4TCP(pkt []byte, ihl int, src [4]byte, sport uint16, dst [4]byte, dport uint16) []byte {
	out := append([]byte(nil), pkt...)
	copy(out[12:16], src[:])
	copy(out[16:20], dst[:])
	binary.BigEndian.PutUint16(out[ihl:ihl+2], sport)
	binary.BigEndian.PutUint16(out[ihl+2:ihl+4], dport)
	fixIPv4TCPChecksums(out, ihl)
	return out
}

// fixIPv4TCPChecksums 重算 IP 头校验和与 TCP 校验和（含伪首部）。
func fixIPv4TCPChecksums(p []byte, ihl int) {
	total := int(binary.BigEndian.Uint16(p[2:4]))
	p[10], p[11] = 0, 0
	binary.BigEndian.PutUint16(p[10:12], ^csumFold(csumAdd(0, p[:ihl])))
	tcp := p[ihl:total]
	tcp[16], tcp[17] = 0, 0
	var ph [12]byte
	copy(ph[0:4], p[12:16])
	copy(ph[4:8], p[16:20])
	ph[9] = 6
	binary.BigEndian.PutUint16(ph[10:12], uint16(len(tcp)))
	sum := csumAdd(csumAdd(0, ph[:]), tcp)
	binary.BigEndian.PutUint16(tcp[16:18], ^csumFold(sum))
}

// csumAdd 把 b 按 16 位大端字累加进 sum（奇数长度补零）。
func csumAdd(sum uint32, b []byte) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func csumFold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}

// buildTCPRST 针对 pkt（一个应用发出的 TCP 包）造一个回给应用的 RST（RFC 9293 §3.10.7.1 的“无此连接”处理）。
func buildTCPRST(pkt []byte, ihl int) []byte {
	tcp := pkt[ihl:]
	seq := binary.BigEndian.Uint32(tcp[4:8])
	ack := binary.BigEndian.Uint32(tcp[8:12])
	flags := tcp[13]
	dataOff := int(tcp[12]>>4) * 4
	payload := uint32(0)
	if total := int(binary.BigEndian.Uint16(pkt[2:4])); total >= ihl+dataOff {
		payload = uint32(total - ihl - dataOff)
	}
	out := make([]byte, 40)
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], 40)
	out[8] = 64
	out[9] = 6
	copy(out[12:16], pkt[16:20]) // 源：原目的地
	copy(out[16:20], pkt[12:16])
	binary.BigEndian.PutUint16(out[20:22], binary.BigEndian.Uint16(tcp[2:4]))
	binary.BigEndian.PutUint16(out[22:24], binary.BigEndian.Uint16(tcp[0:2]))
	out[32] = 5 << 4
	if flags&0x10 != 0 { // 对方带 ACK：RST 的序号取它的确认号
		binary.BigEndian.PutUint32(out[24:28], ack)
		out[33] = 0x04 // RST
	} else {
		n := seq + payload
		if flags&0x02 != 0 {
			n++
		}
		if flags&0x01 != 0 {
			n++
		}
		binary.BigEndian.PutUint32(out[28:32], n)
		out[33] = 0x04 | 0x10 // RST+ACK
	}
	fixIPv4TCPChecksums(out, 20)
	return out
}

// 环境变量 AERO_TCP_TERM=0 关闭 TUN 内终结 TCP（回到全部走 D 数据报；排查与回退用）。
func tcpTermEnabled() bool { return strings.TrimSpace(os.Getenv("AERO_TCP_TERM")) != "0" }

func logTermStats(t *tcpTerm) {
	if a, d, r, f := t.accepted.Load(), t.dialFailed.Load(), t.rstSent.Load(), t.flowFull.Load(); a+d+r+f > 0 {
		log.Printf("[TERM] 终结的 TCP 连接 %d 个，拨号失败 %d，回 RST %d，流表满 %d", a, d, r, f)
	}
}
