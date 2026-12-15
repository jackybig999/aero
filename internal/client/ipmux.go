// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// ipMux 把 default 会话与可选的 ai 会话合成一个 IPPacketConn（ADR-0017），数据泵、TUN 和 DNS 不需要改动。
// ai 会话（R）可以有多条（ADR-0023，槽位 0..muxMaxLinks-1，各是独立的 QUIC 请求流）：新连接按五元组哈希固定到当时可用的某条，
// 丢包造成的队头阻塞只拖住落在同一条上的连接。
//
//   - 上行：flowClassifier 按流选择会话；走 ai 的包先把源地址改成它所在链路的地址（natUplink）。
//   - 下行：所有会话的包合并到一个队列；ai 会话的包把目的地址改回 TUN 地址（natDownlink）。
//   - 隔离：每条 ai 链路的上行有独立队列与写协程，队列满就丢尾（内层 TCP 自己退让），绝不阻塞 default 会话和其他链路的上行；
//     ai 链路的任何读写错误只让该槽位降级（回调 onAIDown，带槽位序号），不让泵报错；只有 default 会话失败才使整条隧道断线重连。
//   - fail-closed：ai 会话不可用时，新建的 AI TCP 连接得到 ICMP 不可达，已建立的流静默丢包；不会改走 default。
//   - 普通 TCP（非 AI 地址）在 ai 会话可用时同样走它（flowReliable，原因见 flowclass.go）；不可用时新连接留在 default。
//     已固定在 R 上的流，在它所在的链路断开、被替换（重拨后地址变了）或用户关闭通道之后，收到 TCP RST 立即失败，应用重连后按当时状态再选；
//     其他链路上的流不受影响。

const (
	muxRxLen     = 256 // 下行合并队列（包数）
	muxAITxLen   = 128 // ai 上行队列（包数）；满则丢尾
	muxBufSize   = 2048
	muxCloseWait = time.Second

	// muxMaxLinks 是 ai 链路（槽位）数量上限，与订阅 r_sessions 的上限一致（api/subscription.schema.json）。
	muxMaxLinks = maxNodeRSessions
)

var muxBufPool = sync.Pool{New: func() any { b := make([]byte, muxBufSize); return &b }}

// muxGetBuf 返回长度为 n 的缓冲；n 不超过 muxBufSize 时来自池。
func muxGetBuf(n int) []byte {
	if n <= muxBufSize {
		b := *(muxBufPool.Get().(*[]byte))
		return b[:n]
	}
	return make([]byte, n)
}

func muxPutBuf(b []byte) {
	if cap(b) == muxBufSize {
		b = b[:muxBufSize]
		muxBufPool.Put(&b)
	}
}

// aiLink 是一条已接入的 ai 会话及其上行队列。
type aiLink struct {
	idx      int // 槽位序号（0 是必须成功的那条）；对应请求头 Aero-Class-Index
	conn     IPPacketConn
	addr     netip.Addr // ai 会话的地址（源地址改写的目标）
	draining bool       // 正在被回收（ADR-0025）：不再接新连接（不在 linkSet.gens 里），已固定在它上面的流照常走；受 ipMux.mu 保护
	gen      uint64     // 链路代次：全局递增，从 1 开始；固定在 R 上的流记着自己的代次，链路被替换后旧流不能续传
	tx       chan []byte
	done     chan struct{}
	once     sync.Once
	up       atomic.Uint64 // 经这条链路上行的包数（诊断与测试：确认流确实分摊到了各条链路）
}

// linkSet 是某一时刻可用的 ai 链路快照，创建后不可变，由 ipMux 原子发布：上行热路径无锁读取。
type linkSet struct {
	links []*aiLink // 按槽位升序，含正在回收的链路（已固定的流要靠它找到链路）
	gens  []uint64  // 可接新连接的链路代次（不含正在回收的），交给分类器选链路
}

func (ls *linkSet) byGen(gen uint64) *aiLink {
	if ls == nil {
		return nil
	}
	for _, l := range ls.links {
		if l.gen == gen {
			return l
		}
	}
	return nil
}

func (ls *linkSet) genList() []uint64 {
	if ls == nil {
		return nil
	}
	return ls.gens
}

func (l *aiLink) stop() { l.once.Do(func() { close(l.done) }) }

// ipMux 的统计，用于诊断与测试。
type muxStats struct {
	aiTxDropped    atomic.Uint64 // ai 上行队列满而丢弃
	aiUnavailable  atomic.Uint64 // ai 会话不可用而丢弃
	aiRxBadDest    atomic.Uint64 // ai 会话下行的包目的地址不是它的地址
	aiLinksFailed  atomic.Uint64 // ai 会话失败次数
	aiPacketsUp    atomic.Uint64
	aiPacketsDown  atomic.Uint64
	defaultPackets atomic.Uint64
	// 普通 TCP 走 R（flowReliable）相关：新连接因 R 不可用而留在 default 的次数；已固定在 R 上的流在 R 丢失后被回 RST 的次数。
	reliableFallbackD atomic.Uint64
	reliableReset     atomic.Uint64
}

type ipMux struct {
	d       IPPacketConn
	tunAddr netip.Addr
	cls     *flowClassifier
	// carrier 是承载 default 会话的 Session，ai 会话只能建在它上面。只在复用层公开之前由引擎设置一次，之后只读。
	carrier *Session

	rx        chan []byte
	closeCh   chan struct{}
	closeOnce sync.Once
	errMu     sync.Mutex
	err       error // 使 ReadPacket 返回的错误：default 会话失败，或 net.ErrClosed

	linkGen atomic.Uint64 // 下一条 aiLink 的代次来源

	mu     sync.Mutex
	slots  [muxMaxLinks]*aiLink     // 各槽位当前的链路；受 mu 保护，变化后重新发布 set
	set    atomic.Pointer[linkSet]  // 当前可用链路快照（无链路时为 nil）
	aiDown func(idx int, err error) // 某槽位的链路失败时的回调
	closed bool

	wg    sync.WaitGroup
	stats muxStats

	// meter 是逐连接的只读监控（flowmeter.go），在复用层公开给数据泵之前由引擎设置一次；nil 表示关闭。
	meter *flowMeter
}

var _ IPPacketConn = (*ipMux)(nil)

// newIPMux 创建复用层并开始读取 default 会话。tunAddr 是 TUN 网卡的地址（default 会话分到的地址）。
func newIPMux(d IPPacketConn, tunAddr netip.Addr, cls *flowClassifier) *ipMux {
	m := &ipMux{d: d, tunAddr: tunAddr, cls: cls, rx: make(chan []byte, muxRxLen), closeCh: make(chan struct{})}
	m.wg.Add(1)
	go m.readDefault()
	return m
}

// SetAIDownHandler 设置 ai 链路失败时的回调（在独立协程中调用，参数是槽位序号与失败原因）。
func (m *ipMux) SetAIDownHandler(f func(idx int, err error)) {
	m.mu.Lock()
	m.aiDown = f
	m.mu.Unlock()
}

// AIAvailable 报告是否至少有一条 ai 链路已接入。
func (m *ipMux) AIAvailable() bool {
	return m.set.Load() != nil
}

// AILinkUp 报告槽位 idx 当前是否有链路。
func (m *ipMux) AILinkUp(idx int) bool {
	if idx < 0 || idx >= muxMaxLinks {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.slots[idx] != nil
}

// publishLocked 按 slots 重新发布可用链路快照；调用方须持有 m.mu。
func (m *ipMux) publishLocked() {
	var ls *linkSet
	for _, l := range m.slots {
		if l == nil {
			continue
		}
		if ls == nil {
			ls = &linkSet{}
		}
		ls.links = append(ls.links, l)
		if !l.draining {
			ls.gens = append(ls.gens, l.gen)
		}
	}
	m.set.Store(ls)
}

// AttachAI 在槽位 idx 接入（或替换）一条 ai 会话。conn 的所有权转给复用层。
// 槽位越界或复用层已关闭时关闭 conn 并返回错误。被替换的旧链路立即丢弃，固定在它上面的流之后收到 RST。
func (m *ipMux) AttachAI(idx int, conn IPPacketConn, addr netip.Addr) error {
	if idx < 0 || idx >= muxMaxLinks {
		_ = conn.Close()
		return errors.New("ai link slot out of range")
	}
	if !addr.Is4() {
		_ = conn.Close()
		return errors.New("ai session address is not IPv4")
	}
	l := &aiLink{idx: idx, conn: conn, addr: addr, gen: m.linkGen.Add(1), tx: make(chan []byte, muxAITxLen), done: make(chan struct{})}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = conn.Close()
		return net.ErrClosed
	}
	old := m.slots[idx]
	m.slots[idx] = l
	m.publishLocked()
	m.wg.Add(2)
	m.mu.Unlock()
	if old != nil {
		m.dropLink(old)
	}
	go m.readAI(l)
	go m.writeAI(l)
	return nil
}

// DetachAI 主动断开全部 ai 链路，不触发 onAIDown 回调。
func (m *ipMux) DetachAI() {
	m.mu.Lock()
	olds := m.slots
	m.slots = [muxMaxLinks]*aiLink{}
	m.publishLocked()
	m.mu.Unlock()
	for _, l := range olds {
		if l != nil {
			m.dropLink(l)
		}
	}
}

// dropLink 停止一条链路、关闭其连接并释放排队的包。
func (m *ipMux) dropLink(l *aiLink) {
	l.stop()
	_ = l.conn.Close()
	for {
		select {
		case p := <-l.tx:
			muxPutBuf(p)
		default:
			return
		}
	}
}

// aiFailed 处理一条 ai 链路的读写错误：只让该槽位降级（其他链路不受影响），并通知引擎重拨该槽位。
func (m *ipMux) aiFailed(l *aiLink, err error) {
	m.mu.Lock()
	current := m.slots[l.idx] == l
	if current {
		m.slots[l.idx] = nil
		m.publishLocked()
	}
	closed := m.closed
	cb := m.aiDown
	m.mu.Unlock()
	if !current { // 已被替换、主动断开或复用层已关闭
		return
	}
	m.stats.aiLinksFailed.Add(1)
	m.dropLink(l)
	if cb != nil && !closed {
		go cb(l.idx, err)
	}
}

// readDefault 读取 default 会话；它失败就是整条隧道失败，ReadPacket 返回该错误。
func (m *ipMux) readDefault() {
	defer m.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, err := m.d.ReadPacket(buf)
		if err != nil {
			m.fail(err)
			return
		}
		if n < 20 {
			continue
		}
		p := muxGetBuf(n)
		copy(p, buf[:n])
		m.stats.defaultPackets.Add(1)
		if !m.deliver(p) {
			return
		}
	}
}

// readAI 读取 ai 会话，把目的地址改回 TUN 地址后交给下行队列。
func (m *ipMux) readAI(l *aiLink) {
	defer m.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, err := l.conn.ReadPacket(buf)
		if err != nil {
			m.aiFailed(l, err)
			return
		}
		if n < 20 {
			continue
		}
		p := muxGetBuf(n)
		copy(p, buf[:n])
		if !natDownlink(p, l.addr, m.tunAddr) {
			m.stats.aiRxBadDest.Add(1)
			muxPutBuf(p)
			continue
		}
		m.stats.aiPacketsDown.Add(1)
		select {
		case m.rx <- p:
		case <-l.done: // 链路被丢弃（失败、替换、主动断开）：不再等下行队列
			muxPutBuf(p)
			return
		case <-m.closeCh:
			muxPutBuf(p)
			return
		}
	}
}

// writeAI 是 ai 会话的上行写协程：与泵解耦，反压只作用于 ai 自己的队列。
func (m *ipMux) writeAI(l *aiLink) {
	defer m.wg.Done()
	for {
		select {
		case <-l.done:
			return
		case p := <-l.tx:
			_, err := l.conn.WritePacket(p)
			muxPutBuf(p)
			if err != nil {
				m.aiFailed(l, err)
				return
			}
		}
	}
}

// deliver 把下行包放入合并队列；复用层关闭时返回 false 并释放缓冲。
func (m *ipMux) deliver(p []byte) bool {
	select {
	case m.rx <- p:
		return true
	case <-m.closeCh:
		muxPutBuf(p)
		return false
	}
}

// fail 记录使 ReadPacket 返回的错误并唤醒它（只记录第一次）。
func (m *ipMux) fail(err error) {
	m.errMu.Lock()
	if m.err == nil {
		m.err = err
	}
	m.errMu.Unlock()
	m.closeOnce.Do(func() { close(m.closeCh) })
}

func (m *ipMux) readErr() error {
	m.errMu.Lock()
	defer m.errMu.Unlock()
	if m.err != nil {
		return m.err
	}
	return net.ErrClosed
}

// ReadPacket 实现 IPPacketConn：返回下行合并队列里的下一个包。
func (m *ipMux) ReadPacket(b []byte) (int, error) {
	select {
	case p := <-m.rx:
		n := copy(b, p)
		muxPutBuf(p)
		m.meter.down(b[:n])
		return n, nil
	case <-m.closeCh:
		return 0, m.readErr()
	}
}

// WritePacket 实现 IPPacketConn：按流选择会话。ai 会话的任何问题都不会作为错误返回给泵
// （否则泵会断开整条隧道）；需要通知应用的情况（新连接被拒）通过返回的 ICMP 包回写到 TUN。
func (m *ipMux) WritePacket(b []byte) ([]byte, error) {
	ls := m.set.Load() // 本次判断全程用同一份快照：分类器选的代次一定在里面
	class, newTCP, flowGen := m.cls.classifyG(b, ls.genList())
	if class == flowDefault {
		if newTCP && ls == nil && m.cls.reliableOn() {
			m.stats.reliableFallbackD.Add(1) // 普通 TCP 新连接遇到 R 不可用，留在 default
		}
		m.meter.up(b, "D")
		return m.d.WritePacket(b)
	}
	if ls == nil {
		m.stats.aiUnavailable.Add(1)
		if class == flowReliable {
			// 普通 TCP 的新连接在 R 不可用时留在 default，所以走到这里的一定是已固定在 R 上的流：
			// 源地址是 R 的，换会话无法继续，回 RST 让应用立刻重连（新连接再按当时的 R 状态选）。
			m.stats.reliableReset.Add(1)
			return buildTCPReset(b), nil
		}
		if newTCP {
			return buildICMPv4Unreachable(b, icmpHostUnreachable), nil
		}
		return nil, nil
	}
	l := ls.byGen(flowGen)
	if l == nil {
		// 流固定在一条已经不在的链路上（那条链路断开，或重拨后地址变了）：用别的地址续传会让对端看到陌生四元组，
		// 只会挂到超时。回 RST 让应用立刻重连；其他链路上的流不受影响。
		m.stats.reliableReset.Add(1)
		return buildTCPReset(b), nil
	}
	p := muxGetBuf(len(b))
	copy(p, b)
	if !natUplink(p, m.tunAddr, l.addr) {
		// 源地址不是 TUN 地址（不是本机应用发的包）：不改写、不走 ai，按 default 处理。
		muxPutBuf(p)
		return m.d.WritePacket(b)
	}
	if class == flowAI {
		m.meter.up(b, "AI")
	} else {
		m.meter.up(b, "R")
	}
	select {
	case l.tx <- p:
		m.stats.aiPacketsUp.Add(1)
		l.up.Add(1)
	default:
		m.stats.aiTxDropped.Add(1)
		muxPutBuf(p)
	}
	return nil, nil
}

// Close 实现 IPPacketConn：关闭两个会话并等待内部协程退出（最长 muxCloseWait）。可重复调用。
func (m *ipMux) Close() error {
	m.mu.Lock()
	already := m.closed
	m.closed = true
	olds := m.slots
	m.slots = [muxMaxLinks]*aiLink{}
	m.publishLocked()
	m.mu.Unlock()
	if already {
		return nil
	}
	defer m.meter.stop() // 输出还没结束的连接
	m.closeOnce.Do(func() { close(m.closeCh) })
	for _, l := range olds {
		if l != nil {
			m.dropLink(l)
		}
	}
	err := m.d.Close()
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(muxCloseWait):
	}
	for { // 释放下行队列里未读的包
		select {
		case p := <-m.rx:
			muxPutBuf(p)
		default:
			return err
		}
	}
}

// ---- ICMP 目的不可达 ----

const (
	icmpHostUnreachable = 1 // 类型 3 代码 1
)

// buildICMPv4Unreachable 为原报文 orig 构造 ICMP 目的不可达（类型 3），发给原报文的发送者；
// 源地址取原报文的目的地址（相当于对端主机回复）。带上原 IP 头和前 8 字节载荷。orig 不合法返回 nil。
func buildICMPv4Unreachable(orig []byte, code byte) []byte {
	ihl := ipv4Header(orig)
	if ihl == 0 || orig[9] == 1 { // 不对 ICMP 回 ICMP
		return nil
	}
	quote := ihl + 8
	if quote > len(orig) {
		quote = len(orig)
	}
	total := 20 + 8 + quote
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8], pkt[9] = 64, 1
	copy(pkt[12:16], orig[16:20]) // 源：原报文的目的
	copy(pkt[16:20], orig[12:16]) // 目的：原报文的源
	binary.BigEndian.PutUint16(pkt[10:12], onesComplementSum(pkt[:20]))
	pkt[20], pkt[21] = 3, code
	copy(pkt[28:], orig[:quote])
	binary.BigEndian.PutUint16(pkt[22:24], onesComplementSum(pkt[20:]))
	return pkt
}

// buildTCPReset 为 orig（本机应用发出的 IPv4 TCP 包）构造对应的 RST 应答，写回 TUN 后应用会立刻收到连接重置。
// 规则同 RFC 9293 §3.10.7.1：orig 带 ACK 时 RST 的序号取其确认号；否则序号 0、确认号 = 对方序号 + 载荷长度 + SYN/FIN 各占 1。
// 不对 RST 回 RST；orig 不是完整的 IPv4 TCP 包时返回 nil。
func buildTCPReset(orig []byte) []byte {
	ihl := ipv4Header(orig)
	if ihl == 0 || orig[9] != 6 || int(binary.BigEndian.Uint16(orig[2:4])) < ihl+20 {
		return nil
	}
	tcp := orig[ihl:]
	flags := tcp[13]
	if flags&0x04 != 0 {
		return nil
	}
	seq := binary.BigEndian.Uint32(tcp[4:8])
	ack := binary.BigEndian.Uint32(tcp[8:12])
	off := int(tcp[12]>>4) * 4
	if off < 20 { // 非法的数据偏移按最小头长算
		off = 20
	}
	payload := int(binary.BigEndian.Uint16(orig[2:4])) - ihl - off
	if payload < 0 {
		payload = 0
	}
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[8], pkt[9] = 64, 6
	copy(pkt[12:16], orig[16:20]) // 源：原报文的目的
	copy(pkt[16:20], orig[12:16]) // 目的：原报文的源
	binary.BigEndian.PutUint16(pkt[10:12], onesComplementSum(pkt[:20]))
	t := pkt[20:]
	copy(t[0:2], tcp[2:4]) // 源端口：原目的端口
	copy(t[2:4], tcp[0:2])
	if flags&0x10 != 0 {
		binary.BigEndian.PutUint32(t[4:8], ack)
		t[13] = 0x04 // RST
	} else {
		n := uint32(payload)
		if flags&0x02 != 0 {
			n++
		}
		if flags&0x01 != 0 {
			n++
		}
		binary.BigEndian.PutUint32(t[8:12], seq+n)
		t[13] = 0x14 // RST|ACK
	}
	t[12] = 0x50
	// TCP 校验和：伪首部（源、目的、0、协议、长度）+ 报文。
	ph := make([]byte, 12+20)
	copy(ph[0:4], pkt[12:16])
	copy(ph[4:8], pkt[16:20])
	ph[9] = 6
	binary.BigEndian.PutUint16(ph[10:12], 20)
	copy(ph[12:], t)
	binary.BigEndian.PutUint16(t[16:18], onesComplementSum(ph))
	return pkt
}
