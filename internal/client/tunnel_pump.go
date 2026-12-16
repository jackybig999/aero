// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
)

// IPPacketConn 抽象底层 IP 数据包传输连接（严格匹配 *connectip.Conn 导出方法）
type IPPacketConn interface {
	ReadPacket([]byte) (int, error)
	WritePacket([]byte) ([]byte, error)
	Close() error
}

// earlyInterceptor 由需要在上行过滤之前接手某些包的连接实现（tcpTermConn，ADR-0029）：来自本机内核栈的回包、自检连接的上行。
type earlyInterceptor interface {
	InterceptEarly(pkt []byte) (inject []byte, handled bool)
}

// 编译期静态断言：保证与 connectip.Conn 接口对齐，同时满足规范 §4.4 并消除 unused import 报错
var _ IPPacketConn = (*connectip.Conn)(nil)

// IPDataPump 负责在 Wintun 虚拟网卡 (TunDevice) 与远端 CONNECT-IP 隧道 (IPPacketConn) 之间双向转发数据
type IPDataPump struct {
	dev            TunDevice
	conn           IPPacketConn
	ctx            context.Context
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	closed         atomic.Bool
	disconnectOnce sync.Once
	onDisconnect   atomic.Pointer[func(error)]
	discMu         sync.Mutex // 串行化“回调为空时记错误”与“注册回调时补发”
	pendingDisc    error
	killSwitch     *atomic.Bool
	dnsHandler     *DNSHandler
	bytesIn        atomic.Uint64
	bytesOut       atomic.Uint64
	currentMTU     atomic.Int32
	ipv6Blackhole  atomic.Bool
	webrtcActive   atomic.Bool
	// directInTUNLogged：国内直连地址的包进了 TUN 的提示只记一次，避免刷屏。
	directInTUNLogged atomic.Bool

	// devMu 串行化对虚拟网卡的写入（DNS 应答协程与下行协程并发写；Wintun 等驱动
	// 不保证并发写安全）。dnsSlots 限制同时进行的 DNS 查询数（L0 §9.2）。
	devMu    sync.Mutex
	dnsSlots chan struct{}
}

// maxConcurrentDNS 是同时处理的 DNS 查询上限；超出时丢弃该查询，由系统解析器重试。
const maxConcurrentDNS = 64

// writeDev 串行化写入虚拟网卡；数据泵关闭后不再写入。
func (p *IPDataPump) writeDev(b []byte) (int, error) {
	if p.closed.Load() {
		return 0, net.ErrClosed
	}
	p.devMu.Lock()
	defer p.devMu.Unlock()
	return p.dev.Write(b)
}

// handleDNSAsync 在独立协程中处理 DNS 查询并回写应答，读循环立即继续转发其他流量
// （DoH 最长 2.5 秒，同步处理会阻塞整机上行，审查 P0-7）。参数均为已复制的数据。
// 协程数量受 dnsSlots 限制，生命周期受 DNSHandler 内部超时限制。
func (p *IPDataPump) handleDNSAsync(query []byte, clientIP, resolverIP net.IP, clientPort, resolverPort uint16, ipv6 bool) {
	select {
	case p.dnsSlots <- struct{}{}:
	default:
		return // 并发上限：丢弃本次查询
	}
	go func() {
		defer func() { <-p.dnsSlots }()
		resp := p.dnsHandler.HandleQuery(query, clientIP, clientPort)
		if resp == nil {
			return
		}
		var pkt []byte
		if ipv6 {
			pkt = buildIPv6UDPResponsePacket(resolverIP, clientIP, resolverPort, clientPort, resp)
		} else {
			pkt = buildIPv4UDPResponsePacket(resolverIP, clientIP, resolverPort, clientPort, resp)
		}
		if len(pkt) > 0 {
			_, _ = p.writeDev(pkt)
		}
	}()
}

func cloneIP(ip net.IP) net.IP { return append(net.IP(nil), ip...) }

// SetOnDisconnect registers the single asynchronous disconnect callback.
// 若在注册之前泵已经断线（回调当时为空，错误被记下），注册非空回调时立即补发一次，
// 保证 Start 与注册之间的断线不会被吞掉（否则 TUN 仍接管全机流量却不再重连）。
func (p *IPDataPump) SetOnDisconnect(callback func(error)) {
	p.discMu.Lock()
	if callback == nil {
		p.onDisconnect.Store(nil)
		p.discMu.Unlock()
		return
	}
	p.onDisconnect.Store(&callback)
	pending := p.pendingDisc
	p.pendingDisc = nil
	p.discMu.Unlock()
	if pending != nil {
		p.fireDisconnect(callback, pending)
	}
}

func (p *IPDataPump) fireDisconnect(callback func(error), err error) {
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("[PUMP] disconnect callback panic: %v", recovered)
			}
		}()
		callback(err)
	}()
}

func (p *IPDataPump) notifyDisconnect(err error) {
	p.disconnectOnce.Do(func() {
		p.discMu.Lock()
		callback := p.onDisconnect.Load()
		if callback == nil || *callback == nil {
			// 回调还没注册：记下错误，等注册时补发。泵已被主动关闭（含重连时先清回调再关旧泵）则无需补发。
			if !p.closed.Load() {
				p.pendingDisc = err
			}
			p.discMu.Unlock()
			return
		}
		p.discMu.Unlock()
		p.fireDisconnect(*callback, err)
	})
}

// ctxReader 由能响应取消的网卡读取器实现（见 tunReader）：旧泵关闭后其读协程立即退出，不会吞掉新泵的包。
type ctxReader interface {
	ReadContext(ctx context.Context, b []byte) (int, error)
}

func (p *IPDataPump) readDev(buf []byte) (int, error) {
	if r, ok := p.dev.(ctxReader); ok {
		return r.ReadContext(p.ctx, buf)
	}
	return p.dev.Read(buf)
}

// NewIPDataPump 创建数据泵实例
func NewIPDataPump(parentCtx context.Context, dev TunDevice, conn IPPacketConn, killSwitch *atomic.Bool, dnsHandler *DNSHandler) *IPDataPump {
	ctx, cancel := context.WithCancel(parentCtx)
	p := &IPDataPump{
		dev:        dev,
		conn:       conn,
		ctx:        ctx,
		cancel:     cancel,
		killSwitch: killSwitch,
		dnsHandler: dnsHandler,
		dnsSlots:   make(chan struct{}, maxConcurrentDNS),
	}
	p.currentMTU.Store(1224)
	return p
}

// CurrentMTU 返回当前路径收缩后生效的虚拟网卡 MTU
func (p *IPDataPump) CurrentMTU() int {
	return int(p.currentMTU.Load())
}

// SetKillSwitch 动态设置纯内存 Kill Switch 状态
func (p *IPDataPump) SetKillSwitch(active bool) {
	if p.killSwitch != nil {
		p.killSwitch.Store(active)
	}
}

// SetIPv6Blackhole 动态设置第 3 重 IPv6 黑洞防泄漏拦截状态 (方案 §3.2)
func (p *IPDataPump) SetIPv6Blackhole(active bool) {
	p.ipv6Blackhole.Store(active)
}

// SetWebRTCActive 动态设置 WebRTC STUN 报文放行门控状态
func (p *IPDataPump) SetWebRTCActive(active bool) {
	p.webrtcActive.Store(active)
}

// Start 启动双向转发 Goroutine
func (p *IPDataPump) Start() {
	p.wg.Add(2)
	go p.pumpTunToRemote()
	go p.pumpRemoteToTun()
	log.Printf("[PUMP] IPDataPump started (dev: %s)", p.dev.Name())
}

// pumpTunToRemote 从本地 Wintun 网卡读取 IPv4 报文并送入 CONNECT-IP 隧道
func (p *IPDataPump) pumpTunToRemote() {
	defer p.wg.Done()
	defer p.cancel()

	buf := make([]byte, 65535)
	for {
		if p.ctx.Err() != nil || p.closed.Load() {
			return
		}

		n, err := p.readDev(buf)
		if err != nil {
			if !p.closed.Load() && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				log.Printf("[PUMP] read tun error: %v", err)
			}
			p.notifyDisconnect(err)
			return
		}
		if n < 20 {
			continue // 忽略小于 IPv4 最小头部的杂包
		}

		// 1. Fail-Closed 纯内存断网检查
		if p.killSwitch != nil && p.killSwitch.Load() {
			continue
		}

		raw := buf[:n]

		// 检查版本：转发 IPv4 (4) 与 IPv6 (6) 报文
		version := raw[0] >> 4
		if version != 4 && version != 6 {
			continue
		}

		if version == 4 {
			ihl := int(raw[0]&0x0F) * 4
			if len(raw) < ihl {
				continue
			}

			// 0. TUN 内终结 TCP（ADR-0029）：内核栈对虚拟对端的回包与自检连接的上行，目的地址都在私网里，
			// 要在下面的上行过滤（私网目的地丢弃等）之前接手。
			if di, ok := p.conn.(earlyInterceptor); ok && raw[9] == 6 {
				if inj, handled := di.InterceptEarly(raw); handled {
					if len(inj) > 0 {
						_, _ = p.writeDev(inj)
					}
					continue
				}
			}

			// 2. 本地虚拟网关 DNS 旁路拦截：若目的端口为 53 (如 10.88.0.1:53 或任何发往 DNS 端口的 UDP 报文)
			if len(raw) >= ihl+8 && raw[9] == 17 {
				dstPort := binary.BigEndian.Uint16(raw[ihl+2 : ihl+4])
				if dstPort == 53 && p.dnsHandler != nil {
					srcPort := binary.BigEndian.Uint16(raw[ihl : ihl+2])
					p.handleDNSAsync(append([]byte(nil), raw[ihl+8:]...), cloneIP(raw[12:16]), cloneIP(raw[16:20]), srcPort, dstPort, false)
					continue
				}

				// 3. 阻断 WebRTC STUN 穿透报文 (IPv4 Protocol 17 = UDP)
				if isSTUNPacket(raw[ihl+8:]) && !p.webrtcActive.Load() {
					continue
				}
			}

			// 3b. 智能国内流量下沉与私网防御：若目的 IP 属于私网或中国大陆 IP，严禁送入远端海外 CONNECT-IP 隧道
			// （既有验收测试 TestIPDataPump_DomesticIPBypass 规定：国内 IP 绝不泄露进入海外隧道）。
			dstIP := net.IP(raw[16:20])
			if isLocalOrPrivateIP("", dstIP) {
				continue
			}
			if p.dnsHandler != nil && p.dnsHandler.split != nil && p.dnsHandler.split.MatchIP(dstIP) == DIRECT {
				// 国内直连地址本应由路由送往物理网卡，不会到这里；到了这里说明路由规划与分流名单不一致
				// （名单刚更新、路由还没刷新，或预算退回了内置名单）。包被丢弃，这一批站点在不一致期间不通。
				// 记一次日志，让这类问题在 client.log 里可见（此前完全静默）。
				if p.directInTUNLogged.CompareAndSwap(false, true) {
					log.Printf("[PUMP] dropped a packet to a direct (domestic) address that reached the TUN: the route plan is out of date with the direct list")
				}
				continue
			}

			if !forwardable(raw) { // 组播、广播、TTL ≤ 1
				continue
			}

			// 3c. 宿主局域网源 IP 串流拦截：若源 IP 为物理局域网私有网段 (192.168.0.0/16, 172.16.0.0/12)，严禁送入远端 CONNECT-IP 隧道
			srcIP := net.IP(raw[12:16])
			if (srcIP[0] == 192 && srcIP[1] == 168) || (srcIP[0] == 172 && srcIP[1] >= 16 && srcIP[1] <= 31) {
				continue
			}
		} else if version == 6 {
			if len(raw) < 40 {
				continue
			}

			// IPv6 Next Header 检查 (raw[6])：17 = UDP
			if raw[6] == 17 && len(raw) >= 48 {
				dstPort := binary.BigEndian.Uint16(raw[42:44])
				if dstPort == 53 && p.dnsHandler != nil {
					srcPort := binary.BigEndian.Uint16(raw[40:42])
					p.handleDNSAsync(append([]byte(nil), raw[48:]...), cloneIP(raw[8:24]), cloneIP(raw[24:40]), srcPort, dstPort, true)
					continue
				}

				// 阻断 IPv6 WebRTC STUN 穿透报文
				if isSTUNPacket(raw[48:]) && !p.webrtcActive.Load() {
					continue
				}
			}

			if !forwardable(raw) { // 组播、链路本地、Hop Limit ≤ 1：不进隧道，也不回 ICMP
				continue
			}

			// 第 3 重防泄漏 (方案 §3.2)：若开启 IPv6 黑洞模式，拒绝非 DNS 的 IPv6 报文，原生回写 ICMPv6 Type 1 Code 3
			if p.ipv6Blackhole.Load() {
				if unreach := buildICMPv6AddressUnreachable(raw); len(unreach) > 0 {
					_, _ = p.writeDev(unreach)
				}
				continue
			}
		}

		// 4. 发送至远端 CONNECT-IP 隧道（原生透传所有 TCP、游戏 UDP 与 QUIC 443 报文）
		icmpPkt, werr := p.conn.WritePacket(raw)
		if len(icmpPkt) > 0 {
			// 回写本地虚拟网卡 (使操作系统/上层应用收到 Destination Unreachable / PTB 差错)
			_, _ = p.writeDev(icmpPkt)
			if nextMTU := parseICMPNextHopMTU(icmpPkt); nextMTU > 0 {
				p.applyNextHopMTU(nextMTU)
			}
		}
		if werr != nil {
			if !p.closed.Load() {
				log.Printf("[PUMP] write remote error: %v", werr)
			}
			p.notifyDisconnect(werr)
			return
		}
		p.bytesOut.Add(uint64(n))
	}
}

// pumpRemoteToTun 从远端 CONNECT-IP 隧道读取 IP 报文并写入本地 Wintun 网卡
func (p *IPDataPump) pumpRemoteToTun() {
	defer p.wg.Done()
	defer p.cancel()

	buf := make([]byte, 65535) // 强制 65535，彻底杜绝大包截断
	for {
		if p.ctx.Err() != nil || p.closed.Load() {
			return
		}

		n, err := p.conn.ReadPacket(buf)
		if err != nil {
			if !p.closed.Load() && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				log.Printf("[PUMP] read remote error: %v", err)
			}
			p.notifyDisconnect(err)
			return
		}
		if n < 20 {
			continue
		}

		raw := buf[:n]

		// 写入 Wintun 虚拟网卡
		_, werr := p.writeDev(raw)
		if werr != nil {
			if !p.closed.Load() {
				log.Printf("[PUMP] write tun error: %v", werr)
			}
			p.notifyDisconnect(werr)
			return
		}
		p.bytesIn.Add(uint64(n))
	}
}

// Close 安全关闭数据泵，等待 Goroutine 退出（带 300ms 超时保护防止网卡读阻塞挂死）
func (p *IPDataPump) Close() error {
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	p.cancel()
	closeErr := p.conn.Close()

	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
		log.Printf("[PUMP] IPDataPump close wait timeout, forcing shutdown (RX: %d, TX: %d)", p.bytesIn.Load(), p.bytesOut.Load())
		return closeErr
	}

	log.Printf("[PUMP] IPDataPump stopped. Total RX: %d bytes, TX: %d bytes", p.bytesIn.Load(), p.bytesOut.Load())
	return closeErr
}

// buildIPv4UDPResponsePacket 原生构造 IPv4/UDP 应答报文（回写虚拟网卡，零额外依赖）
func buildIPv4UDPResponsePacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	src4 := srcIP.To4()
	dst4 := dstIP.To4()
	if src4 == nil || dst4 == nil {
		return nil
	}

	udpLen := 8 + len(payload)
	ipTotalLen := 20 + udpLen
	pkt := make([]byte, ipTotalLen)

	// 1. IPv4 首部 (20 字节)
	pkt[0] = 0x45 // Version=4, IHL=5
	pkt[1] = 0x00 // DSCP/ECN
	binary.BigEndian.PutUint16(pkt[2:4], uint16(ipTotalLen))
	pkt[4] = 0x00
	pkt[5] = 0x00
	pkt[6] = 0x40 // Flags: DF=1
	pkt[7] = 0x00
	pkt[8] = 64 // TTL
	pkt[9] = 17 // Protocol: UDP
	copy(pkt[12:16], src4)
	copy(pkt[16:20], dst4)
	csum := calcChecksum(pkt[:20])
	binary.BigEndian.PutUint16(pkt[10:12], csum)

	// 2. UDP 首部 (8 字节)
	udpData := pkt[20:]
	binary.BigEndian.PutUint16(udpData[0:2], srcPort)
	binary.BigEndian.PutUint16(udpData[2:4], dstPort)
	binary.BigEndian.PutUint16(udpData[4:6], uint16(udpLen))
	binary.BigEndian.PutUint16(udpData[6:8], 0) // RFC 768: Checksum 0 表示不计算

	// 3. 载荷
	copy(udpData[8:], payload)
	return pkt
}

// buildIPv6UDPResponsePacket 原生构造 IPv6/UDP 应答报文（RFC 2460 伪首部强制校验和）
func buildIPv6UDPResponsePacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	src16 := srcIP.To16()
	dst16 := dstIP.To16()
	if src16 == nil || dst16 == nil {
		return nil
	}

	udpLen := 8 + len(payload)
	ipTotalLen := 40 + udpLen
	if ipTotalLen > 65535 {
		return nil
	}
	pkt := make([]byte, ipTotalLen)

	// 1. IPv6 首部 (40 字节)
	pkt[0] = 0x60 // Version=6, Traffic Class=0
	binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
	pkt[6] = 17 // Next Header: UDP
	pkt[7] = 64 // Hop Limit
	copy(pkt[8:24], src16)
	copy(pkt[24:40], dst16)

	// 2. UDP 首部 (8 字节)
	udpData := pkt[40:]
	binary.BigEndian.PutUint16(udpData[0:2], srcPort)
	binary.BigEndian.PutUint16(udpData[2:4], dstPort)
	binary.BigEndian.PutUint16(udpData[4:6], uint16(udpLen))
	copy(udpData[8:], payload)

	// 3. RFC 2460 IPv6 UDP 伪首部校验和 (IPv6 下 UDP 校验和强制计算)
	pseudo := make([]byte, 40)
	copy(pseudo[0:16], src16)
	copy(pseudo[16:32], dst16)
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(udpLen))
	pseudo[39] = 17

	var sum uint32
	addWords := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	addWords(pseudo)
	addWords(udpData)
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	csum := ^uint16(sum)
	if csum == 0 {
		csum = 0xFFFF
	}
	binary.BigEndian.PutUint16(udpData[6:8], csum)

	return pkt
}

// parseICMPNextHopMTU 从完整的 L3 ICMP 差错报文中精准提取 Next-Hop MTU (方案 §2.4)
func parseICMPNextHopMTU(pkt []byte) int {
	if len(pkt) < 28 {
		return 0
	}
	version := pkt[0] >> 4
	if version == 4 {
		ihl := int(pkt[0]&0x0F) * 4
		if len(pkt) < ihl+8 {
			return 0
		}
		// 校验 Protocol == 1 (ICMP), Type == 3 (Dest Unreachable), Code == 4 (Fragmentation Needed)
		if pkt[9] == 1 && pkt[ihl] == 3 && pkt[ihl+1] == 4 {
			// Next-Hop MTU 位于 ICMP 首部字节 6~7 (大端 uint16)
			return int(binary.BigEndian.Uint16(pkt[ihl+6 : ihl+8]))
		}
	} else if version == 6 {
		if len(pkt) < 40+8 {
			return 0
		}
		// 校验 Next Header == 58 (ICMPv6), Type == 2 (Packet Too Big), Code == 0
		if pkt[6] == 58 && pkt[40] == 2 && pkt[41] == 0 {
			// MTU 位于 ICMPv6 首部字节 4~7 (大端 uint32)
			return int(binary.BigEndian.Uint32(pkt[44:48]))
		}
	}
	return 0
}

func (p *IPDataPump) applyNextHopMTU(newMTU int) {
	if newMTU < 1224 || newMTU > 1500 {
		return // 越界异常值丢弃
	}
	for {
		cur := p.currentMTU.Load()
		if int32(newMTU) >= cur {
			break // 仅单调向下收缩，已小于等于当前 MTU 则忽略
		}
		if p.currentMTU.CompareAndSwap(cur, int32(newMTU)) {
			// 只更新数据泵自身的 MTU；网卡 MTU 由 tunHost 设定（ADR-0013），不再调用 netsh/ip 改网卡。
			log.Printf("[PUMP] Path MTU clamped down to %d", newMTU)
			break
		}
	}
}

// buildICMPv6AddressUnreachable 构造 ICMPv6 Type 1 Code 3 (Address Unreachable) (方案 §3.2)
func buildICMPv6AddressUnreachable(origPkt []byte) []byte {
	if len(origPkt) < 40 {
		return nil
	}
	origPayload := origPkt
	if len(origPayload) > 1232 {
		origPayload = origPayload[:1232]
	}
	payloadLen := 8 + len(origPayload)
	resp := make([]byte, 40+payloadLen)

	// 1. IPv6 首部
	resp[0] = 0x60
	binary.BigEndian.PutUint16(resp[4:6], uint16(payloadLen))
	resp[6] = 58                     // Next Header: ICMPv6
	resp[7] = 64                     // Hop Limit
	copy(resp[8:24], origPkt[24:40]) // Src = 原 Dst
	copy(resp[24:40], origPkt[8:24]) // Dst = 原 Src

	// 2. ICMPv6 首部
	icmp := resp[40:]
	icmp[0] = 1 // Type: Destination Unreachable
	icmp[1] = 3 // Code: Address Unreachable
	copy(icmp[8:], origPayload)

	// 3. 计算并填充 RFC 4443 ICMPv6 伪首部校验和
	pseudo := make([]byte, 40)
	copy(pseudo[0:16], resp[8:24])
	copy(pseudo[16:32], resp[24:40])
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(payloadLen))
	pseudo[39] = 58 // Next Header

	var sum uint32
	calc := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	calc(pseudo)
	calc(icmp)
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	csum := ^uint16(sum)
	if csum == 0 {
		csum = 0xFFFF
	}
	binary.BigEndian.PutUint16(icmp[2:4], csum)
	return resp
}

// forwardable 判断报文能否经 CONNECT-IP 转发。网卡启用后系统会在本网卡上发送链路本地组播
// （LLMNR、mDNS、MLD、SSDP 等，TTL/Hop Limit 常为 1）；RFC 9484 代理会因 TTL 递减拒绝这类报文，
// 它们也不应离开本机，故在本地丢弃。调用方已保证 IPv4 首部完整、IPv6 至少 40 字节。
func forwardable(raw []byte) bool {
	switch raw[0] >> 4 {
	case 4:
		dst := netip.AddrFrom4([4]byte(raw[16:20]))
		return raw[8] > 1 && !dst.IsMulticast() && dst != netip.AddrFrom4([4]byte{255, 255, 255, 255})
	case 6:
		dst := netip.AddrFrom16([16]byte(raw[24:40]))
		return raw[7] > 1 && !dst.IsMulticast() && !dst.IsLinkLocalUnicast()
	}
	return false
}
