// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TunDevice 虚拟网卡接口
type TunDevice interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
	Name() string
}

// StackEngine 原生数据面引擎 (彻底下线 gVisor，全面由 IPDataPump 独占驱动)
type StackEngine struct {
	ctx                context.Context
	cancel             context.CancelFunc
	device             TunDevice
	conn               IPPacketConn
	pump               *IPDataPump
	reader             *tunReader // 数据泵共用的网卡读取器（常驻读协程，换泵不丢包）；由 pumpDevice 惰性创建
	dns                *DNSHandler
	closeDevice        bool
	killSwitch         atomic.Bool
	webrtcRelayEnabled atomic.Bool
	onDisconnect       func(error)
	mu                 sync.Mutex
}

// NewStackEngineWithConn 基于协商成功的 CONNECT-IP 隧道连接创建原生数据面
func NewStackEngineWithConn(dev TunDevice, conn IPPacketConn, dnsHandler *DNSHandler) *StackEngine {
	ctx, cancel := context.WithCancel(context.Background())
	return &StackEngine{
		ctx:         ctx,
		cancel:      cancel,
		device:      dev,
		conn:        conn,
		dns:         dnsHandler,
		closeDevice: false,
	}
}

func (e *StackEngine) SetOnDisconnect(cb func(error)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onDisconnect = cb
	if e.pump != nil {
		e.pump.SetOnDisconnect(cb)
	}
}

// RestartWithConn 用新的 CONNECT-IP 连接重启数据泵。旧泵关闭前先清除其断线回调，
// 否则旧泵退出时会再次报告断线，引发重连死循环。
func (e *StackEngine) RestartWithConn(newConn IPPacketConn) error {
	if newConn == nil {
		return errors.New("restart data pump: nil connection")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pump != nil {
		e.pump.SetOnDisconnect(nil)
		_ = e.pump.Close()
		e.pump = nil
	}
	e.conn = newConn
	if e.device == nil {
		return errors.New("restart data pump: no TUN device")
	}
	e.pump = NewIPDataPump(e.ctx, e.pumpDevice(), e.conn, &e.killSwitch, e.dns)
	e.pump.SetIPv6Blackhole(true) // 客户端 TUN 不配内层 IPv6：IPv6 一律本地回 ICMPv6 不可达，应用快速回落 IPv4
	e.pump.SetWebRTCActive(e.webrtcRelayEnabled.Load())
	if e.onDisconnect != nil {
		e.pump.SetOnDisconnect(e.onDisconnect)
	}
	e.pump.Start()
	return nil
}

// injectToDevice 把一个包异步写给 TUN 网卡（交给本机内核），用当前数据泵的写路径（带写锁）；泵不存在时丢弃。
func (e *StackEngine) injectToDevice(b []byte) {
	e.mu.Lock()
	p := e.pump
	e.mu.Unlock()
	if p != nil {
		_, _ = p.writeDev(b)
	}
}

// pumpDevice 返回交给数据泵的网卡：共用同一个 tunReader，旧泵取消即退出、不吞新泵的包。调用方持有 e.mu。
func (e *StackEngine) pumpDevice() TunDevice {
	if e.reader == nil || e.reader.dev != e.device {
		e.reader = newTunReader(e.device)
	}
	return e.reader
}

func (e *StackEngine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.conn != nil && e.device != nil {
		e.pump = NewIPDataPump(e.ctx, e.pumpDevice(), e.conn, &e.killSwitch, e.dns)
		e.pump.SetIPv6Blackhole(true) // 同上；重连新建的泵也必须开启
		e.pump.SetWebRTCActive(e.webrtcRelayEnabled.Load())
		if e.onDisconnect != nil {
			e.pump.SetOnDisconnect(e.onDisconnect)
		}
		e.pump.Start()
		log.Printf("[STACK] CONNECT-IP data plane started on %s (MTU=1224, Zero-gVisor)", e.device.Name())
		return nil
	}

	log.Printf("[STACK] native data plane initialized (mode=standalone)")
	return nil
}

func (e *StackEngine) Stop() {
	e.mu.Lock()
	if e.cancel != nil {
		e.cancel()
	}
	if e.pump != nil {
		_ = e.pump.Close()
		e.pump = nil
	}
	if e.reader != nil {
		e.reader.shutdown()
	}
	if e.closeDevice && e.device != nil {
		_ = e.device.Close()
	}
	if e.closeDevice {
		e.device = nil
	}
	e.mu.Unlock()
}

func (e *StackEngine) SetKillSwitch(active bool) {
	// 数据泵持有的就是 &e.killSwitch 同一个原子量（见 NewIPDataPump 调用处），
	// 这里只写它即可；不读 e.pump，避免与 Stop/RestartWithConn 竞态。
	e.killSwitch.Store(active)
}

func (e *StackEngine) KillSwitch() bool {
	return e.killSwitch.Load()
}

func (e *StackEngine) SetWebRTCActive(active bool) {
	e.webrtcRelayEnabled.Store(active)
	e.mu.Lock()
	pump := e.pump
	e.mu.Unlock()
	if pump != nil {
		pump.SetWebRTCActive(active)
	}
}

func (e *StackEngine) WebRTCActive() bool {
	return e.webrtcRelayEnabled.Load()
}

// --- 纯净网络工具函数 (零外部 gVisor 依赖) ---

func buildIPv4UDPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	return buildIPv4UDPResponsePacket(srcIP, dstIP, srcPort, dstPort, payload)
}

func isSTUNPacket(payload []byte) bool {
	return len(payload) >= 20 &&
		(payload[0]&0xC0 == 0) &&
		binary.BigEndian.Uint32(payload[4:8]) == 0x2112A442
}

type prefixedUDPConn struct {
	first []byte
	net.Conn
}

func (c *prefixedUDPConn) Read(b []byte) (int, error) {
	if len(c.first) > 0 {
		n := copy(b, c.first)
		c.first = c.first[n:]
		if len(c.first) == 0 {
			c.first = nil
		}
		return n, nil
	}
	return c.Conn.Read(b)
}

func isLoopbackHost(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

var (
	physicalDialerHookMu sync.RWMutex
	physicalDialerHook   func(ctx context.Context, network, addr string) (net.Conn, error)
)

func SetPhysicalDialerHook(fn func(ctx context.Context, network, addr string) (net.Conn, error)) {
	physicalDialerHookMu.Lock()
	defer physicalDialerHookMu.Unlock()
	physicalDialerHook = fn
}

func getPhysicalDialerHook() func(ctx context.Context, network, addr string) (net.Conn, error) {
	physicalDialerHookMu.RLock()
	defer physicalDialerHookMu.RUnlock()
	return physicalDialerHook
}

func isUDPConn(c net.Conn) bool {
	if c == nil {
		return false
	}
	if _, ok := c.(*net.UDPConn); ok {
		return true
	}
	if pref, ok := c.(*prefixedUDPConn); ok {
		return isUDPConn(pref.Conn)
	}
	if la := c.LocalAddr(); la != nil && strings.HasPrefix(strings.ToLower(la.Network()), "udp") {
		return true
	}
	if ra := c.RemoteAddr(); ra != nil && strings.HasPrefix(strings.ToLower(ra.Network()), "udp") {
		return true
	}
	return false
}

type closeWriter interface {
	CloseWrite() error
}

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

func relayTraffic(a, b net.Conn, ctxs ...context.Context) {
	var ctx context.Context
	if len(ctxs) > 0 && ctxs[0] != nil {
		ctx = ctxs[0]
	} else {
		ctx = context.Background()
	}

	isUDP := isUDPConn(a) || isUDPConn(b)

	ctxDone := make(chan struct{})
	defer close(ctxDone)
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = a.Close()
				_ = b.Close()
			case <-ctxDone:
			}
		}()
	}

	if isUDP {
		lastActive := atomic.Int64{}
		lastActive.Store(time.Now().UnixNano())
		idleDone := make(chan struct{})
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-idleDone:
					return
				case <-ticker.C:
					if time.Since(time.Unix(0, lastActive.Load())) > 45*time.Second {
						_ = a.Close()
						_ = b.Close()
						return
					}
				}
			}
		}()
		defer close(idleDone)

		var wg sync.WaitGroup
		wg.Add(2)
		pipeUDP := func(dst, src net.Conn) {
			defer wg.Done()
			defer func() {
				_ = dst.Close()
				_ = src.Close()
			}()
			bufPtr := relayBufPool.Get().(*[]byte)
			defer relayBufPool.Put(bufPtr)
			buf := *bufPtr

			for {
				n, err := src.Read(buf)
				if n > 0 {
					lastActive.Store(time.Now().UnixNano())
					if _, werr := dst.Write(buf[:n]); werr != nil {
						break
					}
				}
				if err != nil {
					break
				}
			}
		}
		go pipeUDP(a, b)
		go pipeUDP(b, a)
		wg.Wait()
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		bufPtr := relayBufPool.Get().(*[]byte)
		defer relayBufPool.Put(bufPtr)
		buf := *bufPtr

		for {
			_ = src.SetReadDeadline(time.Now().Add(300 * time.Second))
			n, err := src.Read(buf)
			if n > 0 {
				_ = src.SetReadDeadline(time.Now().Add(300 * time.Second))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.SetDeadline(time.Now().Add(30 * time.Second))
		}
	}
	go pipe(a, b)
	go pipe(b, a)
	wg.Wait()
}

func calcChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
