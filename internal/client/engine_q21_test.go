// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// 注意：下面两个并发用例没有功能性断言，只在 `go test -race` 下才能发现问题；不开 -race 时恒绿。
// 项目的门禁（tools/gate.sh）统一带 -race 运行。
func TestStartLockedAppliedSubNoRace(t *testing.T) {
	orig := quicDialHook
	t.Cleanup(func() { SetQUICDialHook(orig) })
	SetQUICDialHook(func(context.Context, net.PacketConn, net.Addr, *tls.Config, *quic.Config) (*quic.Conn, error) {
		return nil, errors.New("fast fail")
	})
	eng := NewEngine()
	defer eng.Close()
	eng.SetMode("sysproxy")
	eng.SetListenAddr("127.0.0.1:0")
	makeSub := func(ip string) *Applied {
		a := "198.51.100.1:443"
		return &Applied{
			Servers: []ServerConfig{{Name: "n1", Address: a, Token: "tok", SNI: "n1.example.com", IP: ip}},
			Tokens:  map[string]string{a: "tok"}, SNIs: map[string]string{a: "n1.example.com"},
			IPs: map[string]string{a: ip}, ECHConfigs: map[string][]byte{a: []byte("ech")}, AltPorts: map[string][]int{a: {8443}},
		}
	}
	if err := eng.Apply(makeSub("198.51.100.1")); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; !stop.Load(); i++ {
			_ = eng.Apply(makeSub("198.51.100." + strconv.Itoa(1+i%20)))
		}
	}()
	for i := 0; i < 15; i++ {
		_ = eng.Start()
		_ = eng.Stop()
	}
	stop.Store(true)
	<-done
}

func TestStackEngineLockNoRace(t *testing.T) {
	useFakeTunHost(t, nil)
	origDial, origHook := dialIPFn, quicDialHook
	t.Cleanup(func() { dialIPFn = origDial; SetQUICDialHook(origHook) })
	SetQUICDialHook(func(context.Context, net.PacketConn, net.Addr, *tls.Config, *quic.Config) (*quic.Conn, error) {
		return nil, nil
	})
	dialIPFn = func(context.Context, *SessionManager) (IPPacketConn, string, error) {
		return newMockIPPacketConn(), "10.88.0.2/32", nil
	}
	eng := NewEngine()
	defer eng.Close()
	eng.SetMode("tun")
	eng.SetListenAddr("127.0.0.1:0")
	if err := eng.Apply(&Applied{
		Servers: []ServerConfig{{Name: "n1", Address: "198.51.100.1:443", Token: "tok", SNI: "n1.example.com", IP: "198.51.100.1"}},
		Tokens:  map[string]string{"198.51.100.1:443": "tok"}, SNIs: map[string]string{"198.51.100.1:443": "n1.example.com"}, IPs: map[string]string{"198.51.100.1:443": "198.51.100.1"},
	}); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; !stop.Load(); i++ {
			eng.SetKillSwitch(i%2 == 0)
		}
	}()
	for i := 0; i < 8; i++ {
		if err := eng.Start(); err != nil {
			t.Fatalf("Start %d: %v", i, err)
		}
		if err := eng.Stop(); err != nil {
			t.Fatalf("Stop %d: %v", i, err)
		}
	}
	stop.Store(true)
	<-done
}

func TestSocks5UDPAssociateLimits(t *testing.T) {
	eng := NewEngine()
	defer eng.Close()
	if err := eng.StartResidentMixedProxy("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	assoc := func() (net.Conn, net.UDPAddr, bool) {
		c, err := net.DialTimeout("tcp", eng.GetState().Listen, time.Second)
		if err != nil {
			return nil, net.UDPAddr{}, false
		}
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		var rep [12]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 || rep[3] != 0x00 {
			_ = c.Close()
			return nil, net.UDPAddr{}, false
		}
		return c, net.UDPAddr{IP: net.IP(rep[6:10]), Port: int(binary.BigEndian.Uint16(rep[10:12]))}, true
	}
	var conns []net.Conn
	for i := 0; i < 37; i++ {
		if c, _, ok := assoc(); ok {
			conns = append(conns, c)
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}
	if len(conns) > 32 || len(conns) == 0 {
		t.Fatalf("active UDP associations = %d, want in [1, 32]", len(conns))
	}
	var c net.Conn
	var raddr net.UDPAddr
	var ok bool
	for dl := time.Now().Add(time.Second); time.Now().Before(dl) && !ok; time.Sleep(5 * time.Millisecond) {
		c, raddr, ok = assoc()
	}
	if !ok {
		t.Fatal("failed to re-acquire UDP associate")
	}
	defer c.Close()
	sink, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	defer sink.Close()
	sp := sink.LocalAddr().(*net.UDPAddr).Port
	u, _ := net.DialUDP("udp4", nil, &raddr)
	defer u.Close()
	// 单关联 300 个不同目标：超过上限（256）时淘汰最久没活动的中继，而不是丢包——300 个都必须送达。
	const total = 300
	var mu sync.Mutex
	seen := make(map[int]bool)
	readDone := make(chan struct{})
	go func() { // 边发边收：不然 sink 的接收缓冲会先溢出，丢包就和被测代码无关了
		defer close(readDone)
		var b [16]byte
		_ = sink.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		for n, _, err := sink.ReadFromUDP(b[:]); err == nil; n, _, err = sink.ReadFromUDP(b[:]) {
			if n == 2 {
				mu.Lock()
				seen[int(b[0])<<8|int(b[1])] = true
				got := len(seen)
				mu.Unlock()
				if got == total {
					return
				}
			}
		}
	}()
	for i := 0; i < total; i++ {
		_, _ = u.Write([]byte{0, 0, 0, 1, 127, byte(1 + i/200), 0, byte(1 + i%200), byte(sp >> 8), byte(sp), byte(i >> 8), byte(i)})
		if i%20 == 19 {
			time.Sleep(2 * time.Millisecond)
		}
	}
	<-readDone
	mu.Lock()
	defer mu.Unlock()
	if len(seen) <= maxSocks5UDPRelaysPerAssoc {
		t.Fatalf("送达的目标数 = %d，超过上限后仍应淘汰旧中继而不是丢包（want > %d）", len(seen), maxSocks5UDPRelaysPerAssoc)
	}
	if live := eng.socksUDPRelays.Load(); live > maxSocks5UDPRelaysPerAssoc+1 {
		t.Fatalf("活动中继数 = %d，不应超过上限 %d（+1 为淘汰过渡）", live, maxSocks5UDPRelaysPerAssoc)
	}
}

// 空闲的中继必须被回收：长连关联不能被陈旧的目标占满名额。
func TestSocks5UDPRelayIdleReaped(t *testing.T) {
	eng := NewEngine()
	defer eng.Close()
	eng.udpRelayIdle, eng.udpReapTick = 80*time.Millisecond, 20*time.Millisecond // 启动代理前设置
	if err := eng.StartResidentMixedProxy("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", eng.GetState().Listen, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var rep [12]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("UDP ASSOCIATE failed: %v rep=%v", err, rep)
	}
	raddr := net.UDPAddr{IP: net.IP(rep[6:10]), Port: int(binary.BigEndian.Uint16(rep[10:12]))}
	sink, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	defer sink.Close()
	sp := sink.LocalAddr().(*net.UDPAddr).Port
	u, _ := net.DialUDP("udp4", nil, &raddr)
	defer u.Close()
	for i := 0; i < 5; i++ {
		_, _ = u.Write([]byte{0, 0, 0, 1, 127, 0, 0, byte(1 + i), byte(sp >> 8), byte(sp), byte(i)})
	}
	deadline := time.Now().Add(2 * time.Second)
	for eng.socksUDPRelays.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if eng.socksUDPRelays.Load() == 0 {
		t.Fatal("中继没有建立，测试无效")
	}
	for eng.socksUDPRelays.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := eng.socksUDPRelays.Load(); n != 0 {
		t.Fatalf("空闲中继未被回收: 剩余 %d", n)
	}

}
