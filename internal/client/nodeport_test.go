// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func noPortApplied(t *testing.T) *Applied {
	t.Helper()
	s := &Subscription{Servers: []ServerConfig{{Address: "n.example.com", Token: "tok", SNI: "n.example.com", Protocol: "connect-ip", IP: "203.0.113.9"}}}
	if err := s.ValidateAndNormalize(); err != nil {
		t.Fatal(err)
	}
	a, err := ApplySubscription(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// 试通的端口按主机名存盘，下次应用订阅直接用；候选端口里仍有 443，节点换回去能再匹配上。
func TestRememberedPortAppliesToSubscription(t *testing.T) {
	t.Setenv("AERO_DATA_DIR", t.TempDir())
	if a := noPortApplied(t); a.Servers[0].Address != "n.example.com:443" {
		t.Fatalf("没有记录时应为 443: %s", a.Servers[0].Address)
	}
	rememberNodePort("N.example.com:2083", 2083)
	a := noPortApplied(t)
	const addr = "n.example.com:2083"
	if a.Servers[0].Address != addr || a.Tokens[addr] != "tok" || a.IPs[addr] != "203.0.113.9" {
		t.Fatalf("记住的端口没有用上: %+v", a)
	}
	alts := a.AltPorts[addr]
	if !slices.Contains(alts, 443) || slices.Contains(alts, 2083) || len(alts) != len(StandardCandidatePorts) {
		t.Fatalf("候选端口 = %v", alts)
	}

	rememberNodePort("n.example.com:443", 443) // 节点换回 443
	if a := noPortApplied(t); a.Servers[0].Address != "n.example.com:443" {
		t.Fatalf("换回 443 后仍是 %s", a.Servers[0].Address)
	}
}

// 表外端口不记；订阅明确给了别的端口时照订阅的来；记录损坏时按缺省端口走。
func TestRememberedPortLimits(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AERO_DATA_DIR", dir)
	rememberNodePort("n.example.com:51234", 51234)
	if _, err := os.Stat(filepath.Join(dir, nodePortsFile)); !os.IsNotExist(err) {
		t.Fatalf("表外端口不应落盘: %v", err)
	}
	rememberNodePort("n.example.com:2083", 2083)
	if addr, alts := withRememberedPort("n.example.com:8443", []int{443}); addr != "n.example.com:8443" || !reflect.DeepEqual(alts, []int{443}) {
		t.Fatalf("明确端口被改写: %s %v", addr, alts)
	}
	for _, content := range []string{"{broken", "null"} {
		if err := os.WriteFile(filepath.Join(dir, nodePortsFile), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if a := noPortApplied(t); a.Servers[0].Address != "n.example.com:443" {
			t.Fatalf("记录为 %q 时应走缺省端口: %s", content, a.Servers[0].Address)
		}
		rememberNodePort("n.example.com:2083", 2083) // 坏记录之上仍能写入（自愈），不崩
		if got := rememberedPort("n.example.com"); got != 2083 {
			t.Fatalf("记录为 %q 后写不进: %d", content, got)
		}
	}
}

// 刷新订阅后活动地址与订阅里的地址一致：节点列表标得出当前节点，重连取得到候选端口。
func TestRefreshKeepsActiveAddressInStep(t *testing.T) {
	t.Setenv("AERO_DATA_DIR", t.TempDir())
	eng := NewEngine()
	defer eng.Close()
	if err := eng.Apply(noPortApplied(t)); err != nil {
		t.Fatal(err)
	}
	// 节点实际在 2083，之后又改到 8443：每次拨通都记下，下一次刷新订阅跟上
	for _, port := range []int{2083, 8443, 443} {
		rememberNodePort("n.example.com:0", port)
		if err := eng.Apply(noPortApplied(t)); err != nil {
			t.Fatal(err)
		}
		eng.mu.RLock()
		active, alts := eng.activeAddr, eng.appliedSub.AltPorts[eng.activeAddr]
		eng.mu.RUnlock()
		list := eng.GetNodes()
		if len(alts) == 0 || len(list) != 1 || !list[0].Active {
			t.Fatalf("port %d: active=%s alts=%v nodes=%+v", port, active, alts, list)
		}
		if got := getActiveEdgeAltPorts(); !reflect.DeepEqual(got, alts) {
			t.Fatalf("port %d: 重连用的候选端口 = %v, want %v", port, got, alts)
		}
	}
}

// tcpOpenOn 让物理拨号只有 open 端口的 TCP 连得上。
func tcpOpenOn(t *testing.T, open *atomic.Int32) {
	t.Helper()
	SetPhysicalDialerHook(func(_ context.Context, _, addr string) (net.Conn, error) {
		if _, p, _ := net.SplitHostPort(addr); p != strconv.Itoa(int(open.Load())) {
			return nil, errors.New("connection refused")
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})
	t.Cleanup(func() { SetPhysicalDialerHook(nil) })
}

// 真实走一遍 Dial：QUIC 胜出的未必是主端口（节点在整张表上收 UDP），记下的必须是 TCP 通的那个；
// 节点换了主端口后重新匹配。
func TestDialRecordsNodeMainPort(t *testing.T) {
	t.Setenv("AERO_DATA_DIR", t.TempDir())
	ln, err := quic.ListenAddr("127.0.0.1:0", dialLeakTestTLS(t), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { <-c.Context().Done() }()
		}
	}()
	// QUIC 总是 2083 胜出（443 这次慢了或被丢）
	setQUICRaceDialHookForTest(func(ctx context.Context, port int) (*quic.Conn, error) {
		if port != 2083 {
			return nil, errors.New("timeout")
		}
		return quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true})
	})
	defer setQUICRaceDialHookForTest(nil)
	var tcp atomic.Int32
	tcpOpenOn(t, &tcp)

	dial := func() {
		t.Helper()
		cfg := DefaultTransportConfig("n.example.com:443", "n.example.com")
		cfg.TLSConfig = &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}
		cfg.RemoteUDPAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
		cfg.AltPorts = []int{2083}
		cfg.PacketConnFactory = func(context.Context, string) (net.PacketConn, error) { return net.ListenPacket("udp4", "127.0.0.1:0") }
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cl, err := Dial(ctx, cfg)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		_ = cl.Close()
	}
	settled := func(want int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			nodePortsMu.Lock()
			busy := len(nodePortChecks) > 0
			nodePortsMu.Unlock()
			if !busy {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("端口确认协程没有退出")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got := rememberedPort("n.example.com"); got != want {
			t.Fatalf("记录 = %d, want %d", got, want)
		}
	}

	for _, step := range []struct{ main, want int }{
		{443, 0},     // 主端口 443：2083 只是 UDP 备用端口，不能记
		{8443, 8443}, // 节点主端口 8443：胜出的 2083 不通 TCP，按表找到
		{2083, 2083},
		{443, 0}, // 换回 443：删掉记录
		{8443, 8443},
		{0, 8443}, // TCP 全部连不上：保留原记录
	} {
		tcp.Store(int32(step.main))
		dial()
		settled(step.want)
	}
}

// 界面上点的是当前节点的旧端口：不算换节点。
func TestSwitchToStalePortOfActiveNodeIsNoop(t *testing.T) {
	t.Setenv("AERO_DATA_DIR", t.TempDir())
	eng := NewEngine()
	defer eng.Close()
	rememberNodePort("n.example.com:2083", 2083)
	if err := eng.Apply(noPortApplied(t)); err != nil {
		t.Fatal(err)
	}
	if err := eng.SwitchActiveNode("n.example.com:443"); err != nil {
		t.Fatal(err)
	}
	eng.mu.RLock()
	defer eng.mu.RUnlock()
	if eng.activeAddr != "n.example.com:2083" {
		t.Fatalf("activeAddr = %s", eng.activeAddr)
	}
}
