// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2025 Aero AI System

package edge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func (g *DialGuard) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	return g.DialTimeoutFor("", network, address, timeout)
}

func TestDialGuard_WarpToggle_RaceSafety(t *testing.T) {
	dg := NewDialGuard(128)
	dg.AllowLocal = true
	defer dg.Close()

	// Spin up a mock local target server
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	targetAddr := ln.Addr().String()

	var wg sync.WaitGroup
	stopCh := make(chan struct{})

	// 1. Toggler goroutine dynamically flipping SetWarpProxy
	wg.Add(1)
	go func() {
		defer wg.Done()
		toggle := false
		for {
			select {
			case <-stopCh:
				return
			default:
				if toggle {
					dg.SetWarpProxy("127.0.0.1:40000", false)
				} else {
					dg.SetWarpProxy("", false)
				}
				toggle = !toggle
				time.Sleep(2 * time.Millisecond)
			}
		}
	}()

	// 2. 50 concurrent dialing goroutines
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				c, err := dg.DialTimeout("tcp", targetAddr, 100*time.Millisecond)
				if err == nil {
					_ = c.Close()
				}
				_, _, _, _ = dg.GetWarpStatus()
			}
		}()
	}

	// Let them run concurrently under -race
	time.Sleep(300 * time.Millisecond)
	close(stopCh)
	wg.Wait()
}

// 域名不再特殊对待（AI 域名名单已删除，ADR-0033）：接管模式下任何域名在代理故障时都回落直连；
// 旧“仅 AI”配置（all=false）按关闭处理，任何域名都直连，不碰代理。
func TestDialGuard_NoDomainSpecialCasing(t *testing.T) {
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	var proxyHits atomic.Int32
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			proxyHits.Add(1)
			_ = c.Close()
		}
	}()

	dg := NewDialGuard(64)
	defer dg.Close()
	dg.AllowLocal = true
	dg.lookupIP = staticPublicResolver

	// all=false（旧“仅 AI”）：按关闭处理，连代理都不碰
	dg.SetWarpProxy(proxyLn.Addr().String(), false)
	c, err := dg.DialTimeout("tcp", targetLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("all=false 应直连: %v", err)
	}
	_ = c.Close()
	if proxyHits.Load() != 0 {
		t.Fatalf("all=false 不应连接代理，实际 %d 次", proxyHits.Load())
	}
}

// 带尾点的域名写法（"evil.test."）同样要过目的地址检查：解析到内网/元数据地址的一律拒绝，大小写不影响。
func TestDialGuard_TrailingDotFQDNStillChecked(t *testing.T) {
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	var proxyHits atomic.Int32
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			proxyHits.Add(1)
			_ = c.Close()
		}
	}()
	dg := NewDialGuard(64)
	defer dg.Close()
	dg.AllowLocal = false
	dg.lookupIP = func(_ context.Context, host string) ([]net.IPAddr, error) {
		if host == "meta.evil.test" {
			return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
		}
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	dg.SetWarpProxy(proxyLn.Addr().String(), true)
	for _, target := range []string{"meta.evil.test.:443", "META.Evil.TEST.:443", "meta.evil.test:443"} {
		conn, err := dg.DialTimeout("tcp", target, 300*time.Millisecond)
		if conn != nil {
			_ = conn.Close()
			t.Fatalf("SECURITY VIOLATION: %s 解析到元数据地址却被放行", target)
		}
		if !errors.Is(err, errBlockedTarget) {
			t.Fatalf("%s: 期望 errBlockedTarget，实际 %v", target, err)
		}
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("被拒绝的目标不应到达代理，实际 %d 次", proxyHits.Load())
	}
}

func TestDialGuard_ConcurrentSetWarpProxy_RaceFree(t *testing.T) {
	dg := NewDialGuard(64)
	defer dg.Close()

	var wg sync.WaitGroup
	const callers = 20
	const iters = 100

	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < iters; j++ {
				if id%2 == 0 {
					dg.SetWarpProxy(fmt.Sprintf("127.0.0.1:%d", 40000+id), false)
				} else {
					dg.SetWarpProxy("", true)
				}
				_, _, _, _ = dg.GetWarpStatus()
			}
		}(i)
	}
	wg.Wait()
}

// WARP 开关持久化（ADR-0012 第 6 条）：开启写入 warp_proxy/warp_all，关闭显式写空，重启后保持。
func TestSetWarpEgressPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "edge.json")
	if err := os.WriteFile(path, []byte(`{"domain":"n.example","listen":":2083"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: ServerConfig{ConfigPath: path, Domain: "n.example", Listen: ":2083"}, dialGuard: NewDialGuard(4)}
	defer s.dialGuard.Close()
	read := func() map[string]any {
		var m map[string]any
		b, err := os.ReadFile(path)
		if err == nil {
			err = json.Unmarshal(b, &m)
		}
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if err := s.SetWarpEgress(true, false); err != nil {
		t.Fatal(err)
	}
	if m := read(); m["warp_proxy"] != warpLocalProxy || m["warp_all"] != false || m["listen"] != ":2083" {
		t.Fatalf("after enable: %v", m)
	}
	if proxy, all, enabled, _ := s.dialGuard.GetWarpStatus(); !enabled || proxy != warpLocalProxy || all {
		t.Fatalf("dial guard not updated: proxy=%q all=%v enabled=%v", proxy, all, enabled)
	}
	if err := s.SetWarpEgress(false, true); err != nil {
		t.Fatal(err)
	}
	if m := read(); m["warp_proxy"] != "" || m["warp_all"] != false {
		t.Fatalf("after disable: %v", m)
	}
	if _, _, enabled, _ := s.dialGuard.GetWarpStatus(); enabled {
		t.Fatal("dial guard still routes via WARP after disable")
	}
}

// edge 不再安装或卸载 WARP：旧接口返回 410 与操作说明。
func TestConsoleWarpInstallEndpointsGone(t *testing.T) {
	dir := t.TempDir()
	accts := OpenAdminAccountStore(dir)
	if _, _, err := accts.Init(); err != nil {
		t.Fatal(err)
	}
	acct, err := accts.Load()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := NewConsoleSessions(dir, accts)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := sess.Issue(acct)
	if err != nil {
		t.Fatal(err)
	}
	h := NewConsoleHandler("console_key_0123456789", nil, nil, nil, nil, nil, nil, nil)
	h.SetSessions(sess, accts)
	for _, path := range []string{"/console/api/warp/install", "/console/api/warp/uninstall", "/console/api/warp/logs"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		if !h.TryServe(rec, req) {
			t.Fatalf("%s not handled", path)
		}
		if rec.Code != http.StatusGone || !strings.Contains(rec.Body.String(), "官方") {
			t.Errorf("%s = %d %s, want 410 with guidance", path, rec.Code, rec.Body.String())
		}
	}
}
