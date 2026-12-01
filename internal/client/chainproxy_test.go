// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func startOneConnServer(t *testing.T, fn func(net.Conn)) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			fn(c)
		}
	}()
	h, ps, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(ps)
	return h, p
}

func TestParseChainProxyString(t *testing.T) {
	valid := []struct {
		raw, protocol, host string
		port                int
		user, pass          string
	}{
		{"127.0.0.1:8080", "http", "127.0.0.1", 8080, "", ""},
		{"socks5://192.168.1.1:1080", "socks5", "192.168.1.1", 1080, "", ""},
		{"user:pass@10.0.0.1:8888", "http", "10.0.0.1", 8888, "user", "pass"},
		{"1.2.3.4:9999:admin:secret", "http", "1.2.3.4", 9999, "admin", "secret"},
		{"admin:secret:1.2.3.4:9999", "http", "1.2.3.4", 9999, "admin", "secret"},
		{"socks5h://u1:p1@proxy.example.com", "socks5", "proxy.example.com", 1080, "u1", "p1"},
		{"socks://10.0.0.2", "socks5", "10.0.0.2", 1080, "", ""},
		{"http://u1:p1@10.0.0.3", "http", "10.0.0.3", 8080, "u1", "p1"},
	}
	for _, tc := range valid {
		cfg, err := ParseChainProxyString(tc.raw)
		if err != nil {
			t.Fatalf("ParseChainProxyString(%q): %v", tc.raw, err)
		}
		if cfg.Protocol != tc.protocol || cfg.Host != tc.host || cfg.Port != tc.port || cfg.Username != tc.user || cfg.Password != tc.pass || !cfg.Enabled {
			t.Fatalf("ParseChainProxyString(%q)=%+v", tc.raw, cfg)
		}
	}
	for _, raw := range []string{"", "   ", "host:notport:user:pass", "1.2.3.4:0", "1.2.3.4:70000", "https://1.2.3.4:443", "1.2.3.4:9999:user:pa:ss", "ftp://1.2.3.4:21", "onlyhost"} {
		if cfg, err := ParseChainProxyString(raw); err == nil {
			t.Errorf("ParseChainProxyString(%q) unexpectedly succeeded: %+v", raw, cfg)
		}
	}
}

func TestHTTPConnectHandshake_PreservesTrailingBytes(t *testing.T) {
	h, p := startOneConnServer(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		for l, err := br.ReadString('\n'); err == nil && l != "\r\n" && l != "\n"; l, err = br.ReadString('\n') {
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\nTRAILING_PAYLOAD"))
	})
	conn, err := net.Dial("tcp", net.JoinHostPort(h, strconv.Itoa(p)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := httpConnectHandshake(context.Background(), conn, "example.com:443", "u", "p"); err != nil {
		t.Fatalf("httpConnectHandshake: %v", err)
	}
	if got, err := io.ReadAll(conn); err != nil || string(got) != "TRAILING_PAYLOAD" {
		t.Fatalf("trailing bytes lost: got %q err=%v", string(got), err)
	}
}

func TestEngineDialTCP_ChainProxy(t *testing.T) {
	t.Setenv("AERO_DATA_DIR", t.TempDir())
	var vpsCalls, chainCalls atomic.Int32
	eng := &Engine{
		splitEngine: NewSplitEngine(),
		vpsDial: func(ctx context.Context, target string) (net.Conn, error) {
			vpsCalls.Add(1)
			c1, c2 := net.Pipe()
			go func() { _, _ = c2.Write([]byte("VIA_VPS")); _ = c2.Close() }()
			return c1, nil
		},
	}
	eng.ensureChain().dialUpstream = func(ctx context.Context, addr string) (net.Conn, error) {
		chainCalls.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}

	// 1. 关闭时不走链式，走 VPS
	c, err := eng.DialTCP(context.Background(), "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(c)
	_ = c.Close()
	if string(b) != "VIA_VPS" || vpsCalls.Load() != 1 || chainCalls.Load() != 0 {
		t.Fatalf("disabled branch: data=%q vps=%d chain=%d", b, vpsCalls.Load(), chainCalls.Load())
	}

	// 2. 假 SOCKS5 网关：保留域名原样
	socksTargetCh := make(chan string, 1)
	sh, sp := startOneConnServer(t, func(conn net.Conn) {
		buf := make([]byte, 256)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte{0x05, 0x02})
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte{0x01, 0x00})
		if n, _ := conn.Read(buf); n > 7 && buf[3] == 0x03 {
			dl := int(buf[4])
			socksTargetCh <- string(buf[5:5+dl]) + ":" + strconv.Itoa(int(binary.BigEndian.Uint16(buf[5+dl:7+dl])))
		}
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
		_, _ = conn.Write([]byte("OK_SOCKS5"))
	})
	if err := eng.SetChainProxyConfig(ChainProxyConfig{Enabled: true, Protocol: "socks5", Host: sh, Port: sp, Username: "u", Password: "p"}); err != nil {
		t.Fatal(err)
	}

	// 2a. DIRECT（本机回环）不进链式
	dh, dp := startOneConnServer(t, func(conn net.Conn) { _, _ = conn.Write([]byte("DIRECT_OK")) })
	dc, err := eng.DialTCP(context.Background(), net.JoinHostPort(dh, strconv.Itoa(dp)))
	if err != nil {
		t.Fatal(err)
	}
	db, _ := io.ReadAll(dc)
	_ = dc.Close()
	if string(db) != "DIRECT_OK" || chainCalls.Load() != 0 {
		t.Fatalf("DIRECT mismatch: %q chainCalls=%d", db, chainCalls.Load())
	}

	// 2b. 非直连域名走 SOCKS5 链式
	sc, err := eng.DialTCP(context.Background(), "domain.example.net:443")
	if err != nil {
		t.Fatal(err)
	}
	sb, _ := io.ReadAll(sc)
	_ = sc.Close()
	if tgt := <-socksTargetCh; string(sb) != "OK_SOCKS5" || tgt != "domain.example.net:443" || vpsCalls.Load() != 1 {
		t.Fatalf("SOCKS5 chain: sb=%q target=%q vps=%d", sb, tgt, vpsCalls.Load())
	}

	// 3. 假 HTTP CONNECT 网关
	hh, hp := startOneConnServer(t, func(conn net.Conn) {
		br := bufio.NewReader(conn)
		for l, err := br.ReadString('\n'); err == nil && l != "\r\n"; l, err = br.ReadString('\n') {
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\nOK_HTTP"))
	})
	if err := eng.SetChainProxyConfig(ChainProxyConfig{Enabled: true, Protocol: "http", Host: hh, Port: hp}); err != nil {
		t.Fatal(err)
	}
	hc, err := eng.DialTCP(context.Background(), "web.example.net:8443")
	if err != nil {
		t.Fatal(err)
	}
	hb, _ := io.ReadAll(hc)
	_ = hc.Close()
	if string(hb) != "OK_HTTP" || vpsCalls.Load() != 1 {
		t.Fatalf("HTTP chain: hb=%q vps=%d", hb, vpsCalls.Load())
	}

	// 4. 网关不可达 + 握手超时（缩短超时）：均报错且绝不回落 VPS
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ch, cps, err := net.SplitHostPort(closedLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cp, err := strconv.Atoi(cps)
	if err != nil {
		t.Fatal(err)
	}
	_ = closedLn.Close()
	if err := eng.SetChainProxyConfig(ChainProxyConfig{Enabled: true, Protocol: "http", Host: ch, Port: cp}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.DialTCP(context.Background(), "fail.example.net:443"); err == nil || vpsCalls.Load() != 1 {
		t.Fatalf("unreachable gateway: err=%v vps=%d", err, vpsCalls.Load())
	}

	oldTO := chainHandshakeTimeout
	chainHandshakeTimeout = 80 * time.Millisecond
	defer func() { chainHandshakeTimeout = oldTO }()
	gh, gp := startOneConnServer(t, func(conn net.Conn) { time.Sleep(400 * time.Millisecond) })
	if err := eng.SetChainProxyConfig(ChainProxyConfig{Enabled: true, Protocol: "socks5", Host: gh, Port: gp}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.DialTCP(context.Background(), "hang.example.net:443"); err == nil || vpsCalls.Load() != 1 {
		t.Fatalf("hang timeout: err=%v vps=%d", err, vpsCalls.Load())
	}
}

func TestChainProxyConfigAPI_PasswordRedactedAndAtomic(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AERO_DATA_DIR", dir)
	eng := &Engine{splitEngine: NewSplitEngine()}

	pub, err := eng.UpdateChainProxyConfig(ChainProxyUpdateRequest{Enabled: true, Raw: "1.2.3.4:1080:alice:TOP_SECRET"})
	if err != nil {
		t.Fatal(err)
	}
	rawJSON, err := json.Marshal(pub)
	if err != nil || strings.Contains(string(rawJSON), "TOP_SECRET") || !pub.PasswordSet {
		t.Fatalf("public config leaked or missing password_set: err=%v json=%s", err, rawJSON)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(filepath.Join(dir, "chain_proxy.json")); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("chain_proxy.json stat err=%v mode=%v", err, info.Mode().Perm())
		}
	}

	pub2, err := eng.UpdateChainProxyConfig(ChainProxyUpdateRequest{Enabled: false, Protocol: "http", Host: "1.2.3.4", Port: 1080, Username: "alice"})
	if err != nil || !pub2.PasswordSet || eng.GetChainProxyConfig().Password != "TOP_SECRET" {
		t.Fatalf("omitting password should keep old password: pub=%+v err=%v", pub2, err)
	}
	// A4: 主机/端口/协议变更且未传 password 时必须清空旧密码，防止把旧网关密码发往新网关。
	pubChanged, err := eng.UpdateChainProxyConfig(ChainProxyUpdateRequest{Enabled: false, Protocol: "http", Host: "9.9.9.9", Port: 1080, Username: "alice"})
	if err != nil || pubChanged.PasswordSet || eng.GetChainProxyConfig().Password != "" {
		t.Fatalf("changing host without password must clear old password: pub=%+v err=%v", pubChanged, err)
	}
	if _, err := eng.UpdateChainProxyConfig(ChainProxyUpdateRequest{Enabled: true, Protocol: "http", Host: "", Port: 99999}); err == nil || eng.GetChainProxyConfig().Host != "9.9.9.9" {
		t.Fatalf("invalid config should reject cleanly: err=%v", err)
	}
	empty := ""
	pub3, err := eng.UpdateChainProxyConfig(ChainProxyUpdateRequest{Enabled: true, Protocol: "http", Host: "9.9.9.9", Port: 1080, Password: &empty})
	if err != nil || pub3.PasswordSet || eng.GetChainProxyConfig().Password != "" {
		t.Fatalf("explicit empty password should clear: pub=%+v", pub3)
	}

	badBytes, err := json.Marshal(ChainProxyConfig{Enabled: true, Protocol: "https", Host: "bad", Port: 443, Password: "LEAK"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "chain_proxy.json"), badBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(orig)
	eng2 := &Engine{splitEngine: NewSplitEngine()}
	eng2.loadChainProxyConfig()
	if eng2.GetChainProxyConfig().Enabled || strings.Contains(logBuf.String(), "LEAK") {
		t.Fatalf("invalid load: enabled=%v log=%q", eng2.GetChainProxyConfig().Enabled, logBuf.String())
	}
}

func TestResidentDialTimeout_ChainProxy(t *testing.T) {
	t.Setenv("AERO_DATA_DIR", t.TempDir())
	oldBase, oldChain := residentBaseDialTimeout, chainHandshakeTimeout
	residentBaseDialTimeout, chainHandshakeTimeout = 100*time.Millisecond, time.Second
	t.Cleanup(func() { residentBaseDialTimeout, chainHandshakeTimeout = oldBase, oldChain })

	eng := NewEngine()
	defer eng.Close()
	if eng.residentDialTimeout() != residentBaseDialTimeout {
		t.Fatalf("disabled timeout = %v", eng.residentDialTimeout())
	}
	eng.ensureChain().dialUpstream = func(ctx context.Context, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	eng.vpsDial = func(ctx context.Context, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for c, err := ln.Accept(); err == nil; c, err = ln.Accept() {
			go func(conn net.Conn) {
				defer conn.Close()
				time.Sleep(400 * time.Millisecond) // 大于基础超时(100ms)、远小于基础+链式超时(1.1s)：并发负载下仍有 600ms+ 余量
				var b [256]byte
				_, _ = conn.Read(b[:])
				_, _ = conn.Write([]byte{0x05, 0x00})
				_, _ = conn.Read(b[:])
				_, _ = conn.Write([]byte("\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50SLOW_GW_OK"))
			}(c)
		}
	}()
	gh, gpStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	gp, err := strconv.Atoi(gpStr)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.StartResidentMixedProxy("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	dialProxy := func(socks bool) bool {
		c, err := net.DialTimeout("tcp", eng.GetState().Listen, time.Second)
		if err != nil {
			return false
		}
		defer c.Close()
		br := bufio.NewReader(c) // 全程用同一个 reader：TCP 分段不同，数据可能已被 reader 预读
		if socks {
			_, _ = c.Write([]byte("\x05\x01\x00\x05\x01\x00\x03\x0bexample.com\x01\xbb"))
			var resp [12]byte
			if _, err := io.ReadFull(br, resp[:]); err != nil || resp[3] != 0x00 {
				return false
			}
		} else {
			_, _ = c.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
			status, err := br.ReadString('\n')
			if err != nil || !strings.Contains(status, "200") {
				return false
			}
			for { // 读完响应头（到空行），其后才是隧道数据
				line, err := br.ReadString('\n')
				if err != nil {
					return false
				}
				if line == "\r\n" {
					break
				}
			}
		}
		all, err := io.ReadAll(br)
		return err == nil && string(all) == "SLOW_GW_OK"
	}
	if err := eng.SetChainProxyConfig(ChainProxyConfig{Enabled: true, Protocol: "socks5", Host: gh, Port: gp}); err != nil {
		t.Fatal(err)
	}
	if eng.residentDialTimeout() != residentBaseDialTimeout+chainHandshakeTimeout || !dialProxy(true) || !dialProxy(false) {
		t.Fatal("enabled chain proxy failed timeout check")
	}
	if err := eng.SetChainProxyConfig(ChainProxyConfig{Enabled: false, Protocol: "socks5", Host: gh, Port: gp}); err != nil {
		t.Fatal(err)
	}
	if eng.residentDialTimeout() != residentBaseDialTimeout {
		t.Fatalf("disabled timeout with non-nil chain = %v, want %v", eng.residentDialTimeout(), residentBaseDialTimeout)
	}
	if dialProxy(true) || dialProxy(false) {
		t.Fatal("disabled chain proxy unexpectedly succeeded")
	}
}

func TestApplyHandshakeDeadline_CanceledBeforeCleanupReturnsErr(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cleanup, err := applyHandshakeDeadline(ctx, c1)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	var buf [1]byte
	_, _ = c2.Read(buf[:]) // 等待 AfterFunc 关闭 c1，确保 stop() 返回 false
	if err := cleanup(); !errors.Is(err, context.Canceled) {
		t.Fatalf("cleanup() = %v, want context.Canceled", err)
	}
}
