// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// connectProxy 起一个 HTTP CONNECT 代理；auth 非空时要求 Basic 认证。hits 统计成功建立的隧道数。
func connectProxy(t *testing.T, auth string, hits *atomic.Int64) (addr string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var wg sync.WaitGroup
	t.Cleanup(wg.Wait)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				if auth != "" && req.Header.Get("Proxy-Authorization") != auth {
					_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
					return
				}
				up, err := net.DialTimeout("tcp", req.Host, 3*time.Second)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer up.Close()
				hits.Add(1)
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	a := ln.Addr().(*net.TCPAddr)
	return a.String(), a.Port
}

func basic(u, p string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p)) }

// 住宅 IP 经系统代理链式：浏览器 → 中继 → 系统代理(需认证) → 住宅代理(需认证) → 目标；两跳都要经过，上一跳账密错误时报“系统代理”。
func TestBrowserEgressChainViaSystemProxy(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer site.Close()
	sh, sp, _ := net.SplitHostPort(strings.TrimPrefix(site.URL, "http://"))
	spn, _ := strconv.Atoi(sp)

	var viaSys, viaRes atomic.Int64
	_, resPort := connectProxy(t, basic("u", "p"), &viaRes)
	_, sysPort := connectProxy(t, basic("sys", "pw"), &viaSys)

	ports := NewBrowserPorts(func() string { return "" }, nil)
	open := func(sysPass string) (*BrowserEgressHandle, error) {
		return ports.OpenEgress(BrowserEgress{
			Mode: BrowserEgressCustom, Protocol: "http", Host: "127.0.0.1", Port: resPort, Username: "u", Password: "p",
			Chain: BrowserChainSystem, ChainHop: BrowserHop{Scheme: "http", Host: "127.0.0.1", Port: sysPort, Username: "sys", Password: sysPass},
		})
	}
	h, err := open("pw")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.relay.checkUpstream(ctx, sh, spn); err != nil {
		t.Fatalf("链式连通检查应通过: %v", err)
	}
	if viaSys.Load() == 0 || viaRes.Load() == 0 {
		t.Fatalf("两跳都应被经过: sys=%d res=%d", viaSys.Load(), viaRes.Load())
	}

	bad, err := open("wrong")
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	err = bad.relay.checkUpstream(ctx, sh, spn)
	if err == nil || !strings.Contains(err.Error(), "系统代理") {
		t.Fatalf("上一跳认证失败应指出是系统代理这一跳: %v", err)
	}
}

// 住宅代理账密错误：连通检查报认证失败（而不是笼统的超时）。
func TestBrowserEgressCheckReportsResidentialAuthFailure(t *testing.T) {
	var hits atomic.Int64
	_, port := connectProxy(t, basic("u", "p"), &hits)
	h, err := NewBrowserPorts(func() string { return "" }, nil).OpenEgress(BrowserEgress{
		Mode: BrowserEgressCustom, Protocol: "http", Host: "127.0.0.1", Port: port, Username: "u", Password: "bad"})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.relay.checkUpstream(ctx, "127.0.0.1", 9); err == nil || !strings.Contains(err.Error(), "认证") {
		t.Fatalf("应报认证失败: %v", err)
	}
}

func (r *browserRelay) checkUpstream(ctx context.Context, host string, port int) error {
	c, err := r.dialUpstream(ctx, host, port)
	if err != nil {
		return err
	}
	_ = c.Close()
	return nil
}

// 有的 SOCKS5 网关对任何目标都先回“成功”，之后并不转发：只验证建隧道会误判“通”，数据往返检查必须能识破。
func TestCheckRoundTripCatchesLazySocksGateway(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 3)
				if _, err := io.ReadFull(c, b); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				hdr := make([]byte, 4)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				switch hdr[3] {
				case 1:
					_, _ = io.CopyN(io.Discard, c, 4+2)
				case 3:
					l := make([]byte, 1)
					_, _ = io.ReadFull(c, l)
					_, _ = io.CopyN(io.Discard, c, int64(l[0])+2)
				}
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}) // 成功，但之后什么都不转发
				time.Sleep(3 * time.Second)
			}()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	h, err := NewBrowserPorts(func() string { return "" }, nil).OpenEgress(BrowserEgress{Mode: BrowserEgressCustom, Protocol: "socks5", Host: "127.0.0.1", Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	if err := h.relay.checkUpstream(ctx, "1.2.3.4", 80); err != nil {
		t.Fatalf("只建隧道时这种网关看起来是通的（这正是误判来源）: %v", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel2()
	err = h.relay.checkRoundTrip(ctx2, "1.2.3.4", 80)
	if err == nil || !strings.Contains(err.Error(), "没有收到数据") {
		t.Fatalf("数据往返检查应识破并说明原因: %v", err)
	}
}

// 正常转发的代理：数据往返检查通过。
func TestCheckRoundTripPassesThroughRealProxy(t *testing.T) {
	site, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	go func() {
		for {
			c, err := site.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 64)
				_, _ = c.Read(b)
				_, _ = io.WriteString(c, "HTTP/1.0 200 OK\r\n\r\n")
			}()
		}
	}()
	sp := site.Addr().(*net.TCPAddr).Port
	var hits atomic.Int64
	_, proxyPort := connectProxy(t, "", &hits)
	h, err := NewBrowserPorts(func() string { return "" }, nil).OpenEgress(BrowserEgress{Mode: BrowserEgressCustom, Protocol: "http", Host: "127.0.0.1", Port: proxyPort})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := h.relay.checkRoundTrip(ctx, "127.0.0.1", sp); err != nil {
		t.Fatalf("正常代理应通过: %v", err)
	}
}
