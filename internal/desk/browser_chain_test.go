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
