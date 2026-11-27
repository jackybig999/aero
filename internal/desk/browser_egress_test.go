// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestBrowserNormalizeEgressMode(t *testing.T) {
	ok := map[string]string{
		"aero": "aero", "AERO": "aero", " custom ": "custom", "direct": "direct",
		"system": "system", "vpn": "system", "sys": "system",
	}
	for in, want := range ok {
		got, err := BrowserNormalizeEgressMode(in)
		if err != nil || got != want {
			t.Errorf("%q → %q, %v；期望 %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "  ", "socks", "Aero Proxy", "none"} {
		if _, err := BrowserNormalizeEgressMode(in); err == nil || !strings.Contains(err.Error(), "DESK_EGRESS_MODE_UNKNOWN") {
			t.Errorf("%q 应以 DESK_EGRESS_MODE_UNKNOWN 拒绝，得到 %v", in, err)
		}
	}
}

func TestBrowserOpenEgressDirectAndSystem(t *testing.T) {
	p := NewBrowserPorts(nil, nil)
	h, err := p.OpenEgress(BrowserEgress{Mode: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if _, _, ok := h.LocalProxy(); ok {
		t.Fatal("direct 不应有本地代理")
	}
	if f := h.ExtraFlags(); len(f) != 1 || f[0] != "--no-proxy-server" {
		t.Fatalf("direct 的附加参数 = %v", f)
	}
	h2, err := p.OpenEgress(BrowserEgress{Mode: "vpn"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := h2.LocalProxy(); ok || len(h2.ExtraFlags()) != 0 {
		t.Fatal("system 不应有本地代理与附加参数")
	}
	h2.Close()
	h2.Close() // 重复 Close 安全
	var nilH *BrowserEgressHandle
	nilH.Close()
}

func TestBrowserOpenEgressRejectsUnknownMode(t *testing.T) {
	if _, err := NewBrowserPorts(nil, nil).OpenEgress(BrowserEgress{Mode: "weird"}); err == nil {
		t.Fatal("未知模式必须拒绝，而不是直连")
	}
}

func TestBrowserOpenEgressAeroFailClosed(t *testing.T) {
	// 没有地址。
	_, err := NewBrowserPorts(func() string { return "" }, nil).OpenEgress(BrowserEgress{Mode: "aero"})
	if err == nil || !strings.Contains(err.Error(), "DESK_AERO_PROXY_UNAVAILABLE") {
		t.Fatalf("无地址: %v", err)
	}
	// 地址存在但没人监听。
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	dead := ln.Addr().String()
	_ = ln.Close()
	_, err = NewBrowserPorts(func() string { return dead }, nil).OpenEgress(BrowserEgress{Mode: "aero"})
	if err == nil || !strings.Contains(err.Error(), "DESK_AERO_PROXY_UNAVAILABLE") {
		t.Fatalf("端口无监听: %v", err)
	}
	// 未装配依赖（nil ports）。
	var nilPorts *BrowserPorts
	if _, err := nilPorts.OpenEgress(BrowserEgress{Mode: "aero"}); err == nil {
		t.Fatal("未装配时 aero 必须拒绝")
	}
}

func TestBrowserOpenEgressAeroTunnelsThroughLocalProxy(t *testing.T) {
	echo, _ := relayTestEcho(t)
	rec := &relayTestRec{}
	// Aero 本地代理不要求认证：用 relayTestNoAuth 补上假上游 handler 期望的空账密头。
	srv := httptest.NewServer(relayTestNoAuth(relayTestHTTPHandler(echo, "", "", rec)))
	t.Cleanup(srv.Close)

	p := NewBrowserPorts(func() string { return srv.Listener.Addr().String() }, nil)
	h, err := p.OpenEgress(BrowserEgress{Mode: "aero"})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	host, port, ok := h.LocalProxy()
	if !ok || host != "127.0.0.1" || port == 0 {
		t.Fatalf("LocalProxy = %q %d %v", host, port, ok)
	}
	c, rep := relayTestSocksClient(t, net.JoinHostPort(host, strconv.Itoa(port)), "example.org", 443)
	if rep != 0 {
		t.Fatalf("回复码 = %d", rep)
	}
	relayTestExpectEcho(t, c)
	if got := rec.snapshot(); len(got) != 1 || got[0] != "example.org:443" {
		t.Fatalf("Aero 代理收到的目标 = %v", got)
	}
}

func TestBrowserOpenEgressCustomValidates(t *testing.T) {
	p := NewBrowserPorts(nil, nil)
	for _, e := range []BrowserEgress{
		{Mode: "custom"},
		{Mode: "custom", Protocol: "ftp", Host: "h", Port: 1},
		{Mode: "custom", Protocol: "http", Host: "h", Port: 0},
	} {
		if _, err := p.OpenEgress(e); err == nil {
			t.Errorf("%+v 应被拒绝", e)
		}
	}
	h, err := p.OpenEgress(BrowserEgress{Mode: "custom", Protocol: "socks5", Host: "127.0.0.1", Port: 1, Username: "u", Password: "p"})
	if err != nil {
		t.Fatal(err)
	}
	h.Close()
}
