// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
)

func TestProxyToolLabel(t *testing.T) {
	for proc, want := range map[string]string{
		"verge-mihomo.exe": "Clash Verge", "clash-verge.exe": "Clash Verge", "Clash for Windows.exe": "Clash for Windows", "mihomo": "Mihomo",
		"v2rayN.exe": "v2rayN", "xray.exe": "Xray", "sing-box.exe": "sing-box", "Shadowsocks.exe": "Shadowsocks", "tor.exe": "Tor", "tor": "Tor",
		"chrome.exe": "", "monitor.exe": "", "editor": "", "svchost.exe": "",
	} {
		if got := proxyToolLabel(proc); got != want {
			t.Errorf("proxyToolLabel(%q) = %q, 期望 %q", proc, got, want)
		}
	}
}

// socksListener 起一个只回应 SOCKS5 问候的监听，充当“Clash 混合端口”。
func socksListener(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 3)
				if _, err := io.ReadFull(c, b); err == nil && b[0] == 5 {
					_, _ = c.Write([]byte{5, 0})
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// 按监听进程认出代理工具（端口可以是用户改过的），排除 Aero 自己的端口与控制面板端口，并按协议握手确认是代理。
func TestScanLocalProxyEndpoints(t *testing.T) {
	clashPort := socksListener(t)
	aeroPort := socksListener(t)
	notProxy, _ := net.Listen("tcp", "127.0.0.1:0") // 监听但不是代理：握手后无响应
	defer notProxy.Close()
	npPort := notProxy.Addr().(*net.TCPAddr).Port

	oldList, oldMixed := listLoopbackListeners, MixedProxyAddr
	listLoopbackListeners = func(context.Context) []loopbackListener {
		return []loopbackListener{
			{Port: clashPort, Process: "verge-mihomo.exe"}, // 改过端口的 Clash Verge
			{Port: aeroPort, Process: "aero-client.exe"},   // Aero 自己
			{Port: npPort, Process: "clash-verge.exe"},     // 控制面板之类：不是代理
			{Port: 5432, Process: "postgres.exe"},          // 不是代理工具
		}
	}
	MixedProxyAddr = func() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(aeroPort)) }
	defer func() { listLoopbackListeners, MixedProxyAddr = oldList, oldMixed }()

	ctx, cancel := context.WithTimeout(context.Background(), 5e9)
	defer cancel()
	got := ScanLocalProxyEndpoints(ctx, fakeSysDetector{&ProxyConfig{Enabled: true, Protocol: "http", Host: "127.0.0.1", Port: 8899}})
	var sawSystem, sawClash bool
	for _, e := range got {
		switch e.Port {
		case 8899:
			sawSystem = e.Source == "system" && e.URL == "http://127.0.0.1:8899"
		case clashPort:
			sawClash = e.Source == "process" && e.Scheme == "socks5" && strings.Contains(e.Label, "Clash Verge")
		case aeroPort:
			t.Error("Aero 自己的常驻端口不应出现在系统代理候选里")
		case npPort:
			t.Error("握手不是 SOCKS5/HTTP 的端口不应列出")
		}
	}
	if !sawSystem || !sawClash {
		t.Fatalf("应列出系统代理设置与按进程认出的 Clash Verge: %+v", got)
	}
}

func TestParseLocalProxyURLAndRequests(t *testing.T) {
	if c, err := parseLocalProxyURL("socks5://127.0.0.1:7890"); err != nil || c.Protocol != "socks5" || c.Port != 7890 {
		t.Errorf("正常地址: %+v %v", c, err)
	}
	for _, bad := range []string{"", "127.0.0.1:7890", "ftp://127.0.0.1:21", "socks5://127.0.0.1", "http://:80", "http://h:99999"} {
		if _, err := parseLocalProxyURL(bad); err == nil {
			t.Errorf("%q 应被拒绝", bad)
		}
	}
	// 指定本机代理只属于系统代理方式；链式上一跳可以是 local:<url>，但只属于住宅 IP。
	if _, err := resolveRequestedSystemProxy(BrowserEgressAero, &CreateProfileRequest{SystemProxy: "socks5://127.0.0.1:7890"}); err == nil {
		t.Error("Aero 方式不能指定本机代理")
	}
	if v, err := resolveRequestedSystemProxy(BrowserEgressSystem, &CreateProfileRequest{SystemProxy: " socks5://127.0.0.1:7890 "}); err != nil || v != "socks5://127.0.0.1:7890" {
		t.Errorf("系统方式指定本机代理: %q %v", v, err)
	}
	if v, err := resolveRequestedChain(BrowserEgressCustom, &CreateProfileRequest{ProxyChain: "local:socks5://127.0.0.1:7890"}); err != nil || v != "local:socks5://127.0.0.1:7890" {
		t.Errorf("链式 local: %q %v", v, err)
	}
	if _, err := resolveRequestedChain(BrowserEgressSystem, &CreateProfileRequest{ProxyChain: "local:socks5://127.0.0.1:7890"}); err == nil {
		t.Error("系统方式不能链式")
	}
	if _, err := resolveRequestedChain(BrowserEgressCustom, &CreateProfileRequest{ProxyChain: "local:garbage"}); err == nil {
		t.Error("local: 后地址无效应报错")
	}
}

// 系统代理方式指定了本机代理但它连不上：拒绝启动（不退回宿主直连）。
func TestSystemModeWithUnreachableChosenProxyFailsClosed(t *testing.T) {
	s := newEgressTestService(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	_, _, _, err := s.openProfileEgress(&FingerprintConfig{ProxyMode: BrowserEgressSystem, SystemProxy: "socks5://127.0.0.1:" + strconv.Itoa(dead)}, 0)
	if err == nil || !strings.Contains(err.Error(), "DESK_EGRESS_PROBE_FAILED") {
		t.Fatalf("指定的本机代理连不上应拒绝启动: %v", err)
	}
}
