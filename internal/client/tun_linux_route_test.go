//go:build linux && !android

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// useFakeIP 把 PATH 指向只含假 ip 命令的目录，不依赖也不触碰宿主路由表。
func useFakeIP(t *testing.T, script string) {
	t.Helper()
	useFakeIPKeepCache(t, script)
	invalidateGatewayCache()
	t.Cleanup(invalidateGatewayCache)
}

// PPPoE 等点对点链路的默认路由没有 via：必须仍返回物理网卡，否则直连拨号静默退化为不绑网卡（可造成 DNS 自环）。
func TestPhysicalDefaultGatewayPPPoENoVia(t *testing.T) {
	useFakeIP(t, "echo 'default dev ppp0 scope link'")
	gw, dev, err := PhysicalDefaultGateway()
	if err != nil {
		t.Fatalf("PhysicalDefaultGateway: %v", err)
	}
	if gw != "" || dev != "ppp0" {
		t.Fatalf("got gw=%q dev=%q, want gw=\"\" dev=\"ppp0\"", gw, dev)
	}
	// 无 via 的结果同样进缓存：缓存期内换了路由表仍返回缓存值
	useFakeIPKeepCache(t, "echo 'default via 10.9.8.7 dev eth9'")
	if _, dev2, err := PhysicalDefaultGateway(); err != nil || dev2 != "ppp0" {
		t.Fatalf("cached lookup: dev=%q err=%v, want ppp0 from cache", dev2, err)
	}
}

// useFakeIPKeepCache 换假 ip 命令但不失效网关缓存。
func useFakeIPKeepCache(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatalf("write fake ip: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// 按 ip 输出顺序取第一条非虚拟、非 aero 网卡的默认路由；没有 dev 的行（如 unreachable）跳过。
func TestParseLinuxDefaultRoute(t *testing.T) {
	cases := []struct {
		name, out, gw, dev string
		ok                 bool
	}{
		{"via", "default via 192.168.1.1 dev eth0 proto dhcp metric 100\n", "192.168.1.1", "eth0", true},
		{"pppoe", "default dev ppp0 scope link\n", "", "ppp0", true},
		{"skip-wg-then-pppoe", "default via 10.0.0.1 dev wg0\ndefault dev ppp0 scope link metric 5\n", "", "ppp0", true},
		{"skip-aero", "default dev aero0 scope link\ndefault via 192.168.1.1 dev eth0\n", "192.168.1.1", "eth0", true},
		{"unreachable", "unreachable default metric 4278198272\n", "", "", false},
		{"empty", "", "", "", false},
	}
	for _, c := range cases {
		gw, dev, ok := parseLinuxDefaultRoute(c.out)
		if gw != c.gw || dev != c.dev || ok != c.ok {
			t.Errorf("%s: got (%q,%q,%v), want (%q,%q,%v)", c.name, gw, dev, ok, c.gw, c.dev, c.ok)
		}
	}
}

// 从有 via 的网络切到 PPPoE（无 via，网关为空）必须被检测到，并以空网关 + 物理网卡回调；
// 启动时 PPPoE 也要作为指纹基线，同一链路不重复触发。
func TestNetmonDetectsSwitchToPPPoENoVia(t *testing.T) {
	useFakeIP(t, "echo 'default via 192.168.1.1 dev eth0'")
	w := newDebounceWatcher()
	w.lastFingerprint = "192.168.1.1@eth0"
	var calls []string
	w.onChange = func(newGW, ifName string) { calls = append(calls, newGW+"@"+ifName) }

	useFakeIP(t, "echo 'default dev ppp0 scope link'")
	w.evaluate()
	if len(calls) != 1 || calls[0] != "@ppp0" {
		t.Fatalf("switch to PPPoE: callbacks=%q, want [\"@ppp0\"]", calls)
	}
	w.evaluate() // 同一链路不再触发
	if len(calls) != 1 {
		t.Fatalf("same PPPoE link fired again: %q", calls)
	}

	w2 := newDebounceWatcher()
	w2.start(func(string, string) {})
	w2.mu.Lock()
	base := w2.lastFingerprint
	w2.mu.Unlock()
	w2.stop()
	if base != "@ppp0" {
		t.Fatalf("start baseline on PPPoE = %q, want \"@ppp0\"", base)
	}
}

// ip 命令卡住时必须在时限内返回错误，不能拖住拨号路径。
func TestPhysicalDefaultGatewayCommandTimeout(t *testing.T) {
	useFakeIP(t, "exec sleep 30")
	old := physicalRouteCmdTimeout
	physicalRouteCmdTimeout = 200 * time.Millisecond
	t.Cleanup(func() { physicalRouteCmdTimeout = old })

	start := time.Now()
	_, _, err := PhysicalDefaultGateway()
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("PhysicalDefaultGateway took %v, want bounded by the command timeout", el)
	}
}
