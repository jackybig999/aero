//go:build linux && !android

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func c2Config(t *testing.T) tunHostConfig {
	t.Helper()
	return tunHostConfig{Name: "aero0", MTU: 1224, IPv4: netip.MustParsePrefix("10.88.0.2/16"), DNS: netip.MustParseAddr("10.88.0.1"), Plan: testPlan(t)}
}

// 路由命令必须是 add（不是 replace）并带专用 metric，删除带同一 metric。
func TestRouteLinesUseAddWithDedicatedMetric(t *testing.T) {
	h := &linuxTunHost{name: "aero0", v4MTU: 1224, devMTU: 1280}
	p4, p6 := netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2000::/3")
	got4, got6 := h.routeLine(p4), h.routeLine(p6)
	if got4 != "route add 10.0.0.0/8 dev aero0 metric 5 mtu 1224" {
		t.Errorf("v4 route line = %q", got4)
	}
	if got6 != "route add 2000::/3 dev aero0 metric 5" {
		t.Errorf("v6 route line = %q", got6)
	}
	if got := h.routeDelLine(p4); got != "route del 10.0.0.0/8 dev aero0 metric 5" {
		t.Errorf("del line = %q", got)
	}
	for _, l := range []string{got4, got6} {
		if strings.Contains(l, "replace") {
			t.Errorf("route line must not use replace: %q", l)
		}
	}
}

// 宿主已有的同前缀路由（容器网桥的 10.88.0.0/16 之类）不得被改写，TUN 销毁后仍在。
func TestTunHostLinuxKeepsHostRoute(t *testing.T) {
	if !inNetns(t) {
		return
	}
	ipOut(t, "link", "set", "lo", "up")
	ipOut(t, "route", "add", "10.88.0.0/16", "dev", "lo")
	h, err := openTunHost(c2Config(t))
	if err != nil {
		t.Fatalf("openTunHost: %v", err)
	}
	if got := routeDev("10.88.9.9"); got != "lo" {
		t.Errorf("host route to 10.88.9.9 now via %q, want lo", got)
	}
	if got := routeDev("10.88.0.1"); got != "aero0" {
		t.Errorf("gateway via %q, want aero0", got)
	}
	if out := ipOut(t, "-4", "route", "show", "dev", "aero0"); !strings.Contains(out, "metric 5") {
		t.Errorf("aero0 routes lack the dedicated metric:\n%s", out)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if got := routeDev("10.88.9.9"); got != "lo" {
		t.Errorf("host route lost after TUN close: via %q", got)
	}
}

// aero0 继承宿主的 disable_ipv6=1 时，应先对 aero0 写 0，使 IPv6 路由仍进入 TUN。
func TestTunHostLinuxEnablesIPv6OnOwnDevice(t *testing.T) {
	if !inNetns(t) {
		return
	}
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/default/disable_ipv6", []byte("1"), 0); err != nil {
		envSkip(t, "cannot disable IPv6 by default in the namespace: %v", err)
	}
	h, err := openTunHost(c2Config(t))
	if err != nil {
		t.Fatalf("openTunHost: %v", err)
	}
	defer h.Close()
	if !ipv6EnabledOn("aero0") {
		t.Fatal("IPv6 not enabled on aero0")
	}
	if got := routeDev("2001:4860::8888"); got != "aero0" {
		t.Errorf("IPv6 route via %q, want aero0", got)
	}
}

// aero0 无法启用 IPv6 且其他网卡带全局 IPv6 地址时必须拒绝启动（v6 会漏出隧道）；宿主没有 IPv6 时照常。
func TestTunHostLinuxFailsClosedWhenIPv6Leaks(t *testing.T) {
	if !inNetns(t) {
		return
	}
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/default/disable_ipv6", []byte("1"), 0); err != nil {
		envSkip(t, "cannot disable IPv6 by default in the namespace: %v", err)
	}
	origEnable, origOther := enableIPv6On, otherUpGlobalIPv6
	defer func() { enableIPv6On, otherUpGlobalIPv6 = origEnable, origOther }()
	enableIPv6On = func(dev string) error { // 模拟无法启用：反而强制禁用
		return os.WriteFile("/proc/sys/net/ipv6/conf/"+dev+"/disable_ipv6", []byte("1"), 0)
	}

	otherUpGlobalIPv6 = func(string) (string, bool) { return "eth9", true }
	if _, err := openTunHost(c2Config(t)); !errors.Is(err, errIPv6Leak) {
		t.Fatalf("openTunHost err = %v, want errIPv6Leak", err)
	}
	if linkExists("aero0") {
		t.Fatal("aero0 left behind after fail-closed")
	}

	otherUpGlobalIPv6 = func(string) (string, bool) { return "", false }
	h, err := openTunHost(c2Config(t))
	if err != nil {
		t.Fatalf("openTunHost without other IPv6: %v", err)
	}
	h.Close()
}
