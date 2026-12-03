// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"net"
	"net/netip"
	"testing"
)

func ipNet(t *testing.T, cidr string) net.Addr {
	t.Helper()
	ip, n, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	n.IP = ip // 保留主机地址，与 net.InterfaceAddrs 的返回形式一致
	return n
}

// 宿主机有无 IPv6 都能跑的纯函数测试（原测试在无 IPv6 时直接 return，恒真）。
func TestPickPublicIPv6(t *testing.T) {
	cases := []struct {
		name  string
		addrs []net.Addr
		want  string // 空表示应报错
	}{
		{"none", nil, ""},
		{"loopback and v4 only", []net.Addr{ipNet(t, "127.0.0.1/8"), ipNet(t, "::1/128"), ipNet(t, "203.0.113.5/24")}, ""},
		{"link-local skipped", []net.Addr{ipNet(t, "fe80::1/64")}, ""},
		{"ULA skipped", []net.Addr{ipNet(t, "fd00::5/64")}, ""},
		{"prefix too long skipped", []net.Addr{ipNet(t, "2001:db8::5/128")}, ""},
		{"prefix too short skipped", []net.Addr{ipNet(t, "2001:db8::5/32")}, ""},
		{"global /64", []net.Addr{ipNet(t, "fe80::1/64"), ipNet(t, "2001:db8:1:2::5/64")}, "2001:db8:1:2::5/64"},
		{"global /48", []net.Addr{ipNet(t, "2001:db8:1::5/48")}, "2001:db8:1::5/48"},
	}
	for _, c := range cases {
		got, err := pickPublicIPv6(c.addrs)
		if c.want == "" {
			if err == nil {
				t.Errorf("%s: want error, got %s", c.name, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: unexpected error %v", c.name, err)
			continue
		}
		if got != netip.MustParsePrefix(c.want) {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}

// 真实宿主：有 IPv6 就校验结果的性质；没有则明确跳过（不再假装通过）。
func TestProbeHostPublicIPv6(t *testing.T) {
	prefix, err := ProbeHostPublicIPv6()
	if err != nil {
		t.Skipf("host has no public routed IPv6: %v", err)
	}
	addr := prefix.Addr()
	if !addr.Is6() {
		t.Fatalf("expected IPv6 address, got %s", addr)
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLinkLocalUnicast() {
		t.Fatalf("probed address is not a public routed IPv6: %s", addr)
	}
	if prefix.Bits() < 48 || prefix.Bits() > 64 {
		t.Fatalf("expected prefix length between 48 and 64, got /%d", prefix.Bits())
	}
}
