// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"fmt"
	"net"
	"net/netip"
)

// ProbeHostPublicIPv6 检索宿主机物理出口网卡上的真实全局可路由 IPv6 前缀 (方案 §3.1)
func ProbeHostPublicIPv6() (netip.Prefix, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Prefix{}, err
	}
	return pickPublicIPv6(addrs)
}

// pickPublicIPv6 从网卡地址列表里挑出第一个公网可路由 IPv6 前缀（纯函数，便于不依赖宿主网络地测试）。
func pickPublicIPv6(addrs []net.Addr) (netip.Prefix, error) {
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLoopback() {
			if ipNet.IP.To4() == nil {
				addr, ok := netip.AddrFromSlice(ipNet.IP)
				if !ok {
					continue
				}
				// 必须是全球单播地址且排除私有/ULA (fc00::/7) 与链路本地 (fe80::/10)
				if addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() {
					ones, _ := ipNet.Mask.Size()
					if ones >= 48 && ones <= 64 {
						return netip.PrefixFrom(addr, ones), nil
					}
				}
			}
		}
	}
	return netip.Prefix{}, fmt.Errorf("no public routed IPv6 detected on host")
}
