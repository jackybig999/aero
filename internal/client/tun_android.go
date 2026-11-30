//go:build android

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// 契约注释：
// 1. fd 必须由 Android 系统层 VpnService (如 VpnService.Builder.establish()) 创建并传递；
// 2. 排除路由只放节点地址，由系统底层网络栈维护，避免隧道死循环；
// 3. 严禁调用桌面端 route.exe 与 netsh 等宿主机特权指令。

package client

import (
	"context"
	"fmt"
	"net"
	"strings"
)

// OpenTunDevice 移动端占位
func OpenTunDevice(name string, mtu int) (TunDevice, error) {
	return nil, fmt.Errorf("TUN not supported on this platform")
}

// PhysicalDefaultGateway 移动端占位
func PhysicalDefaultGateway() (gw, ifIndex string, err error) {
	return "", "", fmt.Errorf("TUN not supported on this platform")
}

// DialPhysicalDirect 移动端占位
func DialPhysicalDirect(ctx context.Context, network, addr string) (net.Conn, error) {
	if hook := getPhysicalDialerHook(); hook != nil {
		return hook(ctx, network, addr)
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, addr)
}

// ListenPhysicalPacket 移动端占位
func ListenPhysicalPacket(ctx context.Context, network string) (net.PacketConn, error) {
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, network, ":0")
}

func invalidateGatewayCache() {}

// DetectThirdPartyTUN 移动端第三方 TUN 检测 (扫描 Android VpnService tun0 与 Fake-IP)
func DetectThirdPartyTUN() (bool, string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false, "", nil
	}
	for _, ifi := range ifaces {
		if (ifi.Flags&net.FlagUp) == 0 || (ifi.Flags&net.FlagLoopback) != 0 {
			continue
		}
		nameLower := strings.ToLower(ifi.Name)
		if strings.HasPrefix(nameLower, "tun") || strings.HasPrefix(nameLower, "ppp") ||
			strings.HasPrefix(nameLower, "ipsec") || strings.HasPrefix(nameLower, "p2p") {
			return true, ifi.Name, nil
		}
		addrs, aerr := ifi.Addrs()
		if aerr != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip4 := ip.To4(); ip4 != nil {
				if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
					return true, ifi.Name, nil
				}
			}
		}
	}
	return false, "", nil
}

// SetCmdExecutorForTest 移动端占位
func SetCmdExecutorForTest(f func(name string, args ...string) error) func() {
	return func() {}
}
