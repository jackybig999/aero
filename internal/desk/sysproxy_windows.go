//go:build windows

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"golang.org/x/sys/windows/registry"
)

// detectSysProxyWindows 只读读取当前用户的 Internet Settings（不写注册表）。
// 只处理静态 ProxyServer；仅配置了 PAC 脚本（AutoConfigURL）时无法解析出固定出口，按未启用返回。
func detectSysProxyWindows() (*ProxyConfig, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	en, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil || en == 0 {
		return nil, nil
	}
	srv, _, err := k.GetStringValue("ProxyServer")
	if err != nil {
		return nil, err
	}
	return parseWinProxyServer(srv), nil
}
