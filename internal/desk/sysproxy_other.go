//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

// detectSysProxyWindows 非 Windows 平台不会调用；保留以便 sysproxy.go 跨平台编译。
func detectSysProxyWindows() (*ProxyConfig, error) { return nil, nil }
