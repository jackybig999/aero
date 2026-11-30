// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import "sync/atomic"

var (
	globalMobileDNSHandler   atomic.Pointer[DNSHandler]
	globalMobileWebRTCActive atomic.Bool
)

// SetGlobalMobileDNSHandler 设置供移动端 TUN 隧道拦截使用的全局 DNS 处理器
func SetGlobalMobileDNSHandler(h *DNSHandler) {
	globalMobileDNSHandler.Store(h)
}

// GetGlobalMobileDNSHandler 获取移动端全局 DNS 处理器
func GetGlobalMobileDNSHandler() *DNSHandler {
	return globalMobileDNSHandler.Load()
}

// SetGlobalMobileWebRTCActive 设置供移动端 TUN 隧道拦截使用的全局 WebRTC 激活门控
func SetGlobalMobileWebRTCActive(active bool) {
	globalMobileWebRTCActive.Store(active)
}

// GetGlobalMobileWebRTCActive 获取移动端全局 WebRTC 激活门控
func GetGlobalMobileWebRTCActive() bool {
	return globalMobileWebRTCActive.Load()
}
