//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

// 非 Windows：窗口标题与图标需要各平台的原生接口（macOS 要辅助功能权限），本阶段不做。
// Chrome 仍有 Aero 主题与新标签页，Firefox 仍有 userChrome 与 autoconfig 标题。
func browserBrandWindows(rootPID int, b BrowserBrand, done <-chan struct{}) {}
