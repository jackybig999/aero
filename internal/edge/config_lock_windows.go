//go:build windows

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

// Windows 构建不加跨进程文件锁（节点只部署在 Linux，Windows 构建仅用于开发与 vet）。
func lockConfigFile(path string) (func(), error) { return func() {}, nil }
