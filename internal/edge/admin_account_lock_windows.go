//go:build windows

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import "time"

// lockAdminAccountFile 在 Windows 上不加跨进程文件锁，只靠调用方的进程内锁，
// 外加 SetPassword 写入前重读比较 epoch 的兜底（节点只部署在 Linux，Windows 构建仅用于开发与 vet）。
func lockAdminAccountFile(path string, timeout time.Duration) (func(), error) {
	return func() {}, nil
}
