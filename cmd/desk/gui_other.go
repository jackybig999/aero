//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"log"
	"os"

	"github.com/aero-protocol/aero/internal/desk"
)

// desktopSupported 为 false：本平台没有界面入口，main 在设置文件日志之前就向 stderr 报错退出。
const desktopSupported = false

func ensureSingleInstance() bool {
	return true
}

func selectDirectoryDialog() string {
	return os.Getenv("HOME")
}

func runDesktopWindow(deps *desk.IPCDependencies, netDaemon *desk.ClientDaemon) {
	log.Fatalf("AERO OS 桌面工作台目前仅支持 Windows（macOS/Linux 尚无可用的界面入口）")
}
