// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSized(t *testing.T, path string, n int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x", n)), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestBrowserHasSession(t *testing.T) {
	dir := t.TempDir()
	if BrowserHasSession(dir, 7, "chrome") || BrowserHasSession(dir, 7, "firefox") {
		t.Fatal("没有任何文件时不应认为有会话")
	}
	base := filepath.Join(dir, "profiles", "7")

	// Chrome：只有空头（几个字节）不算；有内容的 Session_/Tabs_ 文件算；Firefox 的文件不影响 Chrome。
	writeSized(t, filepath.Join(base, "userdata", "Default", "Sessions", "Session_1"), 8)
	writeSized(t, filepath.Join(base, "firefox_profile", "sessionstore-backups", "recovery.jsonlz4"), 500)
	if BrowserHasSession(dir, 7, "chrome") {
		t.Error("空会话文件不应算有会话")
	}
	if !BrowserHasSession(dir, 7, "firefox") {
		t.Error("Firefox 有 recovery.jsonlz4 应算有会话")
	}
	writeSized(t, filepath.Join(base, "userdata", "Default", "Sessions", "Tabs_1"), 300)
	if !BrowserHasSession(dir, 7, "chrome") || !BrowserHasSession(dir, 7, "safari") { // safari 复用 Chrome 数据目录
		t.Error("Chrome 有 Tabs_ 文件应算有会话")
	}

	// 别的环境不受影响；旧版 Chrome 的 Last Session 也认。
	if BrowserHasSession(dir, 8, "chrome") {
		t.Error("环境 8 不应有会话")
	}
	writeSized(t, filepath.Join(dir, "profiles", "8", "userdata", "Default", "Last Session"), 200)
	if !BrowserHasSession(dir, 8, "chrome") {
		t.Error("Last Session 应算有会话")
	}
}
