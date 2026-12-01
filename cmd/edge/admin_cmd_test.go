// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aero-protocol/aero/internal/edge"
)

func TestAdminCmd_InitShowPasswdAndResolveDir(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer

	// 1. init 生成两行 KEY=VALUE
	if rc := runAdminCmd([]string{"init", "-data-dir", dir}, strings.NewReader(""), &out, &errBuf); rc != 0 {
		t.Fatalf("admin init rc=%d stderr=%s", rc, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "ADMIN_USERNAME=") || !strings.HasPrefix(lines[1], "ADMIN_PASSWORD=") {
		t.Fatalf("unexpected init stdout: %q", out.String())
	}
	user := strings.TrimPrefix(lines[0], "ADMIN_USERNAME=")
	pass := strings.TrimPrefix(lines[1], "ADMIN_PASSWORD=")

	// 2. 二次 init 退出 1 且不覆盖
	out.Reset()
	errBuf.Reset()
	if rc := runAdminCmd([]string{"init", "-data-dir", dir}, strings.NewReader(""), &out, &errBuf); rc != 1 {
		t.Fatalf("second init rc=%d, want 1", rc)
	}

	// 3. show 只输出用户名，不含密码或哈希
	out.Reset()
	errBuf.Reset()
	if rc := runAdminCmd([]string{"show", "-data-dir", dir}, strings.NewReader(""), &out, &errBuf); rc != 0 {
		t.Fatalf("show rc=%d stderr=%s", rc, errBuf.String())
	}
	if strings.TrimSpace(out.String()) != "ADMIN_USERNAME="+user {
		t.Fatalf("show stdout = %q", out.String())
	}
	if strings.Contains(out.String(), pass) || strings.Contains(out.String(), "argon2id") {
		t.Fatal("show leaked password or hash")
	}

	// 4. passwd -stdin 短密码失败
	out.Reset()
	errBuf.Reset()
	if rc := runAdminCmd([]string{"passwd", "-data-dir", dir, "-stdin"}, strings.NewReader("short\n"), &out, &errBuf); rc != 1 {
		t.Fatalf("short passwd rc=%d, want 1", rc)
	}

	// 5. passwd -stdin 保留首尾空格（仅去行尾换行）
	out.Reset()
	errBuf.Reset()
	custom := "  keep-spaces-pass  "
	if rc := runAdminCmd([]string{"passwd", "-data-dir", dir, "-stdin"}, strings.NewReader(custom+"\r\n"), &out, &errBuf); rc != 0 {
		t.Fatalf("passwd -stdin rc=%d stderr=%s", rc, errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("passwd -stdin should not echo password, got %q", out.String())
	}
	store := edge.OpenAdminAccountStore(dir)
	if ok, ep, err := store.Verify(user, custom); err != nil || !ok || ep != 2 {
		t.Fatalf("Verify after stdin passwd = (%v, %d, %v)", ok, ep, err)
	}

	// 6. passwd 随机模式并经 -config 解析 data_dir
	cfgFile := filepath.Join(t.TempDir(), "edge.json")
	if err := os.WriteFile(cfgFile, []byte(`{"data_dir":"`+dir+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if rc := runAdminCmd([]string{"passwd", "-config", cfgFile}, strings.NewReader(""), &out, &errBuf); rc != 0 {
		t.Fatalf("random passwd rc=%d stderr=%s", rc, errBuf.String())
	}
	newPass := strings.TrimPrefix(strings.TrimSpace(out.String()), "ADMIN_PASSWORD=")
	if ok, ep, err := store.Verify(user, newPass); err != nil || !ok || ep != 3 {
		t.Fatalf("Verify after random passwd = (%v, %d, %v)", ok, ep, err)
	}

	// 7. 拒收命令行位置参数
	if rc := runAdminCmd([]string{"passwd", "-data-dir", dir, "secretOnCLI"}, strings.NewReader(""), &out, &errBuf); rc != 2 {
		t.Fatalf("positional arg rc=%d, want 2", rc)
	}
}

func TestCleanupHostCmd_ResolveDataDirPreserved(t *testing.T) {
	badCfg := filepath.Join(t.TempDir(), "missing.json")
	if rc := cleanupHostCmd([]string{"-config", badCfg}); rc != 1 {
		t.Fatalf("cleanupHostCmd with missing config rc=%d, want 1", rc)
	}
	dir := t.TempDir()
	cfg := filepath.Join(t.TempDir(), "edge.json")
	_ = os.WriteFile(cfg, []byte(`{"data_dir":"`+dir+`"}`), 0o600)
	if got, err := resolveDataDir("", cfg); err != nil || got != dir {
		t.Fatalf("resolveDataDir from config = (%q, %v)", got, err)
	}
	if got, err := resolveDataDir(dir, badCfg); err != nil || got != dir {
		t.Fatalf("resolveDataDir explicit = (%q, %v)", got, err)
	}
	notDir := filepath.Join(dir, "file")
	_ = os.WriteFile(notDir, []byte("x"), 0o600)
	if rc := cleanupHostCmd([]string{"-data-dir", notDir}); rc != 1 {
		t.Fatalf("cleanupHostCmd non-dir rc=%d, want 1", rc)
	}
}
