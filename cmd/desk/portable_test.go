// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// usePortableDirs 会用 os.Setenv 改临时目录变量；测试结束后数据目录被删，
// 不先用 t.Setenv 登记还原，后面的测试调用 t.TempDir 会指向已删除的目录而失败。
func restoreTempEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"TMP", "TEMP", "TMPDIR"} {
		t.Setenv(k, os.Getenv(k))
	}
}

func TestUsePortableDirsKeepsEverythingUnderDataDir(t *testing.T) {
	data := t.TempDir()
	restoreTempEnv(t)
	t.Setenv("AERO_DATA_DIR", "")
	usePortableDirs(data)
	if tmp := os.TempDir(); !strings.HasPrefix(tmp, data) || filepath.Base(tmp) != "tmp" {
		t.Errorf("os.TempDir() = %q，应在 %q 之下", tmp, data)
	}
	if got := os.Getenv("AERO_DATA_DIR"); got != filepath.Join(data, "client") {
		t.Errorf("AERO_DATA_DIR = %q", got)
	}
	if st, err := os.Stat(filepath.Join(data, "client")); err != nil || !st.IsDir() {
		t.Errorf("客户端数据目录应已创建: %v", err)
	}
}

func TestUsePortableDirsRespectsExplicitDataDir(t *testing.T) {
	data := t.TempDir()
	explicit := filepath.Join(t.TempDir(), "mine")
	restoreTempEnv(t)
	t.Setenv("AERO_DATA_DIR", explicit)
	usePortableDirs(data)
	if got := os.Getenv("AERO_DATA_DIR"); got != explicit {
		t.Errorf("显式设置的 AERO_DATA_DIR 不应被覆盖: %q", got)
	}
}

// 数据目录只给当前用户：新建为 0700，旧版本留下的 0755 也要收紧。
func TestEnsureDataDirIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 上权限位无效果")
	}
	fresh := filepath.Join(t.TempDir(), "data")
	old := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(old, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{fresh, old} {
		if err := ensureDataDir(d); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Errorf("%s 权限 %o，期望 700", d, fi.Mode().Perm())
		}
	}
}
