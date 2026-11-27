// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUsePortableDirsKeepsEverythingUnderDataDir(t *testing.T) {
	data := t.TempDir()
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
	t.Setenv("AERO_DATA_DIR", explicit)
	usePortableDirs(data)
	if got := os.Getenv("AERO_DATA_DIR"); got != explicit {
		t.Errorf("显式设置的 AERO_DATA_DIR 不应被覆盖: %q", got)
	}
}
