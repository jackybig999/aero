// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitialAdminPassword(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, adminPasswordFile)

	t.Setenv("ADMIN_INIT_PASSWORD", legacyAdminPassword)
	if _, err := initialAdminPassword(dir); err == nil {
		t.Fatal("legacy default password accepted")
	}
	t.Setenv("ADMIN_INIT_PASSWORD", "OperatorChosen2026")
	if pwd, err := initialAdminPassword(dir); err != nil || pwd != "OperatorChosen2026" {
		t.Fatalf("env password: %q %v", pwd, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("password file written although ADMIN_INIT_PASSWORD was set (err=%v)", err)
	}
	t.Setenv("ADMIN_INIT_PASSWORD", "")
	pwd, err := initialAdminPassword(dir)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("password file: %v %v", fi, err)
	}
	if b, err := os.ReadFile(path); err != nil || strings.TrimSpace(string(b)) != pwd || len(pwd) < 20 {
		t.Fatalf("password file content does not match: %v", err)
	}
	// 文件已在（升级上来的数据目录）：沿用，不覆盖
	if again, err := initialAdminPassword(dir); err != nil || again != pwd {
		t.Fatalf("existing password file must be reused: %v", err)
	}
}
