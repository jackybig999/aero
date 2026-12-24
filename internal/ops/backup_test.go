// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package ops

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func makeTestDB(t *testing.T, path string, rows int) {
	t.Helper()
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY, v TEXT)"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < rows; i++ {
		if _, err := db.Exec("INSERT INTO t(v) VALUES (?)", "x"); err != nil {
			t.Fatal(err)
		}
	}
}

func countRows(t *testing.T, path string) int {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT count(*) FROM t").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestBackupDatabases_ConsistentCopyWhileOpen(t *testing.T) {
	data, out := t.TempDir(), filepath.Join(t.TempDir(), "bk")
	makeTestDB(t, filepath.Join(data, "aero.db"), 5)
	makeTestDB(t, filepath.Join(data, "aeropay.db"), 3)
	// 密钥文件不得进备份
	if err := os.WriteFile(filepath.Join(data, "cred.key"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 保持一个写连接打开（模拟服务在跑）
	live, err := sql.Open("sqlite", filepath.Join(data, "aero.db")+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	if _, err := live.Exec("INSERT INTO t(v) VALUES ('live')"); err != nil {
		t.Fatal(err)
	}

	dest, err := BackupDatabases(data, out, 14, time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(dest) != "20261204T030000Z" {
		t.Errorf("目录名 = %s", filepath.Base(dest))
	}
	if n := countRows(t, filepath.Join(dest, "aero.db")); n != 6 {
		t.Errorf("aero.db 副本行数 = %d，期望 6（含服务运行中写入的一行）", n)
	}
	if n := countRows(t, filepath.Join(dest, "aeropay.db")); n != 3 {
		t.Errorf("aeropay.db 副本行数 = %d", n)
	}
	if _, err := os.Stat(filepath.Join(dest, "cred.key")); err == nil {
		t.Error("密钥文件不应进入备份")
	}
	if fi, _ := os.Stat(filepath.Join(dest, "aero.db")); fi.Mode().Perm() != 0o600 {
		t.Errorf("副本权限 = %o，期望 600", fi.Mode().Perm())
	}
}

func TestBackupDatabases_PrunesOnlyTimestampDirs(t *testing.T) {
	data, out := t.TempDir(), t.TempDir()
	makeTestDB(t, filepath.Join(data, "aero.db"), 1)
	for _, d := range []string{"20260101T000000Z", "20260102T000000Z", "20260103T000000Z", "notes"} {
		if err := os.Mkdir(filepath.Join(out, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := BackupDatabases(data, out, 2, time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"20260101T000000Z", "20260102T000000Z"} {
		if _, err := os.Stat(filepath.Join(out, d)); err == nil {
			t.Errorf("%s 应被轮转删除", d)
		}
	}
	for _, d := range []string{"20260103T000000Z", "20260104T000000Z", "notes"} {
		if _, err := os.Stat(filepath.Join(out, d)); err != nil {
			t.Errorf("%s 不应被删除: %v", d, err)
		}
	}
}

func TestBackupDatabases_FailureLeavesNoPartialBackup(t *testing.T) {
	data, out := t.TempDir(), t.TempDir()
	makeTestDB(t, filepath.Join(data, "a.db"), 1)
	// 一个损坏的库：不是有效的 SQLite 文件
	if err := os.WriteFile(filepath.Join(data, "z.db"), []byte("not a database at all, just text"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BackupDatabases(data, out, 14, time.Now()); err == nil {
		t.Fatal("损坏的库应使备份失败")
	}
	ents, _ := os.ReadDir(out)
	if len(ents) != 0 {
		t.Errorf("失败后不应留下半成品备份目录: %v", ents)
	}
	if _, err := BackupDatabases(t.TempDir(), out, 14, time.Now()); err == nil {
		t.Error("没有 *.db 时应报错，不能静默生成空备份")
	}
}

func TestRunBackupCommand_Args(t *testing.T) {
	for _, args := range [][]string{{}, {"-data", "x"}, {"-bogus"}, {"-data"}, {"-data", "x", "-out", "y", "-keep", "-3"}} {
		if _, err := RunBackupCommand(args, time.Now()); err == nil {
			t.Errorf("参数 %v 应报错", args)
		}
	}
}

func TestVerifyDatabases(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.db")
	makeTestDB(t, good, 2)
	if err := VerifyDatabases([]string{good}); err != nil {
		t.Errorf("有效的库应通过: %v", err)
	}
	bad := filepath.Join(dir, "bad.db")
	if err := os.WriteFile(bad, []byte("this is not an sqlite database file at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyDatabases([]string{good, bad}); err == nil {
		t.Error("损坏的文件应使检查失败")
	}
	if err := VerifyDatabases(nil); err == nil {
		t.Error("没有文件时应报错，不能静默通过")
	}
	if err := VerifyDatabases([]string{filepath.Join(dir, "missing.db")}); err == nil {
		t.Error("文件不存在应报错")
	}
}

// TestBackupJSONFiles：存在的运维数据文件进备份且可校验；损坏的源文件让整次备份失败，不留半成品。
func TestBackupJSONFiles(t *testing.T) {
	data, out := t.TempDir(), t.TempDir()
	makeTestDB(t, filepath.Join(data, "pay.db"), 1)
	if err := os.WriteFile(filepath.Join(data, "vps.json"), []byte(`{"next":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	dest, err := BackupDatabases(data, out, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(dest, "vps.json")
	if b, err := os.ReadFile(copied); err != nil || string(b) != `{"next":1}` {
		t.Fatalf("vps.json in backup = %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "aero_endpoints.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent source must be skipped, got %v", err)
	}
	if err := VerifyDatabases([]string{filepath.Join(dest, "pay.db"), copied}); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(data, "aero_endpoints.json"), []byte(`{broken`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BackupDatabases(data, out, 0, now.Add(time.Second)); err == nil {
		t.Fatal("corrupt JSON must fail the backup")
	}
	if left, err := os.ReadDir(out); err != nil || len(left) != 1 {
		t.Fatalf("half-made backup left behind: %v, %v", left, err)
	}
	if err := VerifyDatabases([]string{filepath.Join(data, "aero_endpoints.json")}); err == nil {
		t.Fatal("verify must reject corrupt JSON")
	}
}
