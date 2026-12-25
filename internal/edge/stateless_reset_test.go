// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStatelessResetKeyPersists(t *testing.T) {
	dir := t.TempDir()
	first, err := loadStatelessResetKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	again, err := loadStatelessResetKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if *first != *again {
		t.Fatal("重启后密钥变了，旧连接收不到有效的 reset")
	}
	path := filepath.Join(dir, statelessResetKeyFile)
	if fi, err := os.Stat(path); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("密钥文件权限 %v 应只有属主可读", fi.Mode().Perm())
	}
	// 损坏（长度不对）时重新生成
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	regen, err := loadStatelessResetKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if *regen == *first {
		t.Fatal("损坏的密钥文件应换新密钥")
	}
}

func TestPortResetKeyDiffersPerPort(t *testing.T) {
	master, err := loadStatelessResetKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, b := portResetKey(master, 443), portResetKey(master, 2083)
	if *a == *b || *a == *master {
		t.Fatal("不同端口必须用不同的密钥，否则一个端口回出的 reset 能切断另一个端口上的连接")
	}
	if *a != *portResetKey(master, 443) {
		t.Fatal("同一端口重启后密钥必须一致")
	}
}
