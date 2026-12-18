//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// 日志路径不是常规文件（FIFO、符号链接）：拒绝而不是去打开——对 FIFO 的 os.Open 会一直阻塞，把请求挂住。
func TestReadLogTailRejectsNonRegularFiles(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo.log")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := readLogTail(fifo, 10); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO must be rejected")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("readLogTail blocked on a FIFO")
	}
	real := filepath.Join(dir, "real.log")
	if err := os.WriteFile(real, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.log")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if _, err := readLogTail(link, 10); err == nil {
		t.Fatal("a symlink must be rejected")
	}
}
