// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

//go:build !windows

package main

import (
	"syscall"
)

func raiseFileLimits() {
	var rLimit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rLimit); err == nil {
		raiseNofile(rLimit, func(r *syscall.Rlimit) error { return syscall.Setrlimit(syscall.RLIMIT_NOFILE, r) })
	}
}

// raiseNofile 把文件描述符上限提到 1048576；硬上限提不上去（非 root 或容器限制）时，
// 退回“软上限 = 现有硬上限”再设一次，至少用满系统允许的值。set 由调用方注入，便于测试。
func raiseNofile(cur syscall.Rlimit, set func(*syscall.Rlimit) error) {
	if cur.Cur >= 1048576 {
		return
	}
	want := cur
	want.Cur = 1048576
	if want.Max < 1048576 {
		want.Max = 1048576
	}
	if set(&want) == nil {
		return
	}
	if cur.Max > cur.Cur {
		fallback := cur
		fallback.Cur = cur.Max
		_ = set(&fallback)
	}
}
