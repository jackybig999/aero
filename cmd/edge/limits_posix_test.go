// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

//go:build !windows

package main

import (
	"errors"
	"syscall"
	"testing"
)

// 回归（E2 建议）：硬上限提不上去时，软上限要退回现有硬上限，而不是什么都不做。
func TestRaiseNofileFallsBackToExistingHardLimit(t *testing.T) {
	var calls []syscall.Rlimit
	set := func(r *syscall.Rlimit) error {
		calls = append(calls, *r)
		if r.Max > 4096 {
			return errors.New("not permitted")
		}
		return nil
	}
	raiseNofile(syscall.Rlimit{Cur: 1024, Max: 4096}, set)
	if len(calls) != 2 {
		t.Fatalf("set calls = %d, want 2 (full raise then fallback)", len(calls))
	}
	if calls[1].Cur != 4096 || calls[1].Max != 4096 {
		t.Fatalf("fallback = %+v, want soft=hard=4096", calls[1])
	}
}

func TestRaiseNofileSuccessAndNoop(t *testing.T) {
	n := 0
	raiseNofile(syscall.Rlimit{Cur: 1024, Max: 2048}, func(r *syscall.Rlimit) error {
		n++
		if r.Cur != 1048576 || r.Max != 1048576 {
			t.Errorf("raise = %+v", *r)
		}
		return nil
	})
	if n != 1 {
		t.Fatalf("set calls = %d, want 1", n)
	}
	raiseNofile(syscall.Rlimit{Cur: 1048576, Max: 1048576}, func(*syscall.Rlimit) error {
		t.Error("must not call set when already high enough")
		return nil
	})
}
