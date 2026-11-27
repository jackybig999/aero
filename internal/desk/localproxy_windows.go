//go:build windows

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"encoding/csv"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// platformListListeners 用 netstat -ano 取监听端口与 PID，再用 tasklist 取 PID 对应的进程名。
// 监听行以“外部地址 :0”识别（状态列在中文系统里会本地化，不能依赖）。
func platformListListeners(ctx context.Context) []loopbackListener {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	run := func(name string, args ...string) []byte {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		out, err := cmd.Output()
		if err != nil {
			return nil
		}
		return out
	}
	ns := run("netstat", "-ano", "-p", "tcp")
	if ns == nil {
		return nil
	}
	portPID := map[int]int{}
	for _, line := range strings.Split(string(ns), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || !strings.EqualFold(f[0], "TCP") || !(strings.HasSuffix(f[2], ":0")) {
			continue
		}
		local := f[1]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		host := strings.Trim(local[:i], "[]")
		if host != "127.0.0.1" && host != "0.0.0.0" && host != "::1" && host != "::" {
			continue
		}
		port, err1 := strconv.Atoi(local[i+1:])
		pid, err2 := strconv.Atoi(f[len(f)-1])
		if err1 != nil || err2 != nil {
			continue
		}
		portPID[port] = pid
	}
	if len(portPID) == 0 {
		return nil
	}
	names := map[int]string{}
	if tl := run("tasklist", "/fo", "csv", "/nh"); tl != nil {
		recs, _ := csv.NewReader(strings.NewReader(string(tl))).ReadAll()
		for _, r := range recs {
			if len(r) >= 2 {
				if pid, err := strconv.Atoi(r[1]); err == nil {
					names[pid] = r[0]
				}
			}
		}
	}
	out := make([]loopbackListener, 0, len(portPID))
	for port, pid := range portPID {
		out = append(out, loopbackListener{Port: port, Process: names[pid]})
	}
	return out
}
