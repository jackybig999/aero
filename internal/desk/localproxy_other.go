//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// platformListListeners 用 lsof（macOS / 多数 Linux）枚举监听端口与进程名；没有 lsof 时用 ss。
func platformListListeners(ctx context.Context) []loopbackListener {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fcn").Output(); err == nil {
		var res []loopbackListener
		proc := ""
		for _, line := range strings.Split(string(out), "\n") {
			if line == "" {
				continue
			}
			switch line[0] {
			case 'c':
				proc = line[1:]
			case 'n':
				addr := line[1:]
				i := strings.LastIndex(addr, ":")
				if i < 0 {
					continue
				}
				host := strings.Trim(addr[:i], "[]")
				if host != "127.0.0.1" && host != "*" && host != "::1" && host != "localhost" {
					continue
				}
				if port, err := strconv.Atoi(addr[i+1:]); err == nil {
					res = append(res, loopbackListener{Port: port, Process: proc})
				}
			}
		}
		return res
	}
	out, err := exec.CommandContext(ctx, "ss", "-ltnpH").Output()
	if err != nil {
		return nil
	}
	var res []loopbackListener
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		local := f[3]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		host := strings.Trim(local[:i], "[]")
		if host != "127.0.0.1" && host != "*" && host != "0.0.0.0" && host != "::1" && host != "::" {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil {
			continue
		}
		proc := ""
		if j := strings.Index(line, `users:(("`); j >= 0 {
			rest := line[j+len(`users:(("`):]
			if k := strings.Index(rest, `"`); k > 0 {
				proc = rest[:k]
			}
		}
		res = append(res, loopbackListener{Port: port, Process: proc})
	}
	return res
}
