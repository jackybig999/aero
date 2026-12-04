// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bufio"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// 默认 QUIC 接收窗口很大（连接窗口最大 128MB，按高带宽高延迟链路设计）。小内存机器上，几个并发的大流量连接
// 就可能把内存顶满。配置里没写 profile 时，按本机内存自动选档，而不是一律用最大窗口。
const (
	autoTinyMaxMB  = 768  // ≤768MB：tiny（连接窗口最大 8MB）
	autoSmallMaxMB = 2048 // ≤2GB：small（连接窗口最大 32MB）
)

// EffectiveProfile 返回实际使用的部署档位：配置显式给出就用配置，否则按内存（MB）自动选择；内存未知时用默认（空）。
func EffectiveProfile(configured string, memTotalMB uint64) string {
	if p := strings.ToLower(strings.TrimSpace(configured)); p != "" {
		return p
	}
	switch {
	case memTotalMB == 0:
		return ""
	case memTotalMB <= autoTinyMaxMB:
		return "tiny"
	case memTotalMB <= autoSmallMaxMB:
		return "small"
	}
	return ""
}

// PhysicalMemoryMB 读取可用内存上限（MB）：取 /proc/meminfo 的 MemTotal 与 cgroup 内存上限中较小者；读不到返回 0。
func PhysicalMemoryMB() uint64 {
	return minNonZero(memTotalFromMeminfo("/proc/meminfo"), cgroupLimitMB("/sys/fs/cgroup/memory.max"))
}

func minNonZero(a, b uint64) uint64 {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	case a < b:
		return a
	}
	return b
}

func memTotalFromMeminfo(path string) uint64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(sc.Text(), "MemTotal:"); ok {
			fields := strings.Fields(rest)
			if len(fields) == 0 {
				return 0
			}
			kb, err := strconv.ParseUint(fields[0], 10, 64)
			if err != nil {
				return 0
			}
			return kb / 1024
		}
	}
	return 0
}

// cgroupLimitMB 读取 cgroup v2 的内存上限；文件不存在或为 "max"（不限）时返回 0。
func cgroupLimitMB(path string) uint64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	v := strings.TrimSpace(string(b))
	if v == "" || v == "max" {
		return 0
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0
	}
	return n / (1 << 20)
}

// ApplyMemoryLimit 给 Go 运行时设软内存上限（本机内存的 75%）：接近上限时 GC 更积极地回收，而不是先把机器顶进交换区。
// 环境变量 GOMEMLIMIT 已设置时尊重用户的设置；内存未知时不设。返回实际设置的上限（字节），0 表示没有设置。
func ApplyMemoryLimit(memTotalMB uint64) int64 {
	if os.Getenv("GOMEMLIMIT") != "" || memTotalMB == 0 {
		return 0
	}
	limit := int64(memTotalMB) * (1 << 20) / 4 * 3
	debug.SetMemoryLimit(limit)
	return limit
}
