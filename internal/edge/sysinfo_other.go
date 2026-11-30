// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2025 Aero AI System

//go:build !linux

package edge

import (
	"runtime"
	"time"
)

func statfsDiskUsage(rootDir string, m *SystemMetrics) {
}

func diskBytes(dir string) (total, used uint64, ok bool) { return 0, 0, false }

// collectPlatformMetrics 非 Linux 平台无法采集宿主机硬件指标，全部返回 0 并通过 Platform/UptimeFormatted 标明不可用。
func collectPlatformMetrics(prev *rawMetricsSample) (*SystemMetrics, *rawMetricsSample) {
	return &SystemMetrics{
		UptimeFormatted: "unavailable",
		SampledAt:       time.Now(),
		Platform:        runtime.GOOS + " (metrics unavailable)",
	}, nil
}
