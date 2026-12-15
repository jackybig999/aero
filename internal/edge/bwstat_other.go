//go:build !linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import "errors"

// nicStats 在非 Linux 平台不可用：测量照常进行，但没有“节点空闲”与“有人上线”的保护（会告警）。
func nicStats() (rx, tx uint64, err error) {
	return 0, 0, errors.New("NIC counters are only available on Linux")
}
