//go:build linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// nicStats 返回默认路由所在网卡累计的接收与发送字节（/sys/class/net/<网卡>/statistics）。
func nicStats() (rx, tx uint64, err error) {
	ifc, err := defaultRouteIface("/proc/net/route")
	if err != nil {
		return 0, 0, err
	}
	dir := filepath.Join("/sys/class/net", ifc, "statistics")
	if rx, err = readUint(filepath.Join(dir, "rx_bytes")); err != nil {
		return 0, 0, err
	}
	if tx, err = readUint(filepath.Join(dir, "tx_bytes")); err != nil {
		return 0, 0, err
	}
	return rx, tx, nil
}

// defaultRouteIface 从路由表文件（/proc/net/route 格式）取默认路由的网卡名。
func defaultRouteIface(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // 表头
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		// Iface Destination Gateway Flags ...；Destination 全零且带 RTF_GATEWAY(0x2) 为默认路由
		if len(fields) >= 4 && fields[1] == "00000000" {
			if flags, err := strconv.ParseUint(fields[3], 16, 32); err == nil && flags&0x2 != 0 {
				return fields[0], nil
			}
		}
	}
	return "", fmt.Errorf("no default route in %s", path)
}

func readUint(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}
