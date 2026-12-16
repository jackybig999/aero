// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import "encoding/binary"

// ipv4Header 校验 IPv4 头并返回头长；不合法返回 0。pkt 可以比总长度长（尾部杂字节不处理）。
func ipv4Header(pkt []byte) int {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return 0
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return 0
	}
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if total < ihl || total > len(pkt) {
		return 0
	}
	return ihl
}
