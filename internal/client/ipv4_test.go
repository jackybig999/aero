// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import "testing"

func TestIPv4Header(t *testing.T) {
	ok := mkPkt(6, 40, 0)
	if got := ipv4Header(ok); got != 20 {
		t.Fatalf("合法包头长 = %d，期望 20", got)
	}
	withOptions := mkPkt(6, 60, 0)
	withOptions[0] = 0x46 // IHL=6 → 24 字节
	if got := ipv4Header(withOptions); got != 24 {
		t.Fatalf("带选项的头长 = %d，期望 24", got)
	}
	trailing := append(mkPkt(6, 40, 0), 1, 2, 3) // 尾部杂字节不处理
	if got := ipv4Header(trailing); got != 20 {
		t.Fatalf("尾部有多余字节时头长 = %d，期望 20", got)
	}
	short := mkPkt(6, 40, 0)[:30] // 总长度大于实际长度
	bad := map[string][]byte{
		"过短":       {0x45, 0, 0},
		"不是 IPv4":  append([]byte{0x60}, make([]byte, 39)...),
		"IHL 小于 5": func() []byte { b := mkPkt(6, 40, 0); b[0] = 0x44; return b }(),
		"总长度大于数据":  short,
	}
	for name, b := range bad {
		if got := ipv4Header(b); got != 0 {
			t.Errorf("%s：应返回 0，得到 %d", name, got)
		}
	}
}
