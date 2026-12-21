// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"regexp"
	"strings"
	"testing"
)

var apiPeerHexRe = regexp.MustCompile(`peer=[0-9a-f]{8}\b`)

// 本地 API 的错误日志：非回环对端被替换，回环与监听地址保持，输出单行。
func TestAPIErrorLogScrubsNonLoopback(t *testing.T) {
	var lines []string
	lg := newAPIErrorLog(func(s string) { lines = append(lines, s) })
	lg.Printf("http: TLS handshake error from %s: EOF", "198.51.100.23:51234")
	lg.Printf("http: panic serving [2001:db8::9]:51234: boom")
	lg.Printf("http: error from %s", "127.0.0.1:5000")
	lg.Printf("http: Accept error: accept tcp [::]:19877: too many open files")
	if len(lines) != 4 {
		t.Fatalf("lines=%v", lines)
	}
	for _, l := range lines[:2] {
		if strings.Contains(l, "198.51.100.23") || strings.Contains(l, "2001:db8") || !apiPeerHexRe.MatchString(l) || strings.HasSuffix(l, "\n") {
			t.Fatalf("未脱敏: %q", l)
		}
	}
	if !strings.Contains(lines[2], "127.0.0.1:5000") || !strings.Contains(lines[3], "[::]:19877") {
		t.Fatalf("回环/监听地址应保持: %q %q", lines[2], lines[3])
	}
	var salt [32]byte
	if got := scrubAPIPeers("from 198.51.100.23:1", salt, false); strings.Contains(got, "198.51.100.23") {
		t.Fatalf("盐不可用时也不得泄露: %q", got)
	}
}
