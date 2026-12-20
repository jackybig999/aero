// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"regexp"
	"strings"
	"testing"
)

var peerHexRe = regexp.MustCompile(`peer=[0-9a-f]{8}\b`)

// 中台 http.Server 的错误日志：各种写法的客户端地址都被替换，同 IP 标识稳定，监听/回环保持。
func TestPeerScrubHTTPErrorLines(t *testing.T) {
	var salt [32]byte
	salt[0] = 7
	cases := []struct{ in, ip string }{
		{"http: TLS handshake error from 198.51.100.23:51234: EOF", "198.51.100.23"},
		{"http: TLS handshake error from [2001:db8:abcd::1]:443: read: connection reset", "2001:db8:abcd::1"},
		{"http: panic serving 198.51.100.23:51234: boom", "198.51.100.23"},
		{"http: TLS handshake error from [::ffff:198.51.100.23]:9: EOF", "198.51.100.23"},
	}
	for _, c := range cases {
		got := scrubPeers(c.in, salt, true)
		if strings.Contains(got, c.ip) || !peerHexRe.MatchString(got) {
			t.Errorf("未脱敏: %q -> %q", c.in, got)
		}
	}
	a := peerHexRe.FindString(scrubPeers("from 198.51.100.23:1", salt, true))
	b := peerHexRe.FindString(scrubPeers("panic serving [::ffff:198.51.100.23]:9999", salt, true))
	if a == "" || a != b {
		t.Fatalf("同一 IP（含映射地址）标识应一致: %q vs %q", a, b)
	}
	var other [32]byte
	other[0] = 8
	if c := peerHexRe.FindString(scrubPeers("from 198.51.100.23:1", other, true)); c == a {
		t.Fatalf("不同盐应给出不同标识: %q", c)
	}
	for _, keep := range []string{"from 127.0.0.1:80: x", "accept tcp [::]:9443: too many open files", "from [::1]:7"} {
		if got := scrubPeers(keep, salt, true); got != keep {
			t.Errorf("应保持原样: %q -> %q", keep, got)
		}
	}
	if got := scrubPeers("from 198.51.100.23:1", salt, false); strings.Contains(got, "198.51.100.23") || strings.Contains(got, "peer=0") {
		t.Fatalf("盐不可用时也不得泄露: %q", got)
	}
}

// 真实的 logger 输出单行、已脱敏。
func TestPeerScrubLoggerSingleLine(t *testing.T) {
	var lines []string
	lg := newPeerScrubLogger(func(s string) { lines = append(lines, s) })
	lg.Printf("http: TLS handshake error from %s: EOF", "203.0.113.5:4444")
	if len(lines) != 1 || strings.Contains(lines[0], "203.0.113.5") || strings.HasSuffix(lines[0], "\n") || !peerHexRe.MatchString(lines[0]) {
		t.Fatalf("输出不合格: %q", lines)
	}
}
