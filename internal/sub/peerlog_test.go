// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"errors"
	"net"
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

// 本机自己的接口地址不脱敏，客户端地址照常替换；查询失败沿用上一份结果。
// 本用例替换包级 ownAddrs，不得 t.Parallel。
func TestPeerScrubKeepsOwnAddress(t *testing.T) {
	prev := ownAddrs
	t.Cleanup(func() { ownAddrs = prev })
	fail := false
	ownAddrs = newOwnAddrCache(0, func() ([]net.Addr, error) {
		if fail {
			return nil, errors.New("boom")
		}
		return []net.Addr{&net.IPNet{IP: net.ParseIP("203.0.113.7"), Mask: net.CIDRMask(24, 32)}}, nil
	})
	var salt [32]byte
	salt[0] = 7
	got := scrubPeers("read tcp 203.0.113.7:9443->198.51.100.23:51234: i/o timeout", salt, true)
	if !strings.Contains(got, "203.0.113.7:9443") || strings.Contains(got, "198.51.100.23") || !peerHexRe.MatchString(got) {
		t.Fatalf("本机地址应明文、客户端应脱敏: %q", got)
	}
	fail = true // 下一次刷新失败：仍沿用上一份
	if got := scrubPeers("from 203.0.113.7:1", salt, true); !strings.Contains(got, "203.0.113.7") {
		t.Fatalf("查询失败应沿用上一份本机地址: %q", got)
	}
}
