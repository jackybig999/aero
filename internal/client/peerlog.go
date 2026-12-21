// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net/netip"
	"regexp"
	"strings"
)

// 客户端本地 API（http.Server）的错误日志脱敏（2.1.6）。
//
// 本地 API 默认只监听回环，对端是本机浏览器，回环地址保持明文；
// 用户若把 -api 改成监听局域网/公网，net/http 的 "TLS handshake error from <ip>:<port>"、
// "panic serving <ip>:<port>" 会带上访问者地址，这里替换成 peer=<8 位十六进制>（进程内随机盐 + SHA-256，盐永不输出）。
// 与 internal/edge、internal/sub 的同名做法各自实现（组件隔离，check-imports 禁止互相 import）。

var (
	apiPeerSalt   [32]byte
	apiPeerSaltOK bool

	apiPeerAddrRe = regexp.MustCompile(`(?:\b\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:.]+(?:%[A-Za-z0-9_.-]+)?\]):\d{1,5}\b`)
)

func init() {
	if _, err := rand.Read(apiPeerSalt[:]); err == nil {
		apiPeerSaltOK = true
	}
}

func apiPeerLabel(salt [32]byte, ok bool, ip netip.Addr) string {
	if !ok {
		return "????????"
	}
	h := sha256.New()
	h.Write(salt[:])
	h.Write(ip.Unmap().AsSlice())
	return hex.EncodeToString(h.Sum(nil)[:4])
}

func scrubAPIPeers(s string, salt [32]byte, ok bool) string {
	return apiPeerAddrRe.ReplaceAllStringFunc(s, func(found string) string {
		ap, err := netip.ParseAddrPort(found)
		if err != nil {
			return found
		}
		if ip := ap.Addr().Unmap(); ip.IsLoopback() || ip.IsUnspecified() {
			return found
		}
		return "peer=" + apiPeerLabel(salt, ok, ap.Addr())
	})
}

type apiScrubWriter struct {
	salt [32]byte
	ok   bool
	sink func(string)
}

func (w apiScrubWriter) Write(p []byte) (int, error) {
	w.sink(strings.TrimRight(scrubAPIPeers(string(p), w.salt, w.ok), "\r\n"))
	return len(p), nil
}

// NewAPIErrorLog 返回给本地 API http.Server.ErrorLog 用的 logger：写标准 log，其中的非回环对端地址已脱敏。
func NewAPIErrorLog() *log.Logger {
	return newAPIErrorLog(func(s string) { log.Print(s) })
}

func newAPIErrorLog(sink func(string)) *log.Logger {
	return log.New(apiScrubWriter{salt: apiPeerSalt, ok: apiPeerSaltOK, sink: sink}, "", 0)
}
