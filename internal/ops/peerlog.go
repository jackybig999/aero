// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package ops

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

// 中台 HTTP 服务错误日志里的客户端源地址脱敏（2.1.5-B2）。
//
// net/http 会把对端地址写进错误日志（"TLS handshake error from <ip>:<port>"、"panic serving <ip>:<port>"），
// 公网上的扫描器因此会把自己的 IP 留在 journal 里。这里把任意 ip:port / [v6]:port 替成 peer=<8 位十六进制>：
// SHA-256(进程内随机盐‖IP) 的前 4 字节，只哈希 IP、不含端口；同进程内同一 IP 标识稳定，重启后变化，盐永不输出。
// 与 internal/edge/peerlog.go 同一做法但各自实现（组件隔离，check-imports 禁止互相 import）。
// 中台不提供明文开关（用户 2026-12-20 裁决：直接脱敏）。回环、未指定地址（监听用的 [::]:9443）与本机自己的接口地址保持明文
// （本机公网 IP 不是客户端隐私，"read tcp A->B" 里的 A 不该被哈希成看不懂的标识；2.1.6）。

var (
	peerSalt   [32]byte
	peerSaltOK bool

	// 与 edge 一致：匹配 IPv4:port 与 [IPv6]:port，再经 netip 校验。
	peerAddrPortRe = regexp.MustCompile(`(?:\b\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:.]+(?:%[A-Za-z0-9_.-]+)?\]):\d{1,5}\b`)
)

func init() {
	if _, err := rand.Read(peerSalt[:]); err == nil {
		peerSaltOK = true
	}
}

// peerLabel 返回 ip 的 8 位十六进制标识；盐不可用（系统随机数失败，实际不会发生）时给固定占位，宁可丢信息也不泄露。
func peerLabel(salt [32]byte, ok bool, ip netip.Addr) string {
	if !ok {
		return "????????"
	}
	h := sha256.New()
	h.Write(salt[:])
	h.Write(ip.Unmap().AsSlice())
	return hex.EncodeToString(h.Sum(nil)[:4])
}

// scrubPeers 把 s 里的 ip:port 替换为 peer=<8hex>。不区分源与目的（net/http 的 "read tcp <本机>:443-><客户端>:port"
// 里本机地址也会被替换，换来的是客户端地址一定不漏）。
func scrubPeers(s string, salt [32]byte, ok bool) string {
	return peerAddrPortRe.ReplaceAllStringFunc(s, func(found string) string {
		ap, err := netip.ParseAddrPort(found)
		if err != nil {
			return found
		}
		ip := ap.Addr().Unmap()
		if ip.IsLoopback() || ip.IsUnspecified() {
			return found
		}
		if _, own := ownAddrs()[ip]; own {
			return found
		}
		return "peer=" + peerLabel(salt, ok, ap.Addr())
	})
}

type peerScrubWriter struct {
	salt [32]byte
	ok   bool
	sink func(string)
}

func (w peerScrubWriter) Write(p []byte) (int, error) {
	w.sink(strings.TrimRight(scrubPeers(string(p), w.salt, w.ok), "\r\n"))
	return len(p), nil
}

// NewPeerScrubLogger 返回给 http.Server.ErrorLog 用的 logger：输出写标准 log（与其他日志同时间戳同位置），
// 其中的客户端地址已脱敏。
func NewPeerScrubLogger() *log.Logger {
	return newPeerScrubLogger(func(s string) { log.Print(s) })
}

func newPeerScrubLogger(sink func(string)) *log.Logger {
	return log.New(peerScrubWriter{salt: peerSalt, ok: peerSaltOK, sink: sink}, "", 0)
}

// ownAddrs 返回本机全部接口地址，缓存 30 秒（只在写日志时调用，不在数据路径上）。
// 变量形式便于测试替换。查询失败时沿用上一份结果（首次失败为空集合，其余脱敏规则照常）。
var ownAddrs = newOwnAddrCache(30*time.Second, net.InterfaceAddrs)

func newOwnAddrCache(ttl time.Duration, query func() ([]net.Addr, error)) func() map[netip.Addr]struct{} {
	var (
		mu      sync.Mutex
		addrs   = map[netip.Addr]struct{}{}
		fetched time.Time
	)
	return func() map[netip.Addr]struct{} {
		mu.Lock()
		defer mu.Unlock()
		if !fetched.IsZero() && time.Since(fetched) < ttl {
			return addrs
		}
		fetched = time.Now()
		ifAddrs, err := query()
		if err != nil {
			return addrs
		}
		next := make(map[netip.Addr]struct{}, len(ifAddrs))
		for _, a := range ifAddrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					next[ip.Unmap()] = struct{}{}
				}
			}
		}
		addrs = next
		return addrs
	}
}
