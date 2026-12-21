// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"
)

// 日志里的客户端源地址脱敏（2.1.5-B）。
//
// 默认只写 peer=<8 位十六进制>：SHA-256(进程内随机盐‖IP) 的前 4 字节，只哈希 IP、不含端口。
// 同一进程内同一 IP 标识稳定（能看出是不是同一个人），重启后变化，盐只在内存里、永不打印。
// 配置项 log_peer_ip=true 时改为记录明文（运维自担隐私责任，启动时会明确提示）。
// 回环、隧道内地址（10.88.0.0/16、fd88::/16）、节点自己的接口地址不是客户端公网地址，照常明文，方便排障。

// peerMasker 持有盐与“是否记录明文”开关。零值不可用，用 newPeerMasker 构造。
type peerMasker struct {
	salt   [32]byte
	saltOK bool
	plain  atomic.Bool
}

func newPeerMasker() *peerMasker {
	m := &peerMasker{}
	if _, err := rand.Read(m.salt[:]); err == nil {
		m.saltOK = true
	}
	return m
}

// SetPlain 切换是否记录明文源地址（log_peer_ip）。
func (m *peerMasker) SetPlain(v bool) { m.plain.Store(v) }

// Plain 返回当前是否记录明文。
func (m *peerMasker) Plain() bool { return m.plain.Load() }

var (
	tunnelV4 = netip.MustParsePrefix("10.88.0.0/16")
	tunnelV6 = netip.MustParsePrefix("fd88::/16")
)

// exempt 报告 ip 是否无需脱敏：回环、未指定地址（监听用的 [::]:443）、隧道内地址，
// 以及节点自己的接口地址（节点公网 IP 不是客户端隐私；net/http 的 "read tcp A->B" 里 A 是本机，不该被哈希成看不懂的标识）。
func exempt(ip netip.Addr) bool {
	if ip.IsLoopback() || ip.IsUnspecified() || tunnelV4.Contains(ip) || tunnelV6.Contains(ip) {
		return true
	}
	_, own := edgeLocalAddrs()[ip]
	return own
}

// label 返回 ip 的 8 位十六进制标识。盐不可用（系统随机数失败，实际不会发生）时返回固定占位，宁可丢信息也不泄露。
func (m *peerMasker) label(ip netip.Addr) string {
	if !m.saltOK {
		return "????????"
	}
	h := sha256.New()
	h.Write(m.salt[:])
	h.Write(ip.Unmap().AsSlice())
	return hex.EncodeToString(h.Sum(nil)[:4])
}

// Peer 返回日志里用来表示 addr 的片段：脱敏时为 "peer=<8hex>"，明文模式或豁免地址为 "remote=<ip:port>"。
func (m *peerMasker) Peer(addr net.Addr) string {
	if addr == nil {
		return "peer=unknown"
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		if m.Plain() {
			return "remote=" + addr.String()
		}
		return "peer=unparsed"
	}
	if m.Plain() || exempt(ap.Addr().Unmap()) {
		return "remote=" + addr.String()
	}
	return "peer=" + m.label(ap.Addr())
}

// addrPortRe 匹配文本里的 IPv4:port 与 [IPv6]:port（含 net/http 错误日志中的 "from 1.2.3.4:5678"、
// "panic serving [2001:db8::1]:5678"）。匹配到的片段还要经 netip 校验，不是合法地址就原样保留。
var addrPortRe = regexp.MustCompile(`(?:\b\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:.]+(?:%[A-Za-z0-9_.-]+)?\]):\d{1,5}\b`)

// Scrub 把 s 里的 ip:port 替换为 peer=<8hex>；明文模式原样返回。
// 不区分源与目的，凡不在豁免范围内的地址都替换：net/http 的 "read tcp <本机>:443-><客户端>:port" 里本机地址属豁免（保持明文），客户端地址一定被替换；
// 回环、隧道内地址与节点自己的接口地址豁免。正则只认前面不紧贴字母数字的地址（net/http、http2 实际不会那样输出）。
func (m *peerMasker) Scrub(s string) string {
	if m.Plain() {
		return s
	}
	return addrPortRe.ReplaceAllStringFunc(s, func(found string) string {
		ap, err := netip.ParseAddrPort(found)
		if err != nil || exempt(ap.Addr().Unmap()) {
			return found
		}
		return "peer=" + m.label(ap.Addr())
	})
}

// scrubWriter 把写入的每条日志脱敏后交给 sink（默认写标准 log，保持与其他日志一样的时间戳与输出位置）。
type scrubWriter struct {
	m    *peerMasker
	sink func(string)
}

func (w scrubWriter) Write(p []byte) (int, error) {
	w.sink(strings.TrimRight(w.m.Scrub(string(p)), "\r\n"))
	return len(p), nil
}

// newScrubLogger 返回给 http.Server.ErrorLog 用的 logger。sink 为 nil 时写标准 log。
func newScrubLogger(m *peerMasker, sink func(string)) *log.Logger {
	if sink == nil {
		sink = func(s string) { log.Print(s) }
	}
	var w io.Writer = scrubWriter{m: m, sink: sink}
	return log.New(w, "", 0)
}

// peerLog 是进程级的源地址脱敏器：QSTAT 与 serve.go 里 http.Server 的 ErrorLog 共用同一个盐，同一 IP 标识一致。
// 中台（internal/sub）是另一个进程，有自己独立的盐，两边的标识不能互相对照。
var peerLog = newPeerMasker()
