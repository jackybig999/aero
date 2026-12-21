// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

var peerHexRe = regexp.MustCompile(`peer=[0-9a-f]{8}\b`)

func udp(ip string, port int) net.Addr { return &net.UDPAddr{IP: net.ParseIP(ip), Port: port} }

// 默认脱敏：QSTAT 的片段不含明文 IP 与端口；同 IP 同进程稳定、不同 IP 不同；不依赖端口。
func TestPeerMaskDefaultHidesAddress(t *testing.T) {
	m := newPeerMasker()
	a := m.Peer(udp("203.0.113.9", 40001))
	if !peerHexRe.MatchString(a) || strings.Contains(a, "203.0.113.9") || strings.Contains(a, "40001") {
		t.Fatalf("默认应只输出 peer=<8hex>，实际 %q", a)
	}
	if b := m.Peer(udp("203.0.113.9", 50002)); a != b {
		t.Fatalf("同一 IP 不同端口标识应一致: %q vs %q", a, b)
	}
	if c := m.Peer(udp("203.0.113.10", 40001)); a == c {
		t.Fatalf("不同 IP 标识不应相同: %q", a)
	}
	if v6 := m.Peer(udp("2001:db8::7", 443)); !peerHexRe.MatchString(v6) || strings.Contains(v6, "2001") {
		t.Fatalf("IPv6 未脱敏: %q", v6)
	}
	// IPv4 映射地址与 IPv4 同一标识
	if mapped := m.Peer(udp("::ffff:203.0.113.9", 1)); mapped != a {
		t.Fatalf("映射地址应与 IPv4 一致: %q vs %q", mapped, a)
	}
	// 不同进程（不同盐）标识不同
	if other := newPeerMasker().Peer(udp("203.0.113.9", 1)); other == a {
		t.Fatalf("两个独立盐给出了相同标识 %q（盐没生效）", a)
	}
}

// 开关打开才记明文；回环与隧道内地址任何时候都明文。
func TestPeerMaskPlainAndExempt(t *testing.T) {
	m := newPeerMasker()
	if got := m.Peer(udp("203.0.113.9", 40001)); strings.Contains(got, "203.0.113.9") {
		t.Fatalf("默认泄露: %q", got)
	}
	for _, ip := range []string{"127.0.0.1", "10.88.3.4", "fd88::5", "::1"} {
		if got := m.Peer(udp(ip, 1)); !strings.Contains(got, ip) {
			t.Fatalf("豁免地址 %s 应保持明文: %q", ip, got)
		}
	}
	m.SetPlain(true)
	if got := m.Peer(udp("203.0.113.9", 40001)); got != "remote=203.0.113.9:40001" {
		t.Fatalf("明文模式应保持旧格式，实际 %q", got)
	}
	if got := m.Scrub("http: TLS handshake error from 203.0.113.9:5555: EOF"); !strings.Contains(got, "203.0.113.9:5555") {
		t.Fatalf("明文模式 Scrub 不应改写: %q", got)
	}
}

// net/http 错误日志里的各种写法都要被替换（IPv4、IPv6、panic serving），回环保持。
func TestPeerScrubHTTPErrorLines(t *testing.T) {
	m := newPeerMasker()
	cases := []struct{ in, ip string }{
		{"http: TLS handshake error from 198.51.100.23:51234: EOF", "198.51.100.23"},
		{"http: TLS handshake error from [2001:db8:abcd::1]:443: read: connection reset", "2001:db8:abcd::1"},
		{"http: panic serving 198.51.100.23:51234: boom", "198.51.100.23"},
		{"http2: server: error reading preface from client 198.51.100.77:9: EOF", "198.51.100.77"},
		{"from [fe80::1%eth0]:5 x", "fe80::1"},
	}
	for _, c := range cases {
		got := m.Scrub(c.in)
		if strings.Contains(got, c.ip) || !peerHexRe.MatchString(got) {
			t.Errorf("未脱敏: %q -> %q", c.in, got)
		}
	}
	// 同一 IP 在两种行里标识一致，且与 QSTAT 一致
	l1 := peerHexRe.FindString(m.Scrub("from 198.51.100.23:1"))
	l2 := peerHexRe.FindString(m.Peer(udp("198.51.100.23", 99)))
	if l1 == "" || l1 != l2 {
		t.Fatalf("ErrorLog 与 QSTAT 标识不一致: %q vs %q", l1, l2)
	}
	if got := m.Scrub("from 127.0.0.1:80: x"); got != "from 127.0.0.1:80: x" {
		t.Fatalf("回环应保持: %q", got)
	}
	if got := m.Scrub("http: Accept error: accept tcp [::]:443: too many open files; retrying"); !strings.Contains(got, "[::]:443") {
		t.Fatalf("监听用的未指定地址应保持: %q", got)
	}
	if got := m.Scrub("target 10.88.1.2:443 ok, version 1.2.3"); !strings.Contains(got, "10.88.1.2:443") {
		t.Fatalf("隧道地址应保持: %q", got)
	}
}

// newHTTPServer 的 ErrorLog 必须经过脱敏。本用例是手工调用 Printf 模拟 net/http 的错误行，不是真实的 TLS 握手：
// 回环连接在豁免范围内，集成测试看不到哈希效果；真实效果靠升级后在节点上实测。
func TestHTTPServerErrorLogScrubbed(t *testing.T) {
	var lines []string
	m := newPeerMasker()
	lg := newScrubLogger(m, func(s string) { lines = append(lines, s) })
	lg.Printf("http: TLS handshake error from %s: EOF", "198.51.100.23:51234")
	lg.Printf("http: TLS handshake error from %s: EOF", "[2001:db8::9]:51234")
	if len(lines) != 2 {
		t.Fatalf("lines=%v", lines)
	}
	for _, l := range lines {
		if strings.Contains(l, "198.51.100.23") || strings.Contains(l, "2001:db8") || strings.HasSuffix(l, "\n") || !peerHexRe.MatchString(l) {
			t.Fatalf("ErrorLog 输出不合格: %q", l)
		}
	}
	if srv := newHTTPServer(http.NotFoundHandler(), nil); srv.ErrorLog == nil {
		t.Fatal("newHTTPServer 必须设置 ErrorLog")
	}
}

// 真实接线：newHTTPServer 的 ErrorLog 写到标准 log，输出里不得有明文源地址；开关打开后才有。
// 本用例改了全局 log 输出与 peerLog，不得设为 t.Parallel（会影响并发用例的日志与脱敏开关）。
func TestHTTPServerErrorLogWired(t *testing.T) {
	var buf bytes.Buffer
	prevW, prevF, prevPlain := log.Writer(), log.Flags(), peerLog.Plain()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prevW); log.SetFlags(prevF); peerLog.SetPlain(prevPlain) }()

	peerLog.SetPlain(false)
	srv := newHTTPServer(http.NotFoundHandler(), nil)
	srv.ErrorLog.Printf("http: TLS handshake error from %s: EOF", "198.51.100.23:51234")
	if out := buf.String(); strings.Contains(out, "198.51.100.23") || !peerHexRe.MatchString(out) || !strings.HasSuffix(out, "EOF\n") {
		t.Fatalf("默认应脱敏且单行输出，实际 %q", out)
	}
	buf.Reset()
	peerLog.SetPlain(true)
	srv.ErrorLog.Printf("http: TLS handshake error from %s: EOF", "198.51.100.23:51234")
	if out := buf.String(); !strings.Contains(out, "198.51.100.23:51234") {
		t.Fatalf("log_peer_ip=true 应记录明文，实际 %q", out)
	}
}

// 配置项：默认 false；ConfigSet 校验布尔；ConfigGet 默认返回 false。
func TestConfigLogPeerIP(t *testing.T) {
	path := t.TempDir() + "/edge.json"
	if v, err := ConfigGet(path, "log_peer_ip"); err != nil || v != "false" {
		t.Fatalf("默认应为 false: %q %v", v, err)
	}
	if _, err := ConfigSet(path, "log_peer_ip", "yes"); err == nil {
		t.Fatal("非法布尔值被接受")
	}
	if _, err := ConfigSet(path, "log_peer_ip", "true"); err != nil {
		t.Fatal(err)
	}
	if v, _ := ConfigGet(path, "log_peer_ip"); v != "true" {
		t.Fatalf("写入后读回 %q", v)
	}
	// 手改成字符串：节点解析会失败，ConfigGet 不能静默显示 false
	if err := os.WriteFile(path, []byte(`{"log_peer_ip":"true"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := ConfigGet(path, "log_peer_ip"); err == nil {
		t.Fatalf("非布尔值应报错，实际返回 %q", v)
	}
	if _, err := ConfigSet(path, "log_peer_ip", "true"); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, it := range CheckNode(path) {
		if it.Name == "log_peer_ip" {
			found = true
			if it.Level != "WARN" {
				t.Fatalf("开启明文应为 WARN: %+v", it)
			}
		}
	}
	if !found {
		t.Fatal("check 里没有 log_peer_ip 项")
	}
}

// 节点自己的接口地址不脱敏（read tcp A->B 里的 A），客户端地址照常替换。
// 本用例替换全局本机地址缓存，不得 t.Parallel。
func TestScrubKeepsOwnInterfaceAddress(t *testing.T) {
	prev := edgeLocalAddrCache.Load()
	t.Cleanup(func() { edgeLocalAddrCache.Store(prev) })
	own := netip.MustParseAddr("203.0.113.7")
	edgeLocalAddrCache.Store(&edgeLocalAddrSnapshot{
		addrs:   map[netip.Addr]struct{}{own: {}},
		fetched: time.Now(),
	})
	m := newPeerMasker()
	got := m.Scrub("read tcp 203.0.113.7:443->198.51.100.23:51234: i/o timeout")
	if !strings.Contains(got, "203.0.113.7:443") {
		t.Fatalf("节点自己的地址应保持明文: %q", got)
	}
	if strings.Contains(got, "198.51.100.23") || !peerHexRe.MatchString(got) {
		t.Fatalf("客户端地址必须脱敏: %q", got)
	}
	// IPv4 映射的 IPv6 写法同样视为本机
	if got := m.Scrub("x [::ffff:203.0.113.7]:443"); !strings.Contains(got, "203.0.113.7") {
		t.Fatalf("映射写法的本机地址应保持: %q", got)
	}
	if p := m.Peer(udp("203.0.113.7", 1)); !strings.HasPrefix(p, "remote=") {
		t.Fatalf("本机地址 Peer 应为 remote=: %q", p)
	}
	if p := m.Peer(udp("198.51.100.23", 1)); !strings.HasPrefix(p, "peer=") {
		t.Fatalf("客户端地址 Peer 应脱敏: %q", p)
	}
}
