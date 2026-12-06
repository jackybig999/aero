// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const relayTestPass = "p@ss:w0rd/secret"

// relayTestEcho 启动一个回显服务，返回地址与“已接受连接数”读取函数。
func relayTestEcho(t *testing.T) (string, func() int) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	n := 0
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			n++
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String(), func() int { mu.Lock(); defer mu.Unlock(); return n }
}

// relayTestRec 记录假上游收到的内容。
type relayTestRec struct {
	mu      sync.Mutex
	targets []string // 浏览器经中继请求的目标（域名或 IP 原样）
	users   []string
}

func (r *relayTestRec) add(target, user string) {
	r.mu.Lock()
	r.targets = append(r.targets, target)
	r.users = append(r.users, user)
	r.mu.Unlock()
}

func (r *relayTestRec) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.targets...)
}

// relayTestSocksUpstream 是要求用户名密码的假 SOCKS5 上游；无论请求什么目标都连到 echoAddr。
func relayTestSocksUpstream(t *testing.T, user, pass, echoAddr string) (string, int, *relayTestRec) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rec := &relayTestRec{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var h [2]byte
				if _, err := io.ReadFull(c, h[:]); err != nil {
					return
				}
				ms := make([]byte, h[1])
				if _, err := io.ReadFull(c, ms); err != nil {
					return
				}
				has2 := false
				for _, m := range ms {
					if m == 2 {
						has2 = true
					}
				}
				if !has2 {
					_, _ = c.Write([]byte{5, 0xFF})
					return
				}
				_, _ = c.Write([]byte{5, 2})
				var v [2]byte
				if _, err := io.ReadFull(c, v[:]); err != nil {
					return
				}
				u := make([]byte, v[1])
				_, _ = io.ReadFull(c, u)
				var pl [1]byte
				_, _ = io.ReadFull(c, pl[:])
				p := make([]byte, pl[0])
				_, _ = io.ReadFull(c, p)
				if string(u) != user || string(p) != pass {
					_, _ = c.Write([]byte{1, 1})
					return
				}
				_, _ = c.Write([]byte{1, 0})
				var rq [4]byte
				if _, err := io.ReadFull(c, rq[:]); err != nil {
					return
				}
				var target string
				switch rq[3] {
				case 1:
					var a [4]byte
					_, _ = io.ReadFull(c, a[:])
					target = net.IP(a[:]).String()
				case 3:
					var l [1]byte
					_, _ = io.ReadFull(c, l[:])
					d := make([]byte, l[0])
					_, _ = io.ReadFull(c, d)
					target = string(d)
				default:
					return
				}
				var pt [2]byte
				_, _ = io.ReadFull(c, pt[:])
				rec.add(fmt.Sprintf("%s:%d", target, int(pt[0])<<8|int(pt[1])), string(u))
				e, err := net.Dial("tcp", echoAddr)
				if err != nil {
					_, _ = c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer e.Close()
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				_ = c.SetDeadline(time.Time{})
				go func() { _, _ = io.Copy(e, c); _ = e.(*net.TCPConn).CloseWrite() }() // 只半关闭，让回显数据还能写回
				_, _ = io.Copy(c, e)
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	host, ps, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(ps)
	return host, port, rec
}

// relayTestHTTPHandler 是要求 Basic 认证的假 HTTP(S) 代理，CONNECT 后接到 echoAddr。
func relayTestHTTPHandler(echoAddr, user, pass string, rec *relayTestRec) http.Handler {
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "only CONNECT", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Proxy-Authorization") != want {
			w.Header().Set("Proxy-Authenticate", `Basic realm="x"`)
			http.Error(w, "auth", http.StatusProxyAuthRequired)
			return
		}
		rec.add(r.Host, user)
		e, err := net.Dial("tcp", echoAddr)
		if err != nil {
			http.Error(w, "dial", http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		c, _, err := hj.Hijack()
		if err != nil {
			_ = e.Close()
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() { _, _ = io.Copy(e, c); _ = e.(*net.TCPConn).CloseWrite() }()
		go func() { _, _ = io.Copy(c, e); _ = c.Close(); _ = e.Close() }()
	})
}

// relayTestStart 启动中继，测试结束自动关闭。
func relayTestStart(t *testing.T, cfg browserRelayConfig) *browserRelay {
	t.Helper()
	r, err := startBrowserRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

// relayTestSocksClient 扮演浏览器：向中继做 SOCKS5 CONNECT，返回连接与回复码。
func relayTestSocksClient(t *testing.T, relayAddr, domain string, port int) (net.Conn, byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp", relayAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(c, sel[:]); err != nil || sel[1] != 0 {
		t.Fatalf("方法选择 = %v, err=%v", sel, err)
	}
	req := append([]byte{5, 1, 0, 3, byte(len(domain))}, domain...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		t.Fatalf("读取回复失败: %v", err)
	}
	return c, rep[1]
}

func relayTestExpectEcho(t *testing.T, c net.Conn) {
	t.Helper()
	msg := []byte("hello-through-relay")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("回显读取失败: %v", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("回显 = %q", got)
	}
}

func TestRelaySocks5UpstreamAuthAndDomain(t *testing.T) {
	echo, _ := relayTestEcho(t)
	host, port, rec := relayTestSocksUpstream(t, "u1", relayTestPass, echo)
	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "socks5", Host: host, Port: port, Username: "u1", Password: relayTestPass}})

	c, rep := relayTestSocksClient(t, r.Addr(), "no-such-host.invalid", 443)
	if rep != 0 {
		t.Fatalf("回复码 = %d", rep)
	}
	relayTestExpectEcho(t, c)
	// 域名必须原样交给上游，而不是在本机解析后换成 IP。
	if got := rec.snapshot(); len(got) != 1 || got[0] != "no-such-host.invalid:443" {
		t.Fatalf("上游收到的目标 = %v", got)
	}
}

func TestRelaySocks5UpstreamWrongCreds(t *testing.T) {
	echo, echoN := relayTestEcho(t)
	host, port, _ := relayTestSocksUpstream(t, "u1", relayTestPass, echo)
	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "socks5", Host: host, Port: port, Username: "u1", Password: "wrong"}})

	_, rep := relayTestSocksClient(t, r.Addr(), "example.com", 80)
	if rep == 0 {
		t.Fatal("上游认证失败时应拒绝")
	}
	if echoN() != 0 {
		t.Fatal("认证失败后不应连到目标")
	}
	st := r.Stats()
	if st.Failed != 1 || !strings.Contains(st.LastError, "认证") {
		t.Fatalf("Stats = %+v", st)
	}
	if strings.Contains(st.LastError, "wrong") {
		t.Fatalf("LastError 含密码: %q", st.LastError)
	}
}

func TestRelayHTTPUpstream(t *testing.T) {
	echo, _ := relayTestEcho(t)
	rec := &relayTestRec{}
	srv := httptest.NewServer(relayTestHTTPHandler(echo, "hu", relayTestPass, rec))
	t.Cleanup(srv.Close)
	host, ps, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(ps)

	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "http", Host: host, Port: port, Username: "hu", Password: relayTestPass}})
	c, rep := relayTestSocksClient(t, r.Addr(), "no-such-host.invalid", 8443)
	if rep != 0 {
		t.Fatalf("回复码 = %d", rep)
	}
	relayTestExpectEcho(t, c)
	if got := rec.snapshot(); len(got) != 1 || got[0] != "no-such-host.invalid:8443" {
		t.Fatalf("上游收到的目标 = %v", got)
	}

	// 账密错误：407 → 拒绝。
	r2 := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "http", Host: host, Port: port, Username: "hu", Password: "bad"}})
	_, rep = relayTestSocksClient(t, r2.Addr(), "example.com", 443)
	if rep == 0 {
		t.Fatal("407 时应拒绝")
	}
	if st := r2.Stats(); !strings.Contains(st.LastError, "认证") {
		t.Fatalf("Stats = %+v", st)
	}
}

func TestRelayHTTPSUpstreamVerifiesCertificate(t *testing.T) {
	echo, _ := relayTestEcho(t)
	rec := &relayTestRec{}
	srv := httptest.NewTLSServer(relayTestHTTPHandler(echo, "hu", relayTestPass, rec))
	t.Cleanup(srv.Close)
	host, ps, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(ps)
	up := browserRelayUpstream{Scheme: "https", Host: host, Port: port, Username: "hu", Password: relayTestPass}

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	r := relayTestStart(t, browserRelayConfig{Upstream: up, tlsConfig: &tls.Config{RootCAs: pool}})
	c, rep := relayTestSocksClient(t, r.Addr(), "example.org", 443)
	if rep != 0 {
		t.Fatalf("可信证书时回复码 = %d", rep)
	}
	relayTestExpectEcho(t, c)

	// 不信任测试证书：必须拒绝，不能跳过校验。
	r2 := relayTestStart(t, browserRelayConfig{Upstream: up})
	_, rep = relayTestSocksClient(t, r2.Addr(), "example.org", 443)
	if rep == 0 {
		t.Fatal("证书不受信任时应拒绝")
	}
	if got := rec.snapshot(); len(got) != 1 {
		t.Fatalf("不受信任的连接不应到达上游 handler: %v", got)
	}
}

func TestRelayFailClosedNeverDialsDirect(t *testing.T) {
	echo, echoN := relayTestEcho(t)
	// 上游指向一个已关闭的端口。
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "socks5", Host: "127.0.0.1", Port: dead}})
	eh, eps, _ := net.SplitHostPort(echo)
	ep, _ := strconv.Atoi(eps)
	_, rep := relayTestSocksClient(t, r.Addr(), eh, ep) // 目标本身可直连，但中继不得直连
	if rep == 0 {
		t.Fatal("上游不可达时应拒绝")
	}
	if echoN() != 0 {
		t.Fatal("中继回落直连了目标")
	}
}

func TestRelayMaxConns(t *testing.T) {
	echo, _ := relayTestEcho(t)
	host, port, _ := relayTestSocksUpstream(t, "u", "p", echo)
	released := make(chan struct{}, 8)
	r := relayTestStart(t, browserRelayConfig{
		Upstream:  browserRelayUpstream{Scheme: "socks5", Host: host, Port: port, Username: "u", Password: "p"},
		MaxConns:  2,
		onRelease: func() { released <- struct{}{} },
	})
	c1, _ := relayTestSocksClient(t, r.Addr(), "a.test", 80)
	c2, _ := relayTestSocksClient(t, r.Addr(), "b.test", 80)
	relayTestExpectEcho(t, c1)
	relayTestExpectEcho(t, c2)
	if st := r.Stats(); st.Active != 2 {
		t.Fatalf("两条隧道时 Active 应为 2（浏览器侧连接数），得到 %d", st.Active)
	}

	c3, err := net.DialTimeout("tcp", r.Addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	_ = c3.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c3.Write([]byte{5, 1, 0})
	if n, err := c3.Read(make([]byte, 2)); err == nil {
		t.Fatalf("超出上限的连接应被断开，却读到 %d 字节", n)
	}

	// 释放一个名额后恢复可用。
	_ = c1.Close()
	// 被拒绝的 c3 不进入处理；c1 关闭后等中继释放名额（事件驱动，不轮询）。
	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Fatal("c1 关闭后中继未释放名额")
	}
	c4, rep := relayTestSocksClient(t, r.Addr(), "c.test", 80)
	if rep != 0 {
		t.Fatalf("释放后回复码 = %d", rep)
	}
	relayTestExpectEcho(t, c4)
}

func TestRelayRejectsBadClients(t *testing.T) {
	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "socks5", Host: "127.0.0.1", Port: 1}})
	dial := func() net.Conn {
		c, err := net.DialTimeout("tcp", r.Addr(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		return c
	}

	// 非 SOCKS5：直接断开。
	c := dial()
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	// 中继关闭时若还有未读数据，内核会发 RST，所以 EOF 与 reset 都算“被断开”；超时才是失败。
	if _, err := io.ReadAll(c); err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatalf("非 SOCKS5 连接未被断开: %v", err)
		}
	}

	// 只提供用户名密码方法：回 0xFF。
	c = dial()
	_, _ = c.Write([]byte{5, 1, 2})
	var sel [2]byte
	if _, err := io.ReadFull(c, sel[:]); err != nil || sel[1] != 0xFF {
		t.Fatalf("方法选择 = %v err=%v", sel, err)
	}

	// BIND / UDP ASSOCIATE：回 7。
	for _, cmd := range []byte{2, 3} {
		c = dial()
		_, _ = c.Write([]byte{5, 1, 0})
		_, _ = io.ReadFull(c, sel[:])
		_, _ = c.Write([]byte{5, cmd, 0, 1, 127, 0, 0, 1, 0, 80})
		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 7 {
			t.Fatalf("命令 %d 回复 = %v err=%v", cmd, rep, err)
		}
	}
}

func TestRelayRejectsInjectedHostname(t *testing.T) {
	echo, _ := relayTestEcho(t)
	rec := &relayTestRec{}
	srv := httptest.NewServer(relayTestHTTPHandler(echo, "hu", "pw", rec))
	t.Cleanup(srv.Close)
	host, ps, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(ps)
	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "http", Host: host, Port: port, Username: "hu", Password: "pw"}})

	// 域名里夹带换行，企图在 CONNECT 请求里注入头部。
	_, rep := relayTestSocksClient(t, r.Addr(), "a.test:443\r\nX-Evil: 1", 443)
	if rep == 0 {
		t.Fatal("含控制字符的域名应被拒绝")
	}
	if got := rec.snapshot(); len(got) != 0 {
		t.Fatalf("非法域名不应到达上游: %v", got)
	}
}

func TestRelayHandshakeTimeout(t *testing.T) {
	r := relayTestStart(t, browserRelayConfig{
		Upstream:         browserRelayUpstream{Scheme: "socks5", Host: "127.0.0.1", Port: 1},
		HandshakeTimeout: 100 * time.Millisecond,
	})
	c, err := net.DialTimeout("tcp", r.Addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("握手超时后应断开")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("应由中继断开，而不是测试读超时: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("断开过慢: %v", time.Since(start))
	}
}

func TestRelayHalfCloseDeliversAllData(t *testing.T) {
	echo, _ := relayTestEcho(t)
	host, port, _ := relayTestSocksUpstream(t, "u", "p", echo)
	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "socks5", Host: host, Port: port, Username: "u", Password: "p"}})
	c, rep := relayTestSocksClient(t, r.Addr(), "a.test", 80)
	if rep != 0 {
		t.Fatalf("回复码 = %d", rep)
	}
	payload := strings.Repeat("0123456789abcdef", 8192) // 128 KiB
	go func() {
		_, _ = io.WriteString(c, payload)
		_ = c.(*net.TCPConn).CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != payload {
		t.Fatalf("半关闭后数据不完整: %d / %d", len(got), len(payload))
	}
}

func TestRelayCloseReleasesEverything(t *testing.T) {
	echo, _ := relayTestEcho(t)
	host, port, _ := relayTestSocksUpstream(t, "u", "p", echo)
	r, err := startBrowserRelay(browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "socks5", Host: host, Port: port, Username: "u", Password: "p"}})
	if err != nil {
		t.Fatal(err)
	}
	c, rep := relayTestSocksClient(t, r.Addr(), "a.test", 80)
	if rep != 0 {
		t.Fatalf("回复码 = %d", rep)
	}
	relayTestExpectEcho(t, c)

	done := make(chan struct{})
	go func() { _ = r.Close(); _ = r.Close(); close(done) }() // 重复 Close 不得卡住或 panic
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close 未在 5 秒内返回")
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("Close 后已建立的隧道应被断开")
	}
	if _, err := net.DialTimeout("tcp", r.Addr(), 500*time.Millisecond); err == nil {
		t.Fatal("Close 后端口仍可连接")
	}
	if st := r.Stats(); st.Active != 0 {
		t.Fatalf("Close 后仍有活动连接: %+v", st)
	}
}

func TestRelayUpstreamDoesNotLeakCredentialsInStrings(t *testing.T) {
	u := browserRelayUpstream{Scheme: "http", Host: "h.example", Port: 8080, Username: "alice", Password: relayTestPass}
	for _, s := range []string{fmt.Sprintf("%v", u), fmt.Sprintf("%+v", u), fmt.Sprintf("%#v", u), u.String()} {
		if strings.Contains(s, relayTestPass) || strings.Contains(s, "alice") {
			t.Fatalf("字符串形式泄漏凭据: %q", s)
		}
	}
}

func TestRelayUpstreamValidate(t *testing.T) {
	bad := []browserRelayUpstream{
		{Scheme: "ftp", Host: "h", Port: 1},
		{Scheme: "http", Host: "", Port: 1},
		{Scheme: "http", Host: "a b", Port: 1},
		{Scheme: "http", Host: "a\r\nb", Port: 1},
		{Scheme: "http", Host: "h", Port: 0},
		{Scheme: "http", Host: "h", Port: 70000},
		{Scheme: "socks5", Host: "h", Port: 1, Username: strings.Repeat("u", 256)},
	}
	for i, u := range bad {
		if _, err := startBrowserRelay(browserRelayConfig{Upstream: u}); err == nil {
			t.Errorf("case %d: 应拒绝 %v", i, u)
		}
	}
	ok := browserRelayUpstream{Scheme: "socks5", Host: "::1", Port: 1080}
	r, err := startBrowserRelay(browserRelayConfig{Upstream: ok})
	if err != nil {
		t.Fatalf("合法上游被拒: %v", err)
	}
	_ = r.Close()
}

// relayTestRawHTTPUpstream 是手写的 HTTP CONNECT 上游：读完请求头后等 delay，再回 200，
// 并在同一次写里附带 early（模拟 CONNECT 响应后紧跟的隧道数据），随后回显。
func relayTestRawHTTPUpstream(t *testing.T, delay time.Duration, early string) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				var buf []byte
				one := make([]byte, 1)
				for !strings.HasSuffix(string(buf), "\r\n\r\n") {
					if _, err := c.Read(one); err != nil {
						return
					}
					buf = append(buf, one[0])
				}
				_ = c.SetReadDeadline(time.Time{})
				time.Sleep(delay) // 模拟慢上游，不是同步手段
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\n\r\n" + early))
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	host, ps, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(ps)
	return host, port
}

func TestRelayKeepsTunnelDataSentWithConnectResponse(t *testing.T) {
	host, port := relayTestRawHTTPUpstream(t, 0, "EARLY")
	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "http", Host: host, Port: port}})
	c, rep := relayTestSocksClient(t, r.Addr(), "a.test", 443)
	if rep != 0 {
		t.Fatalf("回复码 = %d", rep)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "EARLY" {
		t.Fatalf("与 CONNECT 响应同包到达的数据丢失: %q err=%v", got, err)
	}
	relayTestExpectEcho(t, c)
}

// 上游慢于握手时限时，成功回复仍须写得出去（拨号用掉的截止时间要重设）。
func TestRelaySlowUpstreamStillGetsReply(t *testing.T) {
	host, port := relayTestRawHTTPUpstream(t, 400*time.Millisecond, "")
	r := relayTestStart(t, browserRelayConfig{
		Upstream:         browserRelayUpstream{Scheme: "http", Host: host, Port: port},
		HandshakeTimeout: 150 * time.Millisecond,
		DialTimeout:      5 * time.Second,
	})
	c, rep := relayTestSocksClient(t, r.Addr(), "a.test", 443)
	if rep != 0 {
		t.Fatalf("回复码 = %d", rep)
	}
	relayTestExpectEcho(t, c)
}

// relayTestSilentUpstream 接受连接但永不应答；accepted 在每次接受时收到一个信号。
func relayTestSilentUpstream(t *testing.T) (string, int, chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan struct{}, 8)
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
			accepted <- struct{}{}
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range held {
			_ = c.Close()
		}
		mu.Unlock()
	})
	host, ps, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(ps)
	return host, port, accepted
}

func TestRelayUpstreamSilentHitsDialTimeout(t *testing.T) {
	host, port, _ := relayTestSilentUpstream(t)
	r := relayTestStart(t, browserRelayConfig{
		Upstream:    browserRelayUpstream{Scheme: "http", Host: host, Port: port},
		DialTimeout: 200 * time.Millisecond,
	})
	start := time.Now()
	_, rep := relayTestSocksClient(t, r.Addr(), "a.test", 443)
	if rep == 0 {
		t.Fatal("上游不应答时应拒绝")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("拨号超时过慢: %v", d)
	}
	if st := r.Stats(); st.Failed != 1 {
		t.Fatalf("Stats = %+v", st)
	}
}

func TestRelayCloseDuringUpstreamDial(t *testing.T) {
	host, port, accepted := relayTestSilentUpstream(t)
	r, err := startBrowserRelay(browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "http", Host: host, Port: port}}) // DialTimeout 取默认 15 秒
	if err != nil {
		t.Fatal(err)
	}
	clientErr := make(chan error, 1)
	go func() {
		c, err := net.DialTimeout("tcp", r.Addr(), 3*time.Second)
		if err != nil {
			clientErr <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = c.Write([]byte{5, 1, 0})
		var sel [2]byte
		if _, err := io.ReadFull(c, sel[:]); err != nil {
			clientErr <- err
			return
		}
		req := append([]byte{5, 1, 0, 3, 6}, "a.test"...)
		_, _ = c.Write(append(req, 0x01, 0xbb))
		_, err = io.ReadAll(c)
		clientErr <- err
	}()
	select {
	case <-accepted: // 中继已连上上游，正卡在等 CONNECT 响应
	case <-time.After(5 * time.Second):
		t.Fatal("中继未连接上游")
	}
	done := make(chan struct{})
	go func() { _ = r.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("拨号途中 Close 未在 5 秒内返回")
	}
	select {
	case <-clientErr:
	case <-time.After(5 * time.Second):
		t.Fatal("Close 后浏览器连接未断开")
	}
}

func TestRelayStringDoesNotLeakCredentials(t *testing.T) {
	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "http", Host: "h.example", Port: 8080, Username: "alice", Password: relayTestPass}})
	for _, s := range []string{fmt.Sprintf("%v", r), fmt.Sprintf("%+v", r), fmt.Sprintf("%#v", r)} {
		if strings.Contains(s, relayTestPass) || strings.Contains(s, "alice") {
			t.Fatalf("字符串形式泄漏凭据: %q", s)
		}
	}
}

// relayTestNoAuth 把请求补上 handler 期望的空账密 Basic 头，模拟不要求认证的上游（如 Aero 本地代理）。
func relayTestNoAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(":")))
		next.ServeHTTP(w, r)
	})
}

// relayTestTimeoutErr 是一个“暂时性”的网络错误（超时）。
type relayTestTimeoutErr struct{}

func (relayTestTimeoutErr) Error() string   { return "i/o timeout" }
func (relayTestTimeoutErr) Timeout() bool   { return true }
func (relayTestTimeoutErr) Temporary() bool { return true }

// 上游第一次握手超时、第二次正常：中继自动重试一次，浏览器不会看到失败。
func TestRelayRetriesTransientUpstreamFailure(t *testing.T) {
	echo, _ := relayTestEcho(t)
	host, port, _ := relayTestSocksUpstream(t, "u1", relayTestPass, echo)
	var dials atomic.Int32
	r := relayTestStart(t, browserRelayConfig{
		Upstream: browserRelayUpstream{Scheme: "socks5", Host: host, Port: port, Username: "u1", Password: relayTestPass},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if dials.Add(1) == 1 {
				return nil, relayTestTimeoutErr{}
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	})
	c, rep := relayTestSocksClient(t, r.Addr(), "example.com", 80)
	if rep != 0 {
		t.Fatalf("重试后应成功，回复码 = %d", rep)
	}
	relayTestExpectEcho(t, c)
	if n := dials.Load(); n != 2 {
		t.Errorf("应拨号 2 次，实际 %d", n)
	}
	if st := r.Stats(); st.Failed != 0 {
		t.Errorf("重试成功不应计为失败: %+v", st)
	}
}

// 认证失败是确定性失败，不重试（重试只会白白触发代理商的封禁策略）。
func TestRelayDoesNotRetryAuthFailure(t *testing.T) {
	echo, _ := relayTestEcho(t)
	host, port, _ := relayTestSocksUpstream(t, "u1", relayTestPass, echo)
	var dials atomic.Int32
	r := relayTestStart(t, browserRelayConfig{
		Upstream: browserRelayUpstream{Scheme: "socks5", Host: host, Port: port, Username: "u1", Password: "wrong"},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	})
	if _, rep := relayTestSocksClient(t, r.Addr(), "example.com", 80); rep == 0 {
		t.Fatal("认证失败时应拒绝")
	}
	if n := dials.Load(); n != 1 {
		t.Errorf("认证失败不应重试，拨号次数 = %d", n)
	}
}

// 同时向上游建隧道的数量有上限：浏览器启动时的突发连接不会一股脑压给住宅网关。
func TestRelayUpstreamDialConcurrencyCap(t *testing.T) {
	var cur, peak atomic.Int32
	release := make(chan struct{})
	r := relayTestStart(t, browserRelayConfig{
		Upstream: browserRelayUpstream{Scheme: "socks5", Host: "127.0.0.1", Port: 9},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			n := cur.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			defer cur.Add(-1)
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil, errors.New("上游不可用") // 非暂时性：不重试，保持拨号次数可预期
		},
	})
	const clients = browserRelayUpstreamDials * 3
	var wg sync.WaitGroup
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", r.Addr(), 3*time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			_, _ = c.Write([]byte{5, 1, 0})
			var sel [2]byte
			if _, err := io.ReadFull(c, sel[:]); err != nil {
				return
			}
			req := append([]byte{5, 1, 0, 3, 4}, "a.te"...)
			_, _ = c.Write(append(req, 0x01, 0xbb))
			var rep [10]byte
			_, _ = io.ReadFull(c, rep[:])
		}()
	}
	time.Sleep(300 * time.Millisecond) // 让能进入拨号的都进入
	if p := peak.Load(); p > browserRelayUpstreamDials {
		t.Errorf("同时上游拨号峰值 %d 超过上限 %d", p, browserRelayUpstreamDials)
	}
	close(release)
	wg.Wait()
	if p := peak.Load(); p > browserRelayUpstreamDials || p == 0 {
		t.Errorf("峰值 = %d", p)
	}
}

// 凭据已发出后上游直接断开：可能已被记作认证失败，不能再发一遍账密（住宅代理商常按来源 IP 封禁）。
func TestRelayDoesNotRetryAfterCredentialsSent(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer c.Close()
				buf := make([]byte, 16)
				_, _ = io.ReadFull(c, buf[:4]) // 问候：05 02 00 02
				_, _ = c.Write([]byte{5, 2})   // 选用户名密码
				_, _ = c.Read(buf)             // 收到认证报文后直接断开
			}()
		}
	}()
	host, ps, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(ps)
	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "socks5", Host: host, Port: port, Username: "u", Password: "p"}})
	if _, rep := relayTestSocksClient(t, r.Addr(), "example.com", 80); rep == 0 {
		t.Fatal("上游断开时应拒绝")
	}
	if n := accepted.Load(); n != 1 {
		t.Errorf("凭据发出后不应重试，上游收到 %d 次连接", n)
	}
}

// 排队等上游拨号名额也受总时限约束：名额被占满时，后来的连接不会无限排队。
func TestRelayDialQueueRespectsTimeout(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	r := relayTestStart(t, browserRelayConfig{
		Upstream:    browserRelayUpstream{Scheme: "socks5", Host: "127.0.0.1", Port: 9},
		DialTimeout: 300 * time.Millisecond,
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil, errors.New("上游不可用")
		},
	})
	for i := 0; i < browserRelayUpstreamDials; i++ { // 先占满名额
		r.dialSem <- struct{}{}
	}
	start := time.Now()
	if _, err := r.dialUpstreamRetry("a.test", 443); err == nil {
		t.Fatal("名额被占满时应超时失败")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("排队等待应受 DialTimeout 约束，实际 %v", d)
	}
}

// 握手被拒绝（非法域名、不支持的命令）时，浏览器后面可能还有没读完的数据；中继关闭时若直接带着未读数据关闭，
// 内核会发 RST，Windows 上客户端会丢掉已收到的拒绝回复（读到“forcibly closed”）。拒绝后必须先排空再关。
func TestRelayRejectKeepsReplyDespiteTrailingBytes(t *testing.T) {
	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "socks5", Host: "127.0.0.1", Port: 1}})
	for i := 0; i < 50; i++ {
		c, err := net.DialTimeout("tcp", r.Addr(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Write([]byte{5, 1, 0})
		var sel [2]byte
		if _, err := io.ReadFull(c, sel[:]); err != nil {
			t.Fatalf("方法选择: %v", err)
		}
		// BIND（不支持）+ 一大段尾随数据，中继不会读它们
		req := append([]byte{5, 2, 0, 1, 127, 0, 0, 1, 0, 80}, make([]byte, 4096)...)
		_, _ = c.Write(req)
		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 7 {
			_ = c.Close()
			t.Fatalf("第 %d 次：拒绝回复丢失 rep=%v err=%v", i, rep, err)
		}
		_ = c.Close()
	}
}
