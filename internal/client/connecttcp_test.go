// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

func TestConnectTCPPath(t *testing.T) {
	cases := []struct {
		target, want string
		bad          bool
	}{
		{"example.com:443", "/.well-known/masque/tcp/example.com/443/", false},
		{"93.184.216.34:80", "/.well-known/masque/tcp/93.184.216.34/80/", false},
		{"[2001:db8::1]:443", "/.well-known/masque/tcp/2001%3Adb8%3A%3A1/443/", false},
		{"no-port", "", true},
		{":443", "", true},
		{"example.com:https", "", true},
		{"example.com:70000", "", true},
	}
	for _, c := range cases {
		got, err := connectTCPPath(c.target)
		if (err != nil) != c.bad || got != c.want {
			t.Errorf("%q: got (%q,%v) want (%q,bad=%v)", c.target, got, err, c.want, c.bad)
		}
	}
}

func tcapsule(typ uint64, payload []byte) []byte {
	b := quicvarint.Append(nil, typ)
	b = quicvarint.Append(b, uint64(len(payload)))
	return append(b, payload...)
}

// readCapsules 读 Capsule 流直到 FINAL_DATA，返回拼起来的 DATA 载荷。
func readCapsules(br *bufio.Reader) ([]byte, error) {
	var out []byte
	for {
		typ, err := quicvarint.Read(br)
		if err != nil {
			return out, err
		}
		l, err := quicvarint.Read(br)
		if err != nil {
			return out, err
		}
		buf := make([]byte, l)
		if _, err := io.ReadFull(br, buf); err != nil {
			return out, err
		}
		switch typ {
		case capsuleTypeData:
			out = append(out, buf...)
		case capsuleTypeFinalData:
			return append(out, buf...), nil
		}
	}
}

// tcpProxyServer 是测试用的 CONNECT-TCP 节点：记录请求，按路径端口决定行为。
type tcpProxyServer struct {
	mu        sync.Mutex
	proto     string
	path      string
	capHeader string
	plain     bool          // 收到的是标准 CONNECT（无 :protocol）
	trickle   bool          // 响应数据一个字节一个字节地写（测试 Capsule 解析跨读取边界）
	respDelay time.Duration // 回 200 之前的延迟（模拟远端连接建立）
	got       chan []byte   // 非 nil 时，服务端把读到的全部 DATA 载荷送到这里
}

func (p *tcpProxyServer) seen() (proto, path, capHdr string, plain bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.proto, p.path, p.capHeader, p.plain
}

func startTCPProxyServer(t *testing.T, ps *tcpProxyServer) *Session {
	t.Helper()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	srv := &http3.Server{
		EnableDatagrams: true,
		TLSConfig:       &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}, NextProtos: []string{"h3"}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ps.mu.Lock()
			ps.proto, ps.path, ps.capHeader = r.Proto, r.URL.EscapedPath(), r.Header.Get("Capsule-Protocol")
			ps.plain = r.Proto != "connect-tcp"
			ps.mu.Unlock()
			if strings.Contains(r.URL.Path, "/9/") { // 端口 9：模拟连接失败
				w.Header().Set("Proxy-Status", `aero; error=connection_refused`)
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			time.Sleep(ps.respDelay)      // 模拟远端 TCP 连接建立的时间：抢先发送的客户端不应为此等待
			if r.Proto != "connect-tcp" { // 标准 CONNECT：原始字节回显
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				str := w.(http3.HTTPStreamer).HTTPStream()
				_, _ = io.Copy(str, str)
				_ = str.Close()
				return
			}
			w.Header().Set("Capsule-Protocol", "?1")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			str := w.(http3.HTTPStreamer).HTTPStream()
			br := bufio.NewReader(str) // 抢先发送的数据在流里等着，响应之后才被读到
			data, err := readCapsules(br)
			if ps.got != nil {
				ps.got <- data
			}
			if err != nil && !errors.Is(err, io.EOF) {
				return
			}
			out := append(tcapsule(capsuleTypeData, append([]byte("echo:"), data...)), tcapsule(capsuleTypeFinalData, nil)...)
			if ps.trickle {
				for i := range out {
					_, _ = str.Write(out[i : i+1])
					time.Sleep(2 * time.Millisecond)
				}
			} else {
				_, _ = str.Write(out)
			}
			_ = str.Close()
		}),
	}
	go func() { _ = srv.Serve(udp) }()
	t.Cleanup(func() { _ = srv.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qc, err := quic.DialAddr(ctx, udp.LocalAddr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = qc.CloseWithError(0, "") })
	h3c := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc)
	select {
	case <-h3c.ReceivedSettings():
	case <-ctx.Done():
		t.Fatal("没有收到 SETTINGS")
	}
	return &Session{h3Conn: h3c, token: "tok", addr: "node.test:443", sni: "node.test"}
}

func TestSessionConnectTCPHeadersAndEcho(t *testing.T) {
	ps := &tcpProxyServer{}
	s := startTCPProxyServer(t, ps)
	s.SetConnectTCP(true)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	// 抢先发送是服务端先读后回 200 的写法：普通 DialTCP 要等 200，所以必须在拨号返回前写；这里用 Early 验证。
	c, err := s.DialTCPEarly(ctx, "[2001:db8::7]:8080")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "echo:hello" {
		t.Fatalf("got %q err=%v：抢先发送的数据应在响应之前到达服务端，并且 FINAL_DATA 之后读到 EOF", got, err)
	}
	proto, path, capHdr, plain := ps.seen()
	if plain || proto != "connect-tcp" || capHdr != "?1" || path != "/.well-known/masque/tcp/2001%3Adb8%3A%3A7/8080/" {
		t.Fatalf("请求不符合标准: proto=%q path=%q Capsule-Protocol=%q plain=%v", proto, path, capHdr, plain)
	}
}

// 抢先发送不等响应就返回，普通拨号要等响应：服务端延迟 400ms 回 200，两者耗时必须明显不同。
func TestSessionConnectTCPEarlyDoesNotWaitForResponse(t *testing.T) {
	ps := &tcpProxyServer{respDelay: 800 * time.Millisecond}
	s := startTCPProxyServer(t, ps)
	s.SetConnectTCP(true)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	start := time.Now()
	c, err := s.DialTCPEarly(ctx, "example.com:443")
	early := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if early > 500*time.Millisecond { // 留足慢速 CI 的余量，仍明显小于服务端延迟
		t.Fatalf("抢先发送应在响应之前返回，却用了 %v（服务端延迟 800ms 才回 200）", early)
	}
	_, _ = c.Write([]byte("go"))
	_ = c.(interface{ CloseWrite() error }).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if got, err := io.ReadAll(c); err != nil || string(got) != "echo:go" {
		t.Fatalf("got %q %v", got, err)
	}
	c.Close()

	start = time.Now()
	c2, err := s.DialTCP(ctx, "example.com:443")
	waited := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if waited < 700*time.Millisecond {
		t.Fatalf("不抢先的 DialTCP 应等到响应（约 800ms），却只用了 %v", waited)
	}
}

func TestSessionConnectTCPRejectionAppearsOnRead(t *testing.T) {
	ps := &tcpProxyServer{}
	s := startTCPProxyServer(t, ps)
	s.SetConnectTCP(true)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, err := s.DialTCPEarly(ctx, "example.com:9") // 端口 9：服务端回 502
	if err != nil {
		t.Fatalf("抢先发送时拨号本身不应失败: %v", err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = c.Read(make([]byte, 16))
	var rej *EdgeRejectError
	if !errors.As(err, &rej) || rej.Status != http.StatusBadGateway {
		t.Fatalf("连接失败应在第一次读时以拒绝错误出现（502），得到 %v", err)
	}
	// 非抢先：拨号直接返回同样的错误
	if _, err := s.DialTCP(ctx, "example.com:9"); !errors.As(err, &rej) || rej.Status != http.StatusBadGateway {
		t.Fatalf("DialTCP 应直接返回 502 拒绝，得到 %v", err)
	}
}

// 节点没有声明 connect-tcp：一律走标准 CONNECT（不探测），Early 也退化成等响应。
func TestSessionWithoutConnectTCPUsesStandardConnect(t *testing.T) {
	ps := &tcpProxyServer{}
	s := startTCPProxyServer(t, ps) // 默认 connectTCP=false
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for name, dial := range map[string]func(context.Context, string) (net.Conn, error){"DialTCP": s.DialTCP, "DialTCPEarly": s.DialTCPEarly} {
		c, err := dial(ctx, "example.com:443")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, _ = c.Write([]byte("ping"))
		buf := make([]byte, 4)
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("%s: 标准 CONNECT 应原样回显: %q %v", name, buf, err)
		}
		c.Close()
		if _, _, _, plain := ps.seen(); !plain {
			t.Fatalf("%s: 没声明 connect-tcp 时不应发送 connect-tcp 请求", name)
		}
	}
}

// Capsule 被拆成单字节到达（头部与载荷都跨读取边界）：解析状态必须保持。
func TestSessionConnectTCPParsesTrickledCapsules(t *testing.T) {
	ps := &tcpProxyServer{trickle: true}
	s := startTCPProxyServer(t, ps)
	s.SetConnectTCP(true)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, err := s.DialTCPEarly(ctx, "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("slow"))
	_ = c.(interface{ CloseWrite() error }).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(6 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "echo:slow" {
		t.Fatalf("got %q err=%v", got, err)
	}
}

func TestDialTCPEarlyOnSessionManagerUsesContextFlag(t *testing.T) {
	ps := &tcpProxyServer{}
	s := startTCPProxyServer(t, ps)
	s.SetConnectTCP(true)
	m := NewSessionManager()
	m.SetSession(s)
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), tcpEarlyKey{}, true), 8*time.Second)
	defer cancel()
	c, err := m.DialTCP(ctx, "example.com:443") // ctx 带“可抢先”标记：不等响应就返回
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("x"))
	_ = c.(interface{ CloseWrite() error }).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if got, err := io.ReadAll(c); err != nil || string(got) != "echo:x" {
		t.Fatalf("got %q %v", got, err)
	}
}

var _ = url.PathEscape

// ---- 复审后的加固 ----

// 响应还没到时读超时：返回可重试的超时错误，不能被永久缓存；放宽截止时间后能继续读到数据。
func TestConnectTCPReadTimeoutBeforeResponseIsNotSticky(t *testing.T) {
	ps := &tcpProxyServer{respDelay: 600 * time.Millisecond}
	s := startTCPProxyServer(t, ps)
	s.SetConnectTCP(true)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, err := s.DialTCPEarly(ctx, "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("late"))
	_ = c.(interface{ CloseWrite() error }).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err = c.Read(make([]byte, 16))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("响应前读超时应返回超时错误，得到 %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "echo:late" {
		t.Fatalf("放宽截止时间后应能读到数据: %q %v", got, err)
	}
}

// 写入后直接 Close（没先 CloseWrite）：已写入的数据照常送达，服务端读到 FINAL_DATA（与标准 CONNECT 的 Close 一致）。
func TestConnectTCPCloseWithoutCloseWriteDeliversTail(t *testing.T) {
	ps := &tcpProxyServer{got: make(chan []byte, 1)}
	s := startTCPProxyServer(t, ps)
	s.SetConnectTCP(true)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, err := s.DialTCPEarly(ctx, "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("tail-data-must-arrive"))
	_ = c.Close()
	select {
	case b := <-ps.got:
		if string(b) != "tail-data-must-arrive" {
			t.Fatalf("服务端收到 %q", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close 之后已写入的数据没有送达服务端（被重置丢掉了）")
	}
}
