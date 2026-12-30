// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

func classReq(qc *quic.Conn, class ...string) *http.Request {
	req := dpConnectIPReq(qc)
	for _, c := range class {
		req.Header.Add(headerClass, c)
	}
	return req
}

func TestParseConnectIPClass(t *testing.T) {
	cases := []struct {
		name   string
		values []string
		ok     bool
	}{
		{"absent means default", nil, true},
		{"default", []string{"default"}, true},
		{"removed ai", []string{"ai"}, false},
		{"reserved browser", []string{"browser"}, false},
		{"reserved game", []string{"game"}, false},
		{"case sensitive", []string{"Default"}, false},
		{"leading space", []string{" default"}, false},
		{"empty value", []string{""}, false},
		{"unknown", []string{"vpn"}, false},
		{"two header lines", []string{"default", "default"}, false},
		{"comma list", []string{"default,ai"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodConnect, "https://example.com/", nil)
			for _, v := range c.values {
				req.Header.Add(headerClass, v)
			}
			rec := httptest.NewRecorder()
			ok := parseConnectIPClass(rec, req)
			if ok != c.ok {
				t.Fatalf("ok=%v, want %v", ok, c.ok)
			}
			if !c.ok && (rec.Code != http.StatusBadRequest ||
				!strings.Contains(rec.Header().Get("Proxy-Status"), "error=unsupported_class") ||
				!strings.Contains(rec.Header().Get("Proxy-Status"), "EDGE_UNSUPPORTED_CLASS")) {
				t.Fatalf("code=%d proxy-status=%q", rec.Code, rec.Header().Get("Proxy-Status"))
			}
		})
	}
}

func TestClassAllowedByClaims(t *testing.T) {
	if !classAllowedByClaims(nil, classDefault) {
		t.Fatal("opaque token / hop credential (nil claims) must be allowed")
	}
	if !classAllowedByClaims(&TokenClaims{Classes: []string{classDefault}}, classDefault) {
		t.Fatal("listed class rejected")
	}
	if classAllowedByClaims(&TokenClaims{Classes: []string{"ai"}}, classDefault) {
		t.Fatal("signed token classes not enforced")
	}
	if classAllowedByClaims(&TokenClaims{}, classDefault) {
		t.Fatal("a token without classes must not authorize anything")
	}
}

// 签名 token 的请求：与 dpConnectIPReq 相同的形状，token 由夹具签发。
func signedClassReq(token string, qc *quic.Conn, class ...string) *http.Request {
	req := classReq(qc, class...)
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

// aiOnlyToken 签发一个 classes 只有 "ai" 的 token：它没有授权任何仍然存在的会话。
func aiOnlyToken(t *testing.T, f *signedAuthFixture, uid string) string {
	t.Helper()
	iat := f.now.Add(-time.Minute).Unix()
	tok, err := SignToken(f.priv, TokenClaims{
		V: 1, Iss: "sub", Kid: "sub-1", UID: uid, JTI: "jti_" + uid + "_0123456789", Tier: "pro",
		Classes: []string{"ai"}, MaxDevices: 3, Iat: iat, Exp: iat + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// 授权与参数检查发生在认证之后，且在占用任何名额之前。
func TestServeConnectIPClassRejections(t *testing.T) {
	withAliveConns(t, func(*quic.Conn) bool { return true })
	qs := newDPServer(t, nil)

	// 没带凭据：先按普通网站回 405，不暴露类别校验。
	req := classReq(&quic.Conn{}, "game")
	req.Header.Del("Authorization")
	rec := httptest.NewRecorder()
	qs.serveConnectIP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unauthenticated bad class: %d, want 405", rec.Code)
	}

	// 已删除的 ai、保留值与未知值：400。
	for _, c := range []string{"ai", "game", "browser", "vpn"} {
		rec = httptest.NewRecorder()
		qs.serveConnectIP(rec, classReq(&quic.Conn{}, c))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Header().Get("Proxy-Status"), "unsupported_class") {
			t.Fatalf("class %q: %d %q", c, rec.Code, rec.Header().Get("Proxy-Status"))
		}
	}

	// 签名 token 没授权 default：403 EDGE_CLASS_NOT_ALLOWED；授权了的通过类别检查。
	f := newSignedAuthFixture(t) // 夹具签发的 token 的 classes 为 ["default"]
	rec = httptest.NewRecorder()
	f.qs.serveConnectIP(rec, signedClassReq(aiOnlyToken(t, f, "user_classes02"), &quic.Conn{}))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Header().Get("Proxy-Status"), "EDGE_CLASS_NOT_ALLOWED") {
		t.Fatalf("unauthorized class: %d %q", rec.Code, rec.Header().Get("Proxy-Status"))
	}
	if n := f.qs.connectIPSessions.active(); n != 0 {
		t.Fatalf("rejected request left %d sessions", n)
	}
	f.qs.ipPool = nil // 让请求在地址池处停下（httptest 的响应写入器没有 H3 流）
	rec = httptest.NewRecorder()
	f.qs.serveConnectIP(rec, signedClassReq(f.token(t, "user_classes01", 3, time.Hour), &quic.Conn{}))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Header().Get("Proxy-Status"), "address_pool_exhausted") {
		t.Fatalf("default class did not pass the class gate: %d %q", rec.Code, rec.Header().Get("Proxy-Status"))
	}
}

// 授权只取决于本次请求验签得到的载荷，与连接绑定的先后无关：
// 新连接上并发的请求（token 没有授权 default）全部是 403，没有任何一个通过。
// 注意：这是回归测试，对旧实现（类别存放在连接绑定表里）只能按概率触发——旧竞态窗口只有绑定与写入
// 之间的几条指令；对现在的实现它是确定的（每次都是 403），没有时间依赖。
func TestServeConnectIPClassGateIsRaceFree(t *testing.T) {
	withAliveConns(t, func(*quic.Conn) bool { return true })
	prevClose := closeEvictedConn // 轮次多于 max_devices：被驱逐的零值连接不能真的关闭
	closeEvictedConn = func(*quic.Conn) {}
	t.Cleanup(func() { closeEvictedConn = prevClose })
	f := newSignedAuthFixture(t)
	tok := aiOnlyToken(t, f, "user_race00001")
	for round := 0; round < 20; round++ {
		qc := &quic.Conn{} // 每轮一条新连接，请求争着做首次绑定
		const n = 16
		codes := make(chan int, n)
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			go func() {
				<-start
				rec := httptest.NewRecorder()
				req := signedClassReq(tok, qc)
				req.RemoteAddr = "203.0.113.200:5000"
				f.qs.serveConnectIP(rec, req)
				codes <- rec.Code
			}()
		}
		close(start)
		for i := 0; i < n; i++ {
			if code := <-codes; code != http.StatusForbidden {
				t.Fatalf("round %d: concurrent request got %d, want 403", round, code)
			}
		}
	}
	if n := f.qs.connectIPSessions.active(); n != 0 {
		t.Fatalf("sessions left: %d", n)
	}
}

func udpEchoPacket(src netip.Addr, payload []byte) []byte {
	pkt := make([]byte, 20+8+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 17
	s := src.As4()
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], net.IPv4(1, 1, 1, 1).To4()) // 内存设备回显；目的必须是公网地址（目的 ACL）
	binary.BigEndian.PutUint16(pkt[10:12], calcChecksum(pkt[:20]))
	binary.BigEndian.PutUint16(pkt[20:22], 12345)
	binary.BigEndian.PutUint16(pkt[22:24], 54321)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return pkt
}

// 真实 HTTP/3：一条 QUIC 连接上的 CONNECT-IP 会话拿到地址并完成 UDP 往返；同一连接第二条被拒；
// 关闭后可重建并拿回原地址。
func TestConnectIPSessionOverHTTP3(t *testing.T) {
	listenAddr, host := findTestAddr()
	srv, err := NewServer(ServerConfig{
		Listen: listenAddr, Domain: host, DataDir: t.TempDir(),
		Token: "h3_session_token", AllowSelfSignedCertForTest: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()
	// 测试模式下的内存设备默认挂在第一个请求的 context 上，会随那个会话一起关闭；这里先挂好，才能验证关闭后重建。
	if err := srv.quicServer.AttachGlobalTunnelDevice(t.Context(), newInMemoryTunnelDevice(srv.quicServer)); err != nil {
		t.Fatalf("attach tunnel device: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	qConn, err := quic.DialAddr(ctx, srv.quicListener.Addr().String(),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, DefaultQUICConfig())
	if err != nil {
		t.Fatalf("DialAddr: %v", err)
	}
	defer qConn.CloseWithError(0, "done")
	cc := connectip.NewClientConn((&http3.Transport{EnableDatagrams: true}).NewClientConn(qConn))
	tmpl := uritemplate.MustNew("https://" + host + "/.well-known/masque/ip/*/*/")

	dial := func() (*connectip.Conn, *http.Response, error) {
		req, err := connectip.NewRequest(ctx, tmpl)
		if err != nil {
			t.Fatal(err)
		}
		req.Header().Set("Authorization", "Bearer h3_session_token")
		return cc.Dial(req)
	}
	addrOf := func(c *connectip.Conn) netip.Addr {
		as, err := c.ReceiveAddressAssignment(ctx)
		if err != nil || len(as) == 0 {
			t.Fatalf("assignment: %v %v", as, err)
		}
		if _, err := c.Routes(ctx); err != nil { // 路由下发前发包会被本地丢弃
			t.Fatalf("routes: %v", err)
		}
		return as[0].IPPrefix.Addr()
	}

	conn, resp, err := dial()
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if got := resp.Header.Get(headerTransport); got != transportDatagram {
		t.Fatalf("Aero-Transport = %q", got)
	}
	addr := addrOf(conn)
	if !netip.MustParsePrefix(edgeDefaultPoolCIDR).Contains(addr) {
		t.Fatalf("address %s outside %s", addr, edgeDefaultPoolCIDR)
	}
	// 服务端先下发地址再登记路由，客户端收到地址时登记可能还没完成：轮询到截止时间。
	routerDeadline := time.Now().Add(5 * time.Second)
	for srv.quicServer.globalRouter.Size() != 1 {
		if time.Now().After(routerDeadline) {
			t.Fatalf("router has %d bindings, want 1", srv.quicServer.globalRouter.Size())
		}
		time.Sleep(10 * time.Millisecond)
	}

	if _, resp, err := dial(); err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("second session: resp=%v err=%v, want 503", resp, err)
	}

	payload := []byte("payload-via-datagram")
	done := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := conn.ReadPacket(buf)
			if err != nil {
				return
			}
			if n >= 28 && buf[9] == 17 {
				done <- append([]byte(nil), buf[28:n]...)
				return
			}
		}
	}()
	if _, err := conn.WritePacket(udpEchoPacket(addr, payload)); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case got := <-done:
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo mismatch: %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for echo")
	}

	_ = conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, _, err := dial()
		if err == nil {
			defer c.Close()
			if got := addrOf(c); got != addr {
				t.Fatalf("rebuilt session address = %s, want %s", got, addr)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("session not re-established after close: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
