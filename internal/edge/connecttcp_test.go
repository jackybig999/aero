// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

func TestParseConnectTCPTarget(t *testing.T) {
	cases := []struct {
		path string
		want string
		ok   bool
	}{
		{"/.well-known/masque/tcp/example.com/443/", "example.com:443", true},
		{"/.well-known/masque/tcp/93.184.216.34/80/", "93.184.216.34:80", true},
		{"/.well-known/masque/tcp/2001%3Adb8%3A%3A1/443/", "[2001:db8::1]:443", true},
		{"/.well-known/masque/tcp/example.com/443", "example.com:443", true}, // 结尾斜杠可省
		{"/.well-known/masque/tcp//443/", "", false},                         // 空主机
		{"/.well-known/masque/tcp/example.com//", "", false},                 // 空端口
		{"/.well-known/masque/tcp/example.com/https/", "", false},            // 端口必须是数字
		{"/.well-known/masque/tcp/example.com/99999/", "", false},            // 端口超范围
		{"/.well-known/masque/tcp/a/b/c/", "", false},                        // 段数不对
		{"/.well-known/masque/tcp/exa%2Fmple.com/443/", "", false},           // 主机里藏斜杠
		{"/.well-known/masque/udp/example.com/443/", "", false},              // 不是 tcp 模板
	}
	for _, c := range cases {
		u, _ := url.Parse("https://proxy.test" + c.path)
		got, ok := parseConnectTCPTarget(u)
		if ok != c.ok || got != c.want {
			t.Errorf("%q: got (%q,%v) want (%q,%v)", c.path, got, ok, c.want, c.ok)
		}
	}
	if _, ok := parseConnectTCPTarget(nil); ok {
		t.Error("nil URL 应拒绝")
	}
}

// ---- Capsule 流单元测试 ----

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// scriptStream 按脚本提供读数据（字节段或错误），记录写入。
type scriptStream struct {
	script []any // []byte 或 error
	wrote  bytes.Buffer
	closed bool
}

func (s *scriptStream) Read(p []byte) (int, error) {
	for len(s.script) > 0 {
		switch v := s.script[0].(type) {
		case error:
			s.script = s.script[1:]
			return 0, v
		case []byte:
			n := copy(p, v)
			if n == len(v) {
				s.script = s.script[1:]
			} else {
				s.script[0] = v[n:]
			}
			return n, nil
		}
	}
	return 0, io.EOF
}
func (s *scriptStream) Write(p []byte) (int, error)      { return s.wrote.Write(p) }
func (s *scriptStream) Close() error                     { s.closed = true; return nil }
func (s *scriptStream) SetReadDeadline(time.Time) error  { return nil }
func (s *scriptStream) SetWriteDeadline(time.Time) error { return nil }
func (s *scriptStream) CancelRead(quic.StreamErrorCode)  {}
func (s *scriptStream) CancelWrite(quic.StreamErrorCode) {}

func capsule(typ uint64, payload []byte) []byte {
	b := quicvarint.Append(nil, typ)
	b = quicvarint.Append(b, uint64(len(payload)))
	return append(b, payload...)
}

func readAll(t *testing.T, c *capsuleTCPStream) ([]byte, error) {
	t.Helper()
	var out []byte
	buf := make([]byte, 7) // 小缓冲：覆盖一个 Capsule 分多次读出
	for i := 0; i < 100000; i++ {
		n, err := c.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			return out, err
		}
	}
	t.Fatal("读不完")
	return nil, nil
}

func TestCapsuleReadDataUnknownAndFinal(t *testing.T) {
	var in []byte
	in = append(in, capsule(capsuleTypeData, []byte("hello "))...)
	in = append(in, capsule(0x1234, []byte("ignored-unknown-capsule"))...) // 不认识的类型：静默忽略
	in = append(in, capsule(capsuleTypeData, nil)...)                      // 空 DATA
	in = append(in, capsule(capsuleTypeData, []byte("world"))...)
	in = append(in, capsule(capsuleTypeFinalData, []byte("!"))...) // FINAL_DATA 可带最后一段数据
	in = append(in, capsule(capsuleTypeData, []byte("after-final"))...)
	c := newCapsuleTCPStream(&scriptStream{script: []any{in}})
	got, err := readAll(t, c)
	if !errors.Is(err, io.EOF) || string(got) != "hello world!" {
		t.Fatalf("got %q, %v；期望 \"hello world!\" 然后 EOF（FINAL_DATA 之后的数据不再交出）", got, err)
	}
}

// 读超时发生在 Capsule 头的中间：状态要保留，下次继续，不能丢字节、不能错位。
func TestCapsuleReadResumesAfterTimeoutInsideHeader(t *testing.T) {
	big := bytes.Repeat([]byte{'x'}, 300) // 长度需要 2 字节变长整数
	frame := capsule(capsuleTypeData, big)
	var script []any
	for i := 0; i < 3; i++ { // 头部 3 字节：每个字节后都超时一次
		script = append(script, frame[i:i+1], timeoutErr{})
	}
	script = append(script, frame[3:])
	c := newCapsuleTCPStream(&scriptStream{script: script})
	buf := make([]byte, 1024)
	var out []byte
	timeouts := 0
	for len(out) < len(big) {
		n, err := c.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				timeouts++
				continue
			}
			t.Fatalf("意外错误: %v", err)
		}
	}
	if timeouts != 3 || !bytes.Equal(out, big) {
		t.Fatalf("timeouts=%d len=%d：超时后应能继续解析并完整交出载荷", timeouts, len(out))
	}
}

func TestCapsuleReadRejectsOversizeAndTruncated(t *testing.T) {
	c := newCapsuleTCPStream(&scriptStream{script: []any{capsule(capsuleTypeData, make([]byte, capsuleMaxPayload+1))}})
	if _, err := readAll(t, c); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("超过上限的 Capsule 应报错，得到 %v", err)
	}
	trunc := capsule(capsuleTypeData, []byte("0123456789"))[:6] // 载荷中途流结束
	c = newCapsuleTCPStream(&scriptStream{script: []any{trunc}})
	if _, err := readAll(t, c); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("载荷中途结束应得 ErrUnexpectedEOF，得到 %v", err)
	}
	// 两个 Capsule 之间流结束 = 对端正常关闭
	c = newCapsuleTCPStream(&scriptStream{script: []any{capsule(capsuleTypeData, []byte("ok"))}})
	if got, err := readAll(t, c); !errors.Is(err, io.EOF) || string(got) != "ok" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestCapsuleWriteChunksAndCloseSendsFinalOnce(t *testing.T) {
	ss := &scriptStream{}
	c := newCapsuleTCPStream(ss)
	data := bytes.Repeat([]byte{'a'}, capsuleWriteChunk*2+5)
	if n, err := c.Write(data); n != len(data) || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	_ = c.Close()
	_ = c.Close() // 重复关闭不再发 FINAL_DATA
	// 反向解析写出的字节：应是 3 个 DATA（16K、16K、5）+ 1 个 FINAL_DATA
	r := newCapsuleTCPStream(&scriptStream{script: []any{ss.wrote.Bytes()}})
	got, err := readAll(t, r)
	if !errors.Is(err, io.EOF) || !bytes.Equal(got, data) {
		t.Fatalf("回读不一致: %d 字节, %v", len(got), err)
	}
	if bytes.Count(ss.wrote.Bytes(), []byte{capsuleTypeFinalData, 0}) < 1 || !ss.closed {
		t.Fatal("Close 应发 FINAL_DATA 并关闭流")
	}
	tail := capsule(capsuleTypeFinalData, nil)
	if !bytes.HasSuffix(ss.wrote.Bytes(), tail) || bytes.HasSuffix(ss.wrote.Bytes()[:ss.wrote.Len()-len(tail)], tail) {
		t.Fatal("FINAL_DATA 应恰好出现一次且在最后")
	}
}

// ---- 真实 QUIC 端到端 ----

func (n *bwTestNode) connectTCP(t *testing.T, token, target string, optimistic []byte) (status int, body []byte, final bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_, h3 := n.dial(t)
	select {
	case <-h3.ReceivedSettings():
	case <-ctx.Done():
		t.Fatal("没有收到服务端 SETTINGS")
	}
	if !h3.Settings().EnableExtendedConnect {
		t.Fatal("服务端没有通告 SETTINGS_ENABLE_CONNECT_PROTOCOL")
	}
	host, port, _ := net.SplitHostPort(target)
	u, _ := url.Parse("https://" + n.host + connectTCPPathPrefix + strings.ReplaceAll(host, ":", "%3A") + "/" + port + "/")
	req := (&http.Request{
		Method: http.MethodConnect, Proto: "connect-tcp", Host: n.host, URL: u,
		Header: http.Header{"Capsule-Protocol": []string{"?1"}},
	}).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Aero-Timestamp", strconv.FormatInt(time.Now().UnixMilli(), 10))
	req.Header.Set("Aero-Nonce", hex.EncodeToString(make([]byte, 32)))
	rs, err := h3.OpenRequestStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := rs.SendRequestHeader(req); err != nil {
		t.Fatal(err)
	}
	if optimistic != nil { // 抢先发送：不等响应
		if _, err := rs.Write(capsule(capsuleTypeData, optimistic)); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Write(capsule(capsuleTypeFinalData, nil)); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := rs.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil, false
	}
	if resp.Header.Get("Capsule-Protocol") != "?1" {
		t.Errorf("成功响应应带 Capsule-Protocol: ?1，得到 %q", resp.Header.Get("Capsule-Protocol"))
	}
	_ = rs.SetReadDeadline(time.Now().Add(5 * time.Second)) // 服务端没发 FINAL_DATA 时让测试失败而不是挂住
	cs := newCapsuleTCPStream(rs)
	got, err := io.ReadAll(cs)
	return resp.StatusCode, got, err == nil && cs.eof
}

func TestConnectTCPEndToEndOptimistic(t *testing.T) {
	n := startBWTestNode(t)
	n.addLocalUser(t, "u1", "tok-connect-tcp")
	// 抢先发送：请求头之后立刻发 DATA 与 FINAL_DATA，不等 200；回显服务读到 EOF 后关闭，服务端应回 DATA 与 FINAL_DATA。
	status, body, final := n.connectTCP(t, "tok-connect-tcp", n.tcpTgt, []byte("early-bytes-before-response"))
	if status != http.StatusOK || string(body) != "early-bytes-before-response" || !final {
		t.Fatalf("status=%d body=%q final=%v", status, body, final)
	}
}

func TestConnectTCPRejections(t *testing.T) {
	n := startBWTestNode(t)
	n.addLocalUser(t, "u1", "tok-connect-tcp")
	// 目标端口没人监听：连接失败，5xx
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().String()
	l.Close()
	if status, _, _ := n.connectTCP(t, "tok-connect-tcp", closed, nil); status < 500 || status > 599 {
		t.Errorf("目标不可达应回 5xx，得到 %d", status)
	}
	// 无效 token：认证失败（401），与标准 CONNECT 一致
	if status, _, _ := n.connectTCP(t, "no-such-token", n.tcpTgt, nil); status != http.StatusUnauthorized {
		t.Errorf("无效 token 应回 401，得到 %d", status)
	}
	// 被禁止的端口（SMTP 25）：403
	if status, _, _ := n.connectTCP(t, "tok-connect-tcp", "127.0.0.1:25", nil); status != http.StatusForbidden {
		t.Errorf("端口 25 应回 403，得到 %d", status)
	}
}

// ---- 复审后的加固 ----

func TestParseConnectTCPTargetRejectsControlCharsAndLongHosts(t *testing.T) {
	for name, path := range map[string]string{
		"回车换行":  "/.well-known/masque/tcp/exa%0D%0Ample.com/443/",
		"NUL":   "/.well-known/masque/tcp/exa%00mple.com/443/",
		"DEL":   "/.well-known/masque/tcp/exa%7Fmple.com/443/",
		"空格":    "/.well-known/masque/tcp/exa%20mple.com/443/",
		"制表符":   "/.well-known/masque/tcp/exa%09mple.com/443/",
		"超过253": "/.well-known/masque/tcp/" + strings.Repeat("a", 254) + "/443/",
	} {
		u, _ := url.Parse("https://proxy.test" + path)
		if got, ok := parseConnectTCPTarget(u); ok {
			t.Errorf("%s：应在信任边界拒绝，却得到 %q", name, got)
		}
	}
	u, _ := url.Parse("https://proxy.test/.well-known/masque/tcp/" + strings.Repeat("a", 253) + "/443/")
	if _, ok := parseConnectTCPTarget(u); !ok {
		t.Error("恰好 253 字节的主机应接受")
	}
}

// 不认识的 Capsule 被截断：是错误，不是正常结束。
func TestCapsuleUnknownTruncatedIsUnexpectedEOF(t *testing.T) {
	trunc := capsule(0x77, []byte("0123456789"))[:6]
	c := newCapsuleTCPStream(&scriptStream{script: []any{trunc}})
	if _, err := readAll(t, c); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("得到 %v，期望 ErrUnexpectedEOF", err)
	}
}

// 异常关闭：CancelWrite 之后 Close 不能再发 FINAL_DATA（否则对端把半个 Capsule 后的 FINAL_DATA 头当成载荷）。
func TestCapsuleCancelWriteSuppressesFinalData(t *testing.T) {
	ss := &scriptStream{}
	c := newCapsuleTCPStream(ss)
	_, _ = c.Write([]byte("partial"))
	before := ss.wrote.Len()
	c.CancelWrite(0)
	_ = c.Close()
	if ss.wrote.Len() != before {
		t.Fatalf("CancelWrite 之后不应再写任何字节（含 FINAL_DATA），多写了 %d 字节", ss.wrote.Len()-before)
	}
}
