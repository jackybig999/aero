// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

// CONNECT-TCP（draft-ietf-httpbis-connect-tcp，ADR-0030、api/dataplane.md §3.1）客户端。
// 只在节点于订阅里声明了 tcp_proxy 含 "connect-tcp" 时使用（C5）；否则仍用 RFC 9114 §4.4 的标准 CONNECT。
// 两者都是 HTTP/3 请求流，不涉及降级。

const (
	connectTCPPathPrefix = "/.well-known/masque/tcp/"
	capsuleTypeData      = 0x08 // DATA：载荷即 TCP 字节
	capsuleTypeFinalData = 0x09 // FINAL_DATA：对端 TCP FIN（可带最后一段数据）
	capsuleMaxPayload    = 64 << 10
	capsuleWriteChunk    = 16 << 10
	h3ConnectError       = quic.StreamErrorCode(0x010f) // H3_CONNECT_ERROR（RFC 9114 §8.1）
	tcpProxyConnectTCP   = "connect-tcp"
)

// connectTCPPath 把 host:port 展开成 URI 模板路径（IPv6 的冒号按百分号编码）。
func connectTCPPath(target string) (string, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || port == "" {
		return "", fmt.Errorf("invalid TCP target %q", target)
	}
	if _, perr := strconv.ParseUint(port, 10, 16); perr != nil {
		return "", fmt.Errorf("invalid TCP port in %q", target)
	}
	return connectTCPPathPrefix + strings.ReplaceAll(url.PathEscape(host), ":", "%3A") + "/" + port + "/", nil
}

// tcpEarlyKey 放在 ctx 里表示调用方允许抢先发送（不等响应）。
type tcpEarlyKey struct{}

// SetConnectTCP 设置本会话是否使用 CONNECT-TCP（由订阅声明决定）。
func (s *Session) SetConnectTCP(on bool) { s.connectTCP.Store(on) }

// DialTCPEarly 与 DialTCP 相同，但在使用 CONNECT-TCP 时**不等响应**就返回（抢先发送，draft §4.1）：
// 调用方随即写入的数据与请求一起发出，省去一个往返；连接失败会在第一次读时以错误形式出现。
// 不使用 CONNECT-TCP 时等同于 DialTCP（标准 CONNECT 没有抢先发送）。
func (s *Session) DialTCPEarly(ctx context.Context, target string) (net.Conn, error) {
	if s.tcpDialer == nil && s.connectTCP.Load() && !s.closed.Load() && !s.draining.Load() {
		return s.dialConnectTCP(ctx, target, true)
	}
	return s.DialTCP(ctx, target)
}

func (s *Session) dialConnectTCP(ctx context.Context, target string, early bool) (net.Conn, error) {
	if err := s.checkRejected(); err != nil {
		return nil, err
	}
	path, err := connectTCPPath(target)
	if err != nil {
		return nil, err
	}
	// Path 放解码后的值，RawPath 放原样的百分号编码（IPv6 的冒号编码成 %3A，不能被二次编码）。
	decoded, uerr := url.PathUnescape(path)
	if uerr != nil {
		return nil, fmt.Errorf("invalid connect-tcp path %q: %w", path, uerr)
	}
	u := &url.URL{Scheme: "https", Host: s.sni, Path: decoded, RawPath: path}
	req := (&http.Request{
		Method: http.MethodConnect, Proto: "connect-tcp", Host: s.sni, URL: u,
		Header: http.Header{"Capsule-Protocol": []string{"?1"}},
	}).WithContext(ctx)
	s.setAuthHeaders(req.Header)

	str, err := s.h3Conn.OpenRequestStream(ctx)
	if err != nil {
		return nil, fmt.Errorf("open h3 request stream: %w", err)
	}
	if err := str.SendRequestHeader(req); err != nil {
		str.CancelRead(h3ConnectError)
		str.CancelWrite(h3ConnectError)
		return nil, fmt.Errorf("send connect-tcp header: %w", err)
	}
	c := newConnectTCPConn(s, str, target)
	if early {
		return c, nil
	}
	select {
	case <-c.ready:
		if c.respErr != nil {
			_ = c.Close()
			return nil, c.respErr
		}
		return c, nil
	case <-ctx.Done():
		_ = c.Close() // 取消流：读响应的协程随之返回
		return nil, fmt.Errorf("read connect-tcp response: %w", ctx.Err())
	}
}

// connectTCPConn 是 CONNECT-TCP 流的 net.Conn：读方向解析 Capsule（只交出 DATA/FINAL_DATA 的载荷），写方向把数据包进 DATA。
type connectTCPConn struct {
	s      *Session
	str    *http3.RequestStream
	target string
	br     *bufio.Reader

	ready      chan struct{} // 响应头读完（成功或失败）后关闭
	respErr    error
	rdl        atomic.Int64 // 读截止时间（UnixNano，0 表示无）：等响应头时也要遵守
	appliedRDL atomic.Int64 // 已下发给流的读截止时间

	// 读状态（rmu 保护：读协程与 Close 之后的排空协程）。读超时可以打断 Capsule 头的解析，状态保留后继续。
	rmu      sync.Mutex
	dmu      sync.Mutex // Close 设下排空时限后，读截止时间不再被覆盖
	hdr      [16]byte
	hdrHave  int
	capType  uint64
	haveType bool
	remain   uint64
	skip     bool
	final    bool
	eof      bool

	// 写状态
	wmu     sync.Mutex
	wbuf    []byte
	wclosed bool
	wfailed bool // 写失败过：可能只写出半个 Capsule，只能重置发送方向

	closed    atomic.Bool
	closeOnce sync.Once
}

func newConnectTCPConn(s *Session, str *http3.RequestStream, target string) *connectTCPConn {
	c := &connectTCPConn{s: s, str: str, target: target, br: bufio.NewReaderSize(str, 4096), ready: make(chan struct{})}
	go c.readResponse() // 流被取消（Close）时 ReadResponse 返回，协程随之退出
	return c
}

type connectTCPTimeout struct{}

func (connectTCPTimeout) Error() string   { return "connect-tcp: read timeout waiting for response" }
func (connectTCPTimeout) Timeout() bool   { return true }
func (connectTCPTimeout) Temporary() bool { return true }

// readResponse 读响应头（拨号时起一个协程，只做一次）。非 2xx 按拒绝记录（认证失败会通知会话）。
func (c *connectTCPConn) readResponse() {
	defer close(c.ready)
	resp, err := c.str.ReadResponse()
	if err != nil {
		c.respErr = fmt.Errorf("read connect-tcp response: %w", err)
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		c.respErr = c.s.noteRejection(rejectionFrom("connect", resp))
		return
	}
	c.s.noteAccepted()
}

// awaitResponse 等响应头；遵守读截止时间，超时返回可重试的超时错误（不缓存，截止时间放宽后可以继续等）。
func (c *connectTCPConn) awaitResponse() error {
	select {
	case <-c.ready:
		return c.respErr
	default:
	}
	var timer <-chan time.Time
	if dl := c.rdl.Load(); dl != 0 {
		d := time.Until(time.Unix(0, dl))
		if d <= 0 {
			return connectTCPTimeout{}
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timer = t.C
	}
	select {
	case <-c.ready:
		return c.respErr
	case <-timer:
		return connectTCPTimeout{}
	}
}

func (c *connectTCPConn) readVarint() (uint64, error) {
	if c.hdrHave == 0 {
		b, err := c.br.ReadByte()
		if err != nil {
			return 0, err
		}
		c.hdr[0] = b
		c.hdrHave = 1
	}
	need := 1 << (c.hdr[0] >> 6)
	for c.hdrHave < need {
		b, err := c.br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		c.hdr[c.hdrHave] = b
		c.hdrHave++
	}
	v, _, err := quicvarint.Parse(c.hdr[:need])
	c.hdrHave = 0
	return v, err
}

func (c *connectTCPConn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, io.EOF
	}
	if err := c.awaitResponse(); err != nil {
		return 0, err
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.closed.Load() {
		return 0, io.EOF
	}
	c.applyReadDeadline()
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if c.eof {
			return 0, io.EOF
		}
		if c.remain > 0 {
			n := uint64(len(p))
			if n > c.remain {
				n = c.remain
			}
			got, err := c.br.Read(p[:n])
			c.remain -= uint64(got)
			if c.remain == 0 && c.final {
				c.eof = true
			}
			if c.skip {
				if err != nil {
					if errors.Is(err, io.EOF) {
						return 0, io.ErrUnexpectedEOF // 不认识的 Capsule 被截断，不是正常结束
					}
					return 0, err
				}
				continue
			}
			if got > 0 {
				return got, nil
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					return 0, io.ErrUnexpectedEOF
				}
				return 0, err
			}
			continue
		}
		if !c.haveType {
			t, err := c.readVarint()
			if err != nil {
				return 0, err
			}
			c.capType, c.haveType = t, true
		}
		length, err := c.readVarint()
		if err != nil {
			return 0, err
		}
		c.haveType = false
		isData := c.capType == capsuleTypeData || c.capType == capsuleTypeFinalData
		if isData && length > capsuleMaxPayload {
			c.str.CancelRead(h3ConnectError)
			return 0, fmt.Errorf("connect-tcp: capsule payload %d exceeds %d", length, capsuleMaxPayload)
		}
		if !isData && length > 1<<20 {
			c.str.CancelRead(h3ConnectError)
			return 0, fmt.Errorf("connect-tcp: unknown capsule length %d too large", length)
		}
		c.skip = !isData
		c.final = c.capType == capsuleTypeFinalData
		c.remain = length
		if length == 0 && c.final {
			c.eof = true
		}
	}
}

func (c *connectTCPConn) writeCapsule(typ uint64, payload []byte) error {
	b := c.wbuf[:0]
	b = quicvarint.Append(b, typ)
	b = quicvarint.Append(b, uint64(len(payload)))
	b = append(b, payload...)
	c.wbuf = b
	_, err := c.str.Write(b)
	if err != nil {
		c.wfailed = true
	}
	return err
}

func (c *connectTCPConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wclosed || c.wfailed {
		return 0, io.ErrClosedPipe
	}
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > capsuleWriteChunk {
			n = capsuleWriteChunk
		}
		if err := c.writeCapsule(capsuleTypeData, p[:n]); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// CloseWrite 发送 FINAL_DATA（对应 TCP FIN）并关闭发送方向；继续可读（半关闭）。
func (c *connectTCPConn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wclosed {
		return nil
	}
	c.wclosed = true
	return c.finishWrite()
}

// finishWrite 结束发送方向（须持有 wmu）：发 FINAL_DATA 再关闭；写失败过就重置，不在半个 Capsule 后面接东西。
func (c *connectTCPConn) finishWrite() error {
	if c.wfailed {
		c.str.CancelWrite(h3ConnectError)
		return nil
	}
	if err := c.writeCapsule(capsuleTypeFinalData, nil); err != nil {
		c.str.CancelWrite(h3ConnectError)
		return err
	}
	return c.str.Close()
}

// closeDrain 是 Close 之后排空读方向的时限：对端收到 FINAL_DATA 后通常很快关闭自己的方向；超时才取消。
const closeDrain = 2 * time.Second

// Close 结束连接：写方向还没结束就发 FINAL_DATA 并正常关闭发送方向（已写入的数据照常送达，与标准 CONNECT 的 Close 一致）；
// 有 Write 在途时（放弃连接）直接重置发送方向。读方向在后台限时排空后再取消——立刻取消会让对端的请求流被中止，已写入的尾部数据随之丢失。
// 需要“异常中止”的调用方应使写失败（如 SetWriteDeadline 为过去时间）。
func (c *connectTCPConn) Close() error {
	c.closed.Store(true)
	c.closeOnce.Do(func() {
		aborted := !c.wmu.TryLock()
		if aborted {
			c.str.CancelWrite(h3ConnectError) // 在途的 Write 可能卡在流控上：先打断，否则拿不到锁
			c.wmu.Lock()
		}
		if !c.wclosed && !aborted {
			_ = c.str.SetWriteDeadline(time.Now().Add(time.Second)) // 流控满时写 FINAL_DATA 可能阻塞：限时
			_ = c.finishWrite()
		}
		c.wclosed = true
		c.wmu.Unlock()
		go c.drain() // 不占用调用方
	})
	return nil
}

// drain 限时排空读方向后取消。在途的 Read 受同一时限约束，它返回后这里才能接手读缓冲。
func (c *connectTCPConn) drain() {
	select {
	case <-c.ready:
	case <-time.After(2 * closeDrain):
		c.str.CancelRead(h3ConnectError) // 响应头还没读完：不能和 ReadResponse 同时读流
		return
	}
	c.dmu.Lock()
	_ = c.str.SetReadDeadline(time.Now().Add(closeDrain))
	c.dmu.Unlock()
	c.rmu.Lock()
	defer c.rmu.Unlock()
	_, _ = io.Copy(io.Discard, c.br)
	c.str.CancelRead(h3ConnectError)
}

func (c *connectTCPConn) LocalAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP("127.0.0.1")} }
func (c *connectTCPConn) RemoteAddr() net.Addr {
	if host, portStr, err := net.SplitHostPort(c.target); err == nil {
		p, _ := strconv.Atoi(portStr)
		return &net.TCPAddr{IP: net.ParseIP(host), Port: p}
	}
	return &net.TCPAddr{IP: net.ParseIP("0.0.0.0")}
}
func (c *connectTCPConn) setRDL(t time.Time) {
	if t.IsZero() {
		c.rdl.Store(0)
	} else {
		c.rdl.Store(t.UnixNano())
	}
}

func (c *connectTCPConn) isReady() bool {
	select {
	case <-c.ready:
		return true
	default:
		return false
	}
}

// applyReadDeadline 把记录的读截止时间下发给流：只在响应头读完之后做（读响应的协程不能被流的超时打断，
// 否则一次短超时会让整个连接永久失败）；响应前的截止时间由 awaitResponse 自己遵守。
func (c *connectTCPConn) applyReadDeadline() {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	if c.closed.Load() {
		return
	}
	if dl := c.rdl.Load(); dl != c.appliedRDL.Load() {
		c.appliedRDL.Store(dl)
		if dl == 0 {
			_ = c.str.SetReadDeadline(time.Time{})
		} else {
			_ = c.str.SetReadDeadline(time.Unix(0, dl))
		}
	}
}

func (c *connectTCPConn) SetDeadline(t time.Time) error {
	c.setRDL(t)
	if c.isReady() {
		c.applyReadDeadline()
	}
	return c.str.SetWriteDeadline(t)
}
func (c *connectTCPConn) SetReadDeadline(t time.Time) error {
	c.setRDL(t)
	if c.isReady() {
		c.applyReadDeadline()
	}
	return nil
}
func (c *connectTCPConn) SetWriteDeadline(t time.Time) error { return c.str.SetWriteDeadline(t) }
