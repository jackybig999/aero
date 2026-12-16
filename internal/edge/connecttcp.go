// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

// CONNECT-TCP（draft-ietf-httpbis-connect-tcp，ADR-0030、api/dataplane.md §3.1）。
// 请求头与响应由 serveConnectTCP 处理；转发逻辑与标准 CONNECT 共用 relayTCP，只有流上的数据格式不同：
// 这里把 HTTP/3 流包装成“载荷是 Capsule（RFC 9297）”的流。

const (
	connectTCPPathPrefix = "/.well-known/masque/tcp/"
	capsuleTypeData      = 0x08 // DATA：载荷即 TCP 字节
	capsuleTypeFinalData = 0x09 // FINAL_DATA：对端 TCP FIN（可带最后一段数据）
	// 单个 Capsule 载荷上限与每次写入的分块大小（契约 §3.1）：超过上限视为协议错误。
	capsuleMaxPayload = 64 << 10
	capsuleWriteChunk = 16 << 10
	// H3_CONNECT_ERROR（RFC 9114 §8.1）：CONNECT 隧道异常关闭。
	h3ConnectError = quic.StreamErrorCode(0x010f)
)

// tcpTunnelStream 是 TCP 中继用到的流接口：HTTP/3 流本身满足它，capsuleTCPStream 在其上加 Capsule 封装。
type tcpTunnelStream interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	CancelRead(quic.StreamErrorCode)
	CancelWrite(quic.StreamErrorCode)
}

// supportedTCPProxy 是本节点支持的 TCP 代理方式，写入订阅的 tcp_proxy 字段（C5）。
func supportedTCPProxy() []string { return []string{"connect", "connect-tcp"} }

// parseConnectTCPTarget 从 URI 模板展开后的路径取出 host:port：/.well-known/masque/tcp/{target_host}/{target_port}/。
// 主机与端口各占一段（IPv6 的冒号按百分号编码），端口必须是纯数字（由调用方的 parseTargetPort 再验）。
func parseConnectTCPTarget(u *url.URL) (string, bool) {
	if u == nil {
		return "", false
	}
	rest, ok := strings.CutPrefix(u.EscapedPath(), connectTCPPathPrefix)
	if !ok {
		return "", false
	}
	parts := strings.Split(strings.TrimSuffix(rest, "/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	host, err1 := url.PathUnescape(parts[0])
	port, err2 := url.PathUnescape(parts[1])
	if err1 != nil || err2 != nil || host == "" || len(host) > 253 {
		return "", false
	}
	for i := 0; i < len(host); i++ { // 信任边界一次拒绝：控制字符、空格、DEL、路径分隔符
		if c := host[i]; c <= 0x20 || c == 0x7f || c == '/' {
			return "", false
		}
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return "", false
	}
	return net.JoinHostPort(host, port), true
}

func (s *QUICServer) serveConnectTCP(w http.ResponseWriter, r *http.Request) {
	token, claims, ok := s.authRequestClaims(w, r)
	if !ok {
		return
	}
	target, ok := parseConnectTCPTarget(r.URL)
	if !ok {
		rejectBadRequest(w)
		return
	}
	connectTCPLogOnce.Do(func() { log.Printf("[EDGE] CONNECT-TCP（draft-ietf-httpbis-connect-tcp）已被客户端使用") })
	s.relayTCP(w, r, token, claims, target, true)
}

var connectTCPLogOnce sync.Once

// capsuleTCPStream 把流上的字节解释成 Capsule：读方向只交出 DATA/FINAL_DATA 的载荷并在 FINAL_DATA 后给 EOF，
// 写方向把数据包进 DATA；Close 先发 FINAL_DATA 再关闭发送方向。读方向的解析可被读超时打断后继续（状态保存在结构里）。
type capsuleTCPStream struct {
	tcpTunnelStream
	br *bufio.Reader

	// 读状态
	hdr      [16]byte // 正在解析的 Capsule 头（类型与长度两个变长整数）
	hdrHave  int
	capType  uint64
	haveType bool
	remain   uint64 // 当前 Capsule 还没交出的载荷字节
	skip     bool   // 当前 Capsule 的类型不认识：载荷丢弃
	final    bool   // 当前 Capsule 是 FINAL_DATA：载荷交完后读方向结束
	eof      bool

	// 写状态（只有中继的一个写协程使用）
	wbuf     []byte
	closeMu  sync.Mutex
	finSent  bool
	closeErr error
}

func newCapsuleTCPStream(s tcpTunnelStream) *capsuleTCPStream {
	return &capsuleTCPStream{tcpTunnelStream: s, br: bufio.NewReaderSize(s, 4096)}
}

// varintLen 由首字节得到变长整数总长度（RFC 9000 §16）。
func varintLen(b byte) int { return 1 << (b >> 6) }

// readVarint 增量解析一个变长整数；读超时返回 (0,false,err) 且保留已读字节，下次继续。
func (c *capsuleTCPStream) readVarint() (uint64, error) {
	for {
		if c.hdrHave == 0 {
			b, err := c.br.ReadByte()
			if err != nil {
				return 0, err
			}
			c.hdr[0] = b
			c.hdrHave = 1
		}
		need := varintLen(c.hdr[0])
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
}

func (c *capsuleTCPStream) Read(p []byte) (int, error) {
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
				continue // 不认识的 Capsule：载荷丢弃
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
		// 读下一个 Capsule 头
		if !c.haveType {
			t, err := c.readVarint()
			if err != nil {
				return 0, err // 流在两个 Capsule 之间结束（EOF）即对端关闭
			}
			c.capType, c.haveType = t, true
		}
		length, err := c.readVarint()
		if err != nil {
			return 0, err
		}
		c.haveType = false
		if length > capsuleMaxPayload && (c.capType == capsuleTypeData || c.capType == capsuleTypeFinalData) {
			return 0, fmt.Errorf("capsule payload %d exceeds %d", length, capsuleMaxPayload)
		}
		c.skip = c.capType != capsuleTypeData && c.capType != capsuleTypeFinalData
		c.final = c.capType == capsuleTypeFinalData
		c.remain = length
		if length == 0 && c.final {
			c.eof = true
		}
		if c.skip && length > 1<<20 {
			return 0, fmt.Errorf("unknown capsule length %d too large", length)
		}
	}
}

func (c *capsuleTCPStream) writeCapsule(typ uint64, payload []byte) error {
	b := c.wbuf[:0]
	b = quicvarint.Append(b, typ)
	b = quicvarint.Append(b, uint64(len(payload)))
	b = append(b, payload...)
	c.wbuf = b
	_, err := c.tcpTunnelStream.Write(b)
	return err
}

func (c *capsuleTCPStream) Write(p []byte) (int, error) {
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

// Close 发送 FINAL_DATA（对应 TCP FIN）再关闭发送方向；可重复调用。
func (c *capsuleTCPStream) Close() error {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if c.finSent {
		return c.closeErr
	}
	c.finSent = true
	_ = c.writeCapsule(capsuleTypeFinalData, nil)
	c.closeErr = c.tcpTunnelStream.Close()
	return c.closeErr
}

// CancelWrite 以 H3_CONNECT_ERROR 重置发送方向（异常关闭，契约 §3.1）。重置之后不能再发 FINAL_DATA：
// 写失败时流上可能只写出半个 Capsule，再接 FINAL_DATA 会让对端把它的头当成载荷。
func (c *capsuleTCPStream) CancelWrite(quic.StreamErrorCode) {
	c.closeMu.Lock()
	c.finSent = true
	c.closeMu.Unlock()
	c.tcpTunnelStream.CancelWrite(h3ConnectError)
}

func (c *capsuleTCPStream) CancelRead(quic.StreamErrorCode) {
	c.tcpTunnelStream.CancelRead(h3ConnectError)
}
