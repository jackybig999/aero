// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
)

// DialDiag 是对“连不上节点”原因的粗分类，只用于日志与错误文本，帮助判断被封的是哪一层。
// 它不改变任何连接行为：TCP 只做连通探测（连上即关、不发数据、不做 TLS，因此不暴露 SNI），
// 绝不承载数据面（PROJECT_RULES：数据面不降级为 TCP）。
type DialDiag string

const (
	DiagNone              DialDiag = ""                   // 不需要诊断（成功、用户取消）
	DiagHandshakeRejected DialDiag = "HANDSHAKE_REJECTED" // 对端有回应但握手被拒（证书、ECH、鉴权等），不是封锁
	DiagUDPBlocked        DialDiag = "UDP_BLOCKED"        // TCP 能连、QUIC 握手无回应
	DiagIPUnreachable     DialDiag = "IP_UNREACHABLE"     // TCP 与 UDP 都没有回应
	DiagUnknown           DialDiag = "UNKNOWN"            // 错误类型不在已知范围，不作判断
)

// Describe 返回给人看的一句话；诚实写出这个判断能与不能区分什么。
func (d DialDiag) Describe() string {
	switch d {
	case DiagHandshakeRejected:
		return "对端有回应但握手被拒（证书、ECH 配置或鉴权问题），不是网络封锁"
	case DiagUDPBlocked:
		return "节点 IP 在 TCP 层有回应（连上或被拒）、QUIC 握手无回应：UDP 被限或被封，或 SNI 命中后被丢包（二者从客户端无法区分）；路径上的设备伪造 RST 或回 ICMP 不可达时也会判成这一类"
	case DiagIPUnreachable:
		return "TCP 与 UDP 都无回应：节点 IP 不可达或整机被封，或本机网络断开"
	case DiagUnknown:
		return "错误类型未知，未做判断"
	}
	return ""
}

const dialDiagTCPTimeout = 2 * time.Second

// dialDiagTCPProbe 做一次纯 TCP 连通探测（走物理网卡，与 UDP 拨号同一路径；Android/iOS 经保护钩子），
// 返回节点 IP 在 TCP 层是否有回应：连上算有；对端回 RST（连接被拒）也算有——收到 RST 说明这个 IP 通，
// 只是那个端口没有监听。超时、网络不可达才算没有回应。连上立即关闭，不发数据、不做 TLS。
// 声明为变量只是为了让测试替换。
var dialDiagTCPProbe = func(ctx context.Context, addr string) bool {
	ctx, cancel := context.WithTimeout(ctx, dialDiagTCPTimeout)
	defer cancel()
	c, err := DialPhysicalDirect(ctx, "tcp", addr)
	if err == nil {
		_ = c.Close()
		return true
	}
	return isConnRefused(err)
}

// isConnRefused 判断是否为“连接被拒”。Windows 的 WSAECONNREFUSED 与 syscall.ECONNREFUSED 不是同一个值，
// 所以两个错误码都判，再用错误文本兜底（Linux/macOS 为 connection refused，英文 Windows 为 actively refused it）。
func isConnRefused(err error) bool {
	if err == nil {
		return false
	}
	// 10061 是 Windows 的 WSAECONNREFUSED；中文等本地化系统的错误文本里没有 "refused"，所以按错误码判断，文本只作兜底。
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.Errno(10061)) ||
		strings.Contains(strings.ToLower(err.Error()), "refused")
}

// nodeTCPReachable 并发探测候选 TCP 端口，任一有回应即为有。
// 服务端只在主监听端口上开 TCP，备用端口只开 QUIC（edge/serve.go），而多端口对齐后客户端保存的地址可能是备用端口，
// 所以除节点地址里的端口外一律再探 443（被拒也算 IP 通，不要求 443 一定有监听）。
func nodeTCPReachable(ctx context.Context, ip net.IP, tcpPort int) bool {
	ports := []int{443}
	if tcpPort > 0 && tcpPort != 443 {
		ports = append(ports, tcpPort)
	}
	res := make(chan bool, len(ports))
	for _, p := range ports {
		addr := net.JoinHostPort(ip.String(), strconv.Itoa(p))
		go func() { res <- dialDiagTCPProbe(ctx, addr) }()
	}
	reachable := false
	for range ports {
		if <-res {
			reachable = true
		}
	}
	return reachable
}

// peerResponded 报告错误是否说明对端回过包（握手被拒），这种情况不是封锁。
func peerResponded(err error) bool {
	var (
		te   *quic.TransportError
		ae   *quic.ApplicationError
		sr   *quic.StatelessResetError
		vn   *quic.VersionNegotiationError
		ech  *tls.ECHRejectionError
		cv   *tls.CertificateVerificationError
		ua   x509.UnknownAuthorityError
		he   x509.HostnameError
		inv  x509.CertificateInvalidError
		alrt tls.AlertError
	)
	return errors.As(err, &te) || errors.As(err, &ae) || errors.As(err, &sr) || errors.As(err, &vn) ||
		errors.As(err, &ech) || errors.As(err, &cv) || errors.As(err, &ua) || errors.As(err, &he) ||
		errors.As(err, &inv) || errors.As(err, &alrt)
}

// isTimeoutErr 报告错误是否属于“一直没有回应”。
func isTimeoutErr(err error) bool {
	var (
		it *quic.IdleTimeoutError
		ht *quic.HandshakeTimeoutError
		ne net.Error
	)
	return errors.As(err, &it) || errors.As(err, &ht) || errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &ne) && ne.Timeout())
}

// DiagnoseDialFailure 在 Dial 失败后判断失败发生在哪一层。tcpPort 是节点地址里的端口（可能是对齐后的备用端口）。
// err 为空、用户取消或 ctx 已结束时返回 DiagNone；只有“无回应”类错误才会做一次 TCP 探测。
func DiagnoseDialFailure(ctx context.Context, ip net.IP, tcpPort int, err error) DialDiag {
	if err == nil || errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return DiagNone
	}
	if peerResponded(err) {
		return DiagHandshakeRejected
	}
	if !isTimeoutErr(err) || ip == nil || tcpPort <= 0 {
		return DiagUnknown
	}
	if nodeTCPReachable(ctx, ip, tcpPort) {
		return DiagUDPBlocked
	}
	return DiagIPUnreachable
}
