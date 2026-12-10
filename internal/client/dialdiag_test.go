// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// 用桩替换 TCP 探测，记录调用，测完还原。
func stubTCPProbe(t *testing.T, ok bool) *int {
	t.Helper()
	calls, _ := stubTCPProbeAddrs(t, ok)
	return calls
}

// stubTCPProbeAddrs 同时返回被探测的地址列表（探测是并发的，用锁保护）。
func stubTCPProbeAddrs(t *testing.T, ok bool) (*int, func() []string) {
	t.Helper()
	orig := dialDiagTCPProbe
	var mu sync.Mutex
	calls := 0
	var addrs []string
	dialDiagTCPProbe = func(ctx context.Context, addr string) bool {
		mu.Lock()
		defer mu.Unlock()
		calls++
		addrs = append(addrs, addr)
		return ok
	}
	t.Cleanup(func() { dialDiagTCPProbe = orig })
	return &calls, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), addrs...) }
}

func TestDialDiag_Classify(t *testing.T) {
	ip := net.ParseIP("203.0.113.7")
	wrapped := func(e error) error { return fmt.Errorf("all 9 candidate ports failed, primary error: %w", e) }

	cases := []struct {
		name      string
		err       error
		tcpOK     bool
		want      DialDiag
		wantProbe bool
	}{
		{"握手超时且 TCP 能连 → UDP 被封或限", wrapped(&quic.HandshakeTimeoutError{}), true, DiagUDPBlocked, true},
		{"空闲超时且 TCP 能连 → UDP 被封或限", wrapped(&quic.IdleTimeoutError{}), true, DiagUDPBlocked, true},
		{"握手超时且 TCP 也不通 → IP 不可达", wrapped(&quic.HandshakeTimeoutError{}), false, DiagIPUnreachable, true},
		{"拨号 deadline 到期且 TCP 能连 → UDP 被封或限", wrapped(context.DeadlineExceeded), true, DiagUDPBlocked, true},
		{"服务端回了传输层错误 → 握手被拒，不是封锁", wrapped(&quic.TransportError{ErrorCode: 0x178}), true, DiagHandshakeRejected, false},
		{"ECH 被拒 → 握手被拒", wrapped(&tls.ECHRejectionError{}), true, DiagHandshakeRejected, false},
		{"证书校验失败 → 握手被拒", wrapped(&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}), true, DiagHandshakeRejected, false},
		{"用户取消 → 不诊断", context.Canceled, true, DiagNone, false},
		{"无关错误 → 未知，不探测", errors.New("boom"), true, DiagUnknown, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			calls := stubTCPProbe(t, c.tcpOK)
			got := DiagnoseDialFailure(context.Background(), ip, 443, c.err)
			if got != c.want {
				t.Fatalf("diag = %q, want %q", got, c.want)
			}
			if (*calls > 0) != c.wantProbe {
				t.Fatalf("TCP 探测调用 %d 次，wantProbe=%v", *calls, c.wantProbe)
			}
		})
	}
}

func TestDialDiag_NilErrorAndCanceledCtx(t *testing.T) {
	calls := stubTCPProbe(t, true)
	if got := DiagnoseDialFailure(context.Background(), net.ParseIP("203.0.113.7"), 443, nil); got != DiagNone {
		t.Fatalf("nil err 应不诊断，得到 %q", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := DiagnoseDialFailure(ctx, net.ParseIP("203.0.113.7"), 443, &quic.HandshakeTimeoutError{}); got != DiagNone {
		t.Fatalf("上下文已取消应不诊断，得到 %q", got)
	}
	if *calls != 0 {
		t.Fatalf("不该探测，调用了 %d 次", *calls)
	}
}

// 真实 TCP 探测：监听中判可达；端口没人监听（回 RST，连接被拒）说明 IP 通，也判可达；
// 超时或网络不可达才判不可达。
func TestDialDiag_RealTCPProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if !dialDiagTCPProbe(context.Background(), addr) {
		t.Fatalf("监听中的 %s 应判为可达", addr)
	}
	_ = ln.Close()
	if !dialDiagTCPProbe(context.Background(), addr) {
		t.Fatalf("已关闭端口 %s 回 RST，说明 IP 通，应判为可达", addr)
	}
}

func TestDialDiag_ProbeUnreachableOnTimeout(t *testing.T) {
	SetPhysicalDialerHook(func(ctx context.Context, network, addr string) (net.Conn, error) {
		<-ctx.Done() // 模拟黑洞：一直没有回应，直到探测自己的 2 秒超时
		return nil, ctx.Err()
	})
	t.Cleanup(func() { SetPhysicalDialerHook(nil) })
	start := time.Now()
	if dialDiagTCPProbe(context.Background(), "203.0.113.7:443") {
		t.Fatal("超时应判为不可达")
	}
	if d := time.Since(start); d > dialDiagTCPTimeout+time.Second {
		t.Fatalf("探测耗时 %v，超过自带的 %v 超时", d, dialDiagTCPTimeout)
	}
}

func TestDialDiag_ProbeRefusedCountsAsReachable(t *testing.T) {
	for name, e := range map[string]error{
		"errno":            &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED},
		"windows文本":        errors.New("connectex: No connection could be made because the target machine actively refused it."),
		"windows中文系统只有错误码": &net.OpError{Op: "dial", Err: &os.SyscallError{Syscall: "connectex", Err: syscall.Errno(10061)}},
	} {
		t.Run(name, func(t *testing.T) {
			SetPhysicalDialerHook(func(ctx context.Context, network, addr string) (net.Conn, error) { return nil, e })
			t.Cleanup(func() { SetPhysicalDialerHook(nil) })
			if !dialDiagTCPProbe(context.Background(), "203.0.113.7:443") {
				t.Fatal("连接被拒说明 IP 通，应判为可达")
			}
		})
	}
	SetPhysicalDialerHook(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("dial tcp: network is unreachable")
	})
	t.Cleanup(func() { SetPhysicalDialerHook(nil) })
	if dialDiagTCPProbe(context.Background(), "203.0.113.7:443") {
		t.Fatal("网络不可达不应判为可达")
	}
}

// 多端口对齐后保存的地址是备用端口：服务端备用端口不开 TCP，所以除该端口外必须再探 443，
// 只要任一端口有回应就不能报 IP_UNREACHABLE。
func TestDialDiag_AltPortAlsoProbes443(t *testing.T) {
	_, addrs := stubTCPProbeAddrs(t, false)
	got := DiagnoseDialFailure(context.Background(), net.ParseIP("203.0.113.7"), 8443, &quic.HandshakeTimeoutError{})
	if got != DiagIPUnreachable {
		t.Fatalf("两端口都无回应应为 IP_UNREACHABLE，得到 %q", got)
	}
	list := addrs()
	sort.Strings(list)
	want := []string{"203.0.113.7:443", "203.0.113.7:8443"}
	if len(list) != 2 || list[0] != want[0] || list[1] != want[1] {
		t.Fatalf("探测地址 = %v，期望 %v", list, want)
	}

	// 只有 443 有回应（8443 是只开 QUIC 的备用端口）→ 不是 IP 不可达
	orig := dialDiagTCPProbe
	t.Cleanup(func() { dialDiagTCPProbe = orig })
	dialDiagTCPProbe = func(ctx context.Context, addr string) bool { return strings.HasSuffix(addr, ":443") }
	if got := DiagnoseDialFailure(context.Background(), net.ParseIP("203.0.113.7"), 8443, &quic.HandshakeTimeoutError{}); got != DiagUDPBlocked {
		t.Fatalf("443 有回应应为 UDP_BLOCKED，得到 %q", got)
	}
}

func TestDialDiag_Describe(t *testing.T) {
	for _, d := range []DialDiag{DiagUDPBlocked, DiagIPUnreachable, DiagHandshakeRejected, DiagUnknown} {
		if strings.TrimSpace(d.Describe()) == "" {
			t.Fatalf("%q 没有说明文字", d)
		}
	}
	if DiagNone.Describe() != "" {
		t.Fatalf("DiagNone 不应有说明")
	}
}

// 引擎层：TUN 模式下握手无回应、TCP 能连，错误文本带 diag=UDP_BLOCKED，且错误码仍是原来的 UDP_UNAVAILABLE。
func TestDialDiag_EngineStartFailureCarriesDiag(t *testing.T) {
	origDetect := detectThirdPartyTUN
	defer func() { detectThirdPartyTUN = origDetect }()
	detectThirdPartyTUN = func() (bool, string, error) { return false, "", nil }

	origHook := quicDialHook
	defer SetQUICDialHook(origHook)
	SetQUICDialHook(func(ctx context.Context, pconn net.PacketConn, remoteAddr net.Addr, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error) {
		return nil, &quic.HandshakeTimeoutError{}
	})
	stubTCPProbe(t, true)

	eng := NewEngine()
	eng.SetMode("tun")
	eng.SetListenAddr("127.0.0.1:0")
	eng.activeAddr = "127.0.0.1:443"
	eng.activeToken = "test-token-diag"
	eng.activeSNI = "127.0.0.1"

	err := eng.Start()
	if err == nil {
		t.Fatal("expected Start to fail")
	}
	defer eng.Close()
	if !errors.Is(err, ErrUDPUnavailable) {
		t.Fatalf("应仍带 ErrUDPUnavailable: %v", err)
	}
	if !strings.Contains(err.Error(), "diag=UDP_BLOCKED") {
		t.Fatalf("错误文本应带 diag=UDP_BLOCKED，实际: %v", err)
	}
	eng.lastErrMu.Lock()
	code := eng.lastErrCode
	eng.lastErrMu.Unlock()
	if code != "UDP_UNAVAILABLE" {
		t.Fatalf("lastErrCode = %q，应保持 UDP_UNAVAILABLE", code)
	}
}
