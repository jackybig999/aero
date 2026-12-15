// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// kickServer 接受连接后立即以给定的码与原因关闭；accepted 统计被接受的连接数。
func kickServer(t *testing.T, code quic.ApplicationErrorCode, text string) (addr *net.UDPAddr, accepted *atomic.Int32) {
	t.Helper()
	ln, err := quic.ListenAddr("127.0.0.1:0", dialLeakTestTLS(t), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted = new(atomic.Int32)
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				time.Sleep(50 * time.Millisecond) // 让客户端先完成 Dial
				_ = c.CloseWithError(code, text)
			}()
		}
	}()
	return ln.Addr().(*net.UDPAddr), accepted
}

func kickDial(ctx context.Context, addr *net.UDPAddr) (*Client, error) {
	cfg := DefaultTransportConfig(addr.String(), "localhost")
	cfg.TLSConfig = &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}
	cfg.RemoteUDPAddr = addr
	cfg.PacketConnFactory = func(ctx context.Context, network string) (net.PacketConn, error) {
		return net.ListenPacket("udp4", "127.0.0.1:0")
	}
	return Dial(ctx, cfg)
}

func waitKicked(t *testing.T, want bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if DeviceKicked() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("DeviceKicked() 在 3 秒内没有变为 %v", want)
}

// 端到端：客户端经真实 QUIC 连接收到服务端的 0x103 关闭后，熔断置位，之后的拨号不再发往服务端；
// 手动解除后可以重新拨号。
func TestDeviceKickTripsAndBlocksRedial(t *testing.T) {
	ResetDeviceKick()
	t.Cleanup(ResetDeviceKick)
	addr, accepted := kickServer(t, 0x103, "EDGE_DEVICE_LIMIT: replaced by a newer connection of the same user")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c, err := kickDial(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	waitKicked(t, true)

	before := accepted.Load()
	if _, err := kickDial(ctx, addr); !errors.Is(err, ErrDeviceKicked) {
		t.Fatalf("熔断期间 Dial 应返回 ErrDeviceKicked，实际 %v", err)
	}
	// SessionManager 自拨（DoH、本地代理等）同样被拦，且不会去读活动 edge 配置。
	if _, err := NewSessionManager().GetSession(ctx); !errors.Is(err, ErrDeviceKicked) {
		t.Fatalf("GetSession 应返回 ErrDeviceKicked，实际 %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if got := accepted.Load(); got != before {
		t.Fatalf("熔断期间服务端又收到 %d 条连接", got-before)
	}

	ResetDeviceKick()
	c2, err := kickDial(ctx, addr)
	if err != nil {
		t.Fatalf("解除熔断后应能拨号: %v", err)
	}
	c2.Close()
}

// 0x103 与 H3_STREAM_CREATION_ERROR 同值：原因文本不符时不得触发熔断。
func TestDeviceKickIgnoresSameCodeOtherText(t *testing.T) {
	ResetDeviceKick()
	t.Cleanup(ResetDeviceKick)
	addr, _ := kickServer(t, 0x103, "H3_STREAM_CREATION_ERROR")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := kickDial(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	<-c.Conn().Context().Done()
	time.Sleep(100 * time.Millisecond)
	if DeviceKicked() {
		t.Fatal("原因文本不是 EDGE_DEVICE_LIMIT 时不应熔断")
	}
}

func TestIsDeviceLimitClose(t *testing.T) {
	msg := "EDGE_DEVICE_LIMIT: replaced"
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"远端 0x103 带文本", &quic.ApplicationError{Remote: true, ErrorCode: 0x103, ErrorMessage: msg}, true},
		{"本端关闭", &quic.ApplicationError{Remote: false, ErrorCode: 0x103, ErrorMessage: msg}, false},
		{"码不同", &quic.ApplicationError{Remote: true, ErrorCode: 0x100, ErrorMessage: msg}, false},
		{"文本不同", &quic.ApplicationError{Remote: true, ErrorCode: 0x103, ErrorMessage: "other"}, false},
		{"普通错误", errors.New("x"), false},
		{"nil", nil, false},
	}
	for _, c := range cases {
		if got := isDeviceLimitClose(c.err); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// 竞态回归：断线回调会立刻触发重拨，此时监视协程可能还没处理。checkDeviceKick 必须自己同步判定
// 已关闭的连接（这里不启动监视协程，只登记连接，模拟“协程尚未调度”）。
func TestDeviceKickCheckJudgesClosedConnSynchronously(t *testing.T) {
	ResetDeviceKick()
	t.Cleanup(ResetDeviceKick)
	addr, _ := kickServer(t, 0x103, "EDGE_DEVICE_LIMIT: replaced by a newer connection of the same user")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := kickDial(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// kickDial 已经登记并启动了监视协程：先摘掉登记，等连接关闭且协程跑完（它什么也找不到），
	// 再重新登记——此后只有 checkDeviceKick 自己能判定，确定地走同步路径。
	forgetDeviceKick(c.Conn())
	<-c.Conn().Context().Done()
	time.Sleep(100 * time.Millisecond)
	if DeviceKicked() {
		t.Fatal("前置条件不成立：协程不应已置位")
	}
	kickWatch.Store(c.Conn(), struct{}{})
	if err := checkDeviceKick(); !errors.Is(err, ErrDeviceKicked) {
		t.Fatalf("checkDeviceKick 应同步判定出被顶替，实际 %v", err)
	}
}

// 排空中的旧会话被服务端淘汰（本设备自己换了新连接）不算被别的设备顶替。
func TestDeviceKickIgnoresDrainingSession(t *testing.T) {
	ResetDeviceKick()
	t.Cleanup(ResetDeviceKick)
	addr, _ := kickServer(t, 0x103, "EDGE_DEVICE_LIMIT: replaced by a newer connection of the same user")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := kickDial(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	(&Session{client: c}).MarkDraining()
	<-c.Conn().Context().Done()
	time.Sleep(100 * time.Millisecond)
	if err := checkDeviceKick(); err != nil || DeviceKicked() {
		t.Fatalf("排空中的会话被淘汰不应熔断：err=%v kicked=%v", err, DeviceKicked())
	}
}

// 用户手动启动（RequestStart）解除熔断。
func TestDeviceKickRequestStartClearsIt(t *testing.T) {
	t.Cleanup(ResetDeviceKick)
	deviceKicked.Store(true)
	if NewEngine().RequestStart() == 0 {
		t.Fatal("RequestStart 返回 0")
	}
	if DeviceKicked() {
		t.Fatal("RequestStart 之后熔断应被解除")
	}
}

// 重连循环遇到熔断：停止拨号、写入 EDGE_DEVICE_LIMIT 错误码；熔断解除后恢复重连。
func TestEngineReconnectPausesWhileDeviceKicked(t *testing.T) {
	t.Cleanup(ResetDeviceKick)
	h := startReconnectHarness(t, "10.88.0.2/32")
	defer h.eng.Stop()
	var attempts atomic.Int32
	dialIPFn = func(ctx context.Context, m *SessionManager) (IPPacketConn, string, error) {
		attempts.Add(1)
		if err := checkDeviceKick(); err != nil {
			return nil, "", err
		}
		return newMockIPPacketConn(), "10.88.0.2/32", nil
	}

	deviceKicked.Store(true)
	h.conn(0).Close()
	time.Sleep(400 * time.Millisecond) // 退避只有 10ms：若循环不暂停，这里会拨号几十次
	if got := attempts.Load(); got != 1 {
		t.Fatalf("熔断期间拨号 %d 次，应只有 1 次（之后暂停）", got)
	}
	h.eng.lastErrMu.RLock()
	code := h.eng.lastErrCode
	h.eng.lastErrMu.RUnlock()
	if code != "EDGE_DEVICE_LIMIT" {
		t.Fatalf("lastErrCode = %q，want EDGE_DEVICE_LIMIT", code)
	}
	if st := h.eng.GetState(); st.Connected || st.ErrorCode != "EDGE_DEVICE_LIMIT" {
		t.Fatalf("熔断期间应报告未连接并带错误码：connected=%v code=%q", st.Connected, st.ErrorCode)
	}

	ResetDeviceKick()
	deadline := time.Now().Add(3 * time.Second)
	for attempts.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("熔断解除后重连没有恢复")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// 重连成功后残留的“被顶替”错误应被清掉，界面不再显示旧错误
	deadline = time.Now().Add(3 * time.Second)
	for {
		st := h.eng.GetState()
		if st.Connected && st.ErrorCode == "" && st.LastError == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("重连成功后状态未恢复：connected=%v code=%q err=%q", st.Connected, st.ErrorCode, st.LastError)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// clearDeviceKickedError 只清“被顶替”的错误，其他错误码保持不动。
func TestClearDeviceKickedErrorKeepsOtherCodes(t *testing.T) {
	e := NewEngine()
	e.lastErrMu.Lock()
	e.lastErr, e.lastErrCode = "quota used up", "EDGE_QUOTA_EXCEEDED"
	e.lastErrMu.Unlock()
	e.clearDeviceKickedError()
	st := e.GetState()
	if st.ErrorCode != "EDGE_QUOTA_EXCEEDED" || st.LastError == "" {
		t.Fatalf("其他错误被误清：code=%q err=%q", st.ErrorCode, st.LastError)
	}
}

// RequestStart 解除熔断时同时清掉“被顶替”错误；/connect 在 running 态下 StartWith 直接返回 nil。
func TestRequestStartClearsKickedErrorAndStartWithRunning(t *testing.T) {
	t.Cleanup(ResetDeviceKick)
	e := NewEngine()
	e.state.Store(stateRunning)
	deviceKicked.Store(true)
	e.setDeviceKickedError()
	if st := e.GetState(); st.Connected {
		t.Fatal("熔断期间应报告未连接")
	}
	ticket := e.RequestStart()
	if DeviceKicked() {
		t.Fatal("RequestStart 应解除熔断")
	}
	if st := e.GetState(); st.ErrorCode != "" || st.LastError != "" || !st.Connected {
		t.Fatalf("解除后状态不对：connected=%v code=%q err=%q", st.Connected, st.ErrorCode, st.LastError)
	}
	if err := e.StartWith(ticket); err != nil {
		t.Fatalf("running 态 StartWith 应返回 nil，实际 %v", err)
	}
}

// 熔断发生时通知界面（托盘刷新）；取消登记后不再回调。
func TestDeviceKickNotifiesUI(t *testing.T) {
	t.Cleanup(ResetDeviceKick)
	e := NewEngine()
	var called atomic.Int32
	e.SetOnDeviceKicked(func() { called.Add(1) })
	e.setDeviceKickedError()
	if called.Load() != 1 {
		t.Fatalf("回调次数 %d，期望 1", called.Load())
	}
	e.SetOnDeviceKicked(nil)
	e.setDeviceKickedError()
	if called.Load() != 1 {
		t.Fatal("取消登记后不应再回调")
	}
}

// 启动失败的错误码映射：被顶替优先于 UDP 不可用（TUN 模式拨号失败会被包成 UDP_UNAVAILABLE，但被顶替不是网络问题）。
func TestClassifyStartError(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{fmt.Errorf("connect failed: %w", ErrDeviceKicked), "EDGE_DEVICE_LIMIT"},
		{fmt.Errorf("%w: connect to x failed", ErrUDPUnavailable), "UDP_UNAVAILABLE"},
		{fmt.Errorf("%w: %w", ErrUDPUnavailable, ErrDeviceKicked), "EDGE_DEVICE_LIMIT"}, // 同时匹配时被顶替优先
		{errors.New("something UDP_UNAVAILABLE happened"), "UDP_UNAVAILABLE"},
		{&ErrConflictingTUN{VPNName: "foo"}, "CONFLICT_TUN"},
		{errors.New("boom"), "CONNECT_ERROR"},
	}
	for _, c := range cases {
		if got, _ := classifyStartError(c.err); got != c.want {
			t.Errorf("%v → %q，期望 %q", c.err, got, c.want)
		}
	}
	if _, vpn := classifyStartError(&ErrConflictingTUN{VPNName: "foo"}); vpn != "foo" {
		t.Errorf("冲突 VPN 名 = %q", vpn)
	}
}

// 引擎层：TUN 模式下启动过程中被同账号较新设备顶替（熔断）：不能被归类成 UDP_UNAVAILABLE，
// 不做网络诊断（探测 TCP），错误码是 EDGE_DEVICE_LIMIT，错误里带 ErrDeviceKicked。
func TestEngineStartInTUNWhileKickedIsNotUDPUnavailable(t *testing.T) {
	t.Cleanup(ResetDeviceKick)
	origDetect := detectThirdPartyTUN
	defer func() { detectThirdPartyTUN = origDetect }()
	detectThirdPartyTUN = func() (bool, string, error) { return false, "", nil }
	probes := stubTCPProbe(t, true)

	eng := NewEngine()
	eng.SetMode("tun")
	eng.SetListenAddr("127.0.0.1:0")
	eng.activeAddr = "127.0.0.1:443"
	eng.activeToken = "test-token-kick"
	eng.activeSNI = "127.0.0.1"

	ticket := eng.RequestStart() // 用户点“连接”（会解除熔断）……
	deviceKicked.Store(true)     // ……启动过程中被同账号较新设备顶替
	err := eng.StartWith(ticket)
	defer eng.Close()
	if err == nil {
		t.Fatal("启动过程中被顶替，StartWith 应失败")
	}
	if !errors.Is(err, ErrDeviceKicked) {
		t.Fatalf("错误应带 ErrDeviceKicked：%v", err)
	}
	if errors.Is(err, ErrUDPUnavailable) || strings.Contains(err.Error(), "diag=") {
		t.Fatalf("被顶替不是网络问题，不应归类为 UDP 不可用或带网络诊断：%v", err)
	}
	if *probes != 0 {
		t.Fatalf("被顶替时不应做 TCP 网络探测，探测了 %d 次", *probes)
	}
	eng.lastErrMu.RLock()
	code := eng.lastErrCode
	eng.lastErrMu.RUnlock()
	if code != "EDGE_DEVICE_LIMIT" {
		t.Fatalf("lastErrCode = %q，want EDGE_DEVICE_LIMIT", code)
	}
}
