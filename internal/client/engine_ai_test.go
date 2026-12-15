// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

type aiHarness struct {
	eng     *Engine
	dev     *mockTunDevWithCapture
	mu      sync.Mutex
	dConns  []*fakeConn
	aiConns []*fakeConn
	aiDials atomic.Int32
	aiErr   atomic.Pointer[error] // 非空时 dialAIFn 返回该错误
	aiAddr  netip.Addr
	// aiHook 非空时替代默认的 ai 拨号行为。后台重拨协程在并发读 dialAIFn：测试不能改写这个全局变量，只能换钩子。
	aiHook atomic.Pointer[func(context.Context) (IPPacketConn, netip.Addr, error)]
	// dSess[i] 是第 i 次 default 拨号所在的 Session；aiSess 按顺序记录每次 ai 拨号收到的 Session。
	dSess  []*Session
	aiSess []*Session
	// aiIdx 按顺序记录每次 ai 拨号的槽位；slotErr 非空时按槽位决定拨号结果（返回 nil 表示成功）；
	// perSlot[i] 是槽位 i 最近一次成功拨号得到的连接。
	aiIdx   []int
	slotErr atomic.Pointer[func(idx int) error]
	perSlot map[int]*fakeConn
}

// dialsOf 返回槽位 idx 被拨号的次数。
func (h *aiHarness) dialsOf(idx int) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, i := range h.aiIdx {
		if i == idx {
			n++
		}
	}
	return n
}

func (h *aiHarness) slotConn(idx int) *fakeConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.perSlot[idx]
}

func (h *aiHarness) setSlotErr(f func(idx int) error) { h.slotErr.Store(&f) }

func (h *aiHarness) lastAI() *fakeConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.aiConns) == 0 {
		return nil
	}
	return h.aiConns[len(h.aiConns)-1]
}

func (h *aiHarness) lastD() *fakeConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dConns[len(h.dConns)-1]
}

func (h *aiHarness) setAIErr(err error) {
	if err == nil {
		h.aiErr.Store(nil)
		return
	}
	h.aiErr.Store(&err)
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (h *aiHarness) waitState(t *testing.T, want string) {
	t.Helper()
	waitUntil(t, "AI channel state "+want, func() bool { s, _ := h.eng.AIChannel(); return s == want })
}

// startAIHarness 用假会话驱动真实的 Engine.Start。transports 是节点在订阅里声明的传输方式。
func startAIHarness(t *testing.T, transports []string, enabled bool) *aiHarness {
	t.Helper()
	return startAIHarnessErr(t, transports, enabled, nil)
}

// startAIHarnessErr 让 ai 会话的拨号在启动时就返回 aiErr（nil 表示成功）。
func startAIHarnessErr(t *testing.T, transports []string, enabled bool, aiErr error) *aiHarness {
	t.Helper()
	return startAIHarnessSlots(t, transports, enabled, aiErr, 0, nil)
}

// startAIHarnessSlots 同 startAIHarnessErr，并让节点在订阅里声明 r_sessions=nodeR（0 表示不声明）；
// slotErr 非空时在启动前就装好按槽位的拨号结果。客户端上限由调用方用 t.Setenv(rSessionsEnv, …) 设置。
func startAIHarnessSlots(t *testing.T, transports []string, enabled bool, aiErr error, nodeR int, slotErr func(idx int) error) *aiHarness {
	t.Helper()
	h := &aiHarness{aiAddr: natAI, dev: newMockTunDevWithCapture(), perSlot: map[int]*fakeConn{}}
	if os.Getenv(rAutoEnv) == "" {
		t.Setenv(rAutoEnv, "0") // 缺省关闭自动增减：旧用例按“开满上限”断言；自动增减的用例自己先设 AERO_R_AUTO=1
	}
	if slotErr != nil {
		h.setSlotErr(slotErr)
	}
	h.setAIErr(aiErr)
	eng := NewEngine()
	eng.SetMode("tun")
	eng.ai.enabled.Store(enabled)
	if err := eng.Apply(&Applied{
		Servers: []ServerConfig{{Name: "N1", Address: "198.51.100.1:443", Token: "tok", SNI: "n1.example.com", Transports: transports, RSessions: nodeR}},
		Tokens:  map[string]string{"198.51.100.1:443": "tok"},
		SNIs:    map[string]string{"198.51.100.1:443": "n1.example.com"},
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	useFakeTunHost(t, h.dev)
	origDial, origAI, origMin, origMax, origBack := dialIPFn, dialAIFn, aiRedialMin, aiRedialMax, reconnectMinBackoff
	t.Cleanup(func() {
		dialIPFn, dialAIFn, aiRedialMin, aiRedialMax, reconnectMinBackoff = origDial, origAI, origMin, origMax, origBack
		SetQUICDialHook(nil)
	})
	aiRedialMin, aiRedialMax, reconnectMinBackoff = 10*time.Millisecond, 40*time.Millisecond, 10*time.Millisecond
	SetQUICDialHook(func(context.Context, net.PacketConn, net.Addr, *tls.Config, *quic.Config) (*quic.Conn, error) {
		return nil, nil
	})
	dialIPFn = func(ctx context.Context, m *SessionManager) (IPPacketConn, string, error) {
		c := newFakeConn()
		h.mu.Lock()
		h.dConns = append(h.dConns, c)
		// 与真实的 SessionManager.DialIP 一致：每次 default 拨号都登记承载它的 Session。
		sess := &Session{addr: "198.51.100.1:443"}
		h.dSess = append(h.dSess, sess)
		h.mu.Unlock()
		m.mu.Lock()
		m.ipSession = sess
		m.mu.Unlock()
		return c, "10.88.0.2/32", nil
	}
	dialAIFn = func(ctx context.Context, sess *Session, idx int) (IPPacketConn, netip.Addr, error) {
		h.aiDials.Add(1)
		h.mu.Lock()
		h.aiSess = append(h.aiSess, sess)
		h.aiIdx = append(h.aiIdx, idx)
		h.mu.Unlock()
		if f := h.slotErr.Load(); f != nil {
			if err := (*f)(idx); err != nil {
				return nil, netip.Addr{}, err
			}
			c := newFakeConn()
			h.mu.Lock()
			h.aiConns = append(h.aiConns, c)
			h.perSlot[idx] = c
			h.mu.Unlock()
			return c, netip.AddrFrom4([4]byte{10, 88, 128, byte(10 + idx)}), nil
		}
		if hk := h.aiHook.Load(); hk != nil {
			return (*hk)(ctx)
		}
		if e := h.aiErr.Load(); e != nil {
			return nil, netip.Addr{}, *e
		}
		c := newFakeConn()
		h.mu.Lock()
		h.aiConns = append(h.aiConns, c)
		h.mu.Unlock()
		return c, h.aiAddr, nil
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	h.eng = eng
	t.Cleanup(func() { _ = eng.Stop() })
	return h
}

var bothTransports = []string{"datagram", "capsule"}

func TestAIChannelUpWhenNodeSupportsCapsule(t *testing.T) {
	h := startAIHarness(t, bothTransports, true)
	h.waitState(t, AIChannelUp)
	if _, ok := h.eng.stackEngine.currentConn().(*ipMux); !ok {
		t.Fatalf("data pump uses %T, want the multiplexer", h.eng.stackEngine.currentConn())
	}
	st := h.eng.GetState()
	if st.AIChannel != AIChannelUp || !st.AIChannelEnabled || st.AIChannelReason != "" {
		t.Fatalf("state: %+v", st)
	}

	// 完整数据路径：AI 域名解析后，从 TUN 注入对该地址的新连接，只会出现在 ai 会话上，源地址已改写；
	// UDP 走 default。
	h.eng.aiCls.ai.Add(aiHost, time.Hour)
	h.dev.readCh <- tcpWithFlags(natTunAddrForHarness, aiHost, 50100, 443, fSYN, 0)
	got := h.lastAI().recv(t)
	if netip.AddrFrom4([4]byte(got[12:16])) != natAI || !refL4Valid(t, got) || !refIPHeaderValid(got) {
		t.Fatalf("ai session got a bad packet: src=%v", got[12:16])
	}
	h.dev.readCh <- udpPacket(natTunAddrForHarness, aiHost)
	if u := h.lastD().recv(t); u[9] != 17 {
		t.Fatalf("default session got proto %d", u[9])
	}
	// 下行：ai 会话的包回到 TUN，目的地址改回 TUN 地址。
	h.lastAI().in <- tcpWithFlags(aiHost, natAI, 443, 50100, fSYN|fACK, 0)
	select {
	case p := <-h.dev.writeCh:
		if netip.AddrFrom4([4]byte(p[16:20])) != natTunAddrForHarness || !refL4Valid(t, p) {
			t.Fatalf("TUN received dst=%v", p[16:20])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no packet written to the TUN")
	}
}

var natTunAddrForHarness = netip.MustParseAddr("10.88.0.2")

func TestAIChannelUnsupportedNodeKeepsPlainPath(t *testing.T) {
	for _, tr := range [][]string{nil, {"datagram"}} {
		h := startAIHarness(t, tr, true)
		h.waitState(t, AIChannelUnsupported)
		if _, ok := h.eng.stackEngine.currentConn().(*ipMux); ok {
			t.Fatalf("transports %v: multiplexer created for a node without capsule", tr)
		}
		if h.aiDials.Load() != 0 {
			t.Fatalf("transports %v: ai session dialed on a node without capsule", tr)
		}
		_ = h.eng.Stop()
	}
}

func TestAIChannelDisabledAndLiveToggle(t *testing.T) {
	h := startAIHarness(t, bothTransports, false)
	h.waitState(t, AIChannelOff)
	if h.aiDials.Load() != 0 {
		t.Fatal("ai session dialed while the channel is off")
	}
	// 关闭时 AI 地址的 TCP 走 default（不 fail-closed，这是用户的选择）。
	h.eng.aiCls.ai.Add(aiHost, time.Hour)
	h.dev.readCh <- tcpWithFlags(natTunAddrForHarness, aiHost, 50101, 443, fSYN, 0)
	if p := h.lastD().recv(t); netip.AddrFrom4([4]byte(p[12:16])) != natTunAddrForHarness {
		t.Fatal("source rewritten while the channel is off")
	}

	h.eng.SetAIChannel(true) // 运行中打开
	h.waitState(t, AIChannelUp)
	h.dev.readCh <- tcpWithFlags(natTunAddrForHarness, aiHost, 50102, 443, fSYN, 0)
	h.lastAI().recv(t)

	ai := h.lastAI()
	h.eng.SetAIChannel(false) // 运行中关闭：断开 ai 会话，回到 default
	h.waitState(t, AIChannelOff)
	waitUntil(t, "ai session closed", func() bool { return ai.closeCalls.Load() > 0 })
	h.dev.readCh <- tcpWithFlags(natTunAddrForHarness, aiHost, 50103, 443, fSYN, 0)
	h.lastD().recv(t)
	if st := h.eng.GetState(); st.AIChannelEnabled {
		t.Fatal("state still reports the channel as enabled")
	}
}

// 类别被拒绝：状态 unavailable，原因码明确，不重试；该类别的新连接得到 ICMP 不可达，不会走 default。
func TestAIChannelClassRejectedIsPermanentAndFailClosed(t *testing.T) {
	h := startAIHarnessErr(t, bothTransports, true,
		&EdgeRejectError{Op: "connect-ip", Status: 403, Code: "class_not_allowed", Details: "EDGE_CLASS_NOT_ALLOWED"})
	h.waitState(t, AIChannelUnavailable)
	if _, reason := h.eng.AIChannel(); reason != "EDGE_CLASS_NOT_ALLOWED" {
		t.Fatalf("reason = %q", reason)
	}
	before := h.aiDials.Load()
	time.Sleep(150 * time.Millisecond) // 重拨间隔只有 10ms：永久性错误不能被重试
	if h.aiDials.Load() != before {
		t.Fatalf("a rejected class was retried (%d -> %d)", before, h.aiDials.Load())
	}
	h.eng.aiCls.ai.Add(aiHost, time.Hour)
	h.dev.readCh <- tcpWithFlags(natTunAddrForHarness, aiHost, 50104, 443, fSYN, 0)
	select {
	case p := <-h.dev.writeCh: // ICMP 不可达写回 TUN
		if p[9] != 1 || p[20] != 3 {
			t.Fatalf("TUN got proto %d type %d, want ICMP unreachable", p[9], p[20])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no ICMP unreachable for a new AI connection")
	}
	h.lastD().expectNothing(t)
}

// 暂时性错误（节点连接数满）：退避重试直到成功。
func TestAIChannelTransientFailureRetries(t *testing.T) {
	h := startAIHarnessErr(t, bothTransports, true,
		&EdgeRejectError{Op: "connect-ip", Status: 503, Code: "connection_limit_exceeded"})
	h.waitState(t, AIChannelUnavailable)
	waitUntil(t, "retries", func() bool { return h.aiDials.Load() >= 4 })
	h.setAIErr(nil)
	h.waitState(t, AIChannelUp)
}

// ai 会话中途失败：只降级并重拨；default 与泵不受影响。
func TestAIChannelLinkLossRedialsWithoutTouchingDefault(t *testing.T) {
	h := startAIHarness(t, bothTransports, true)
	h.waitState(t, AIChannelUp)
	d := h.lastD()
	first := h.lastAI()
	first.readErr <- context.DeadlineExceeded // ai 会话读失败
	waitUntil(t, "second ai session", func() bool { return h.lastAI() != first })
	h.waitState(t, AIChannelUp)
	if d.closeCalls.Load() != 0 {
		t.Fatal("default session was closed because of an ai failure")
	}
	h.eng.aiCls.ai.Add(aiHost, time.Hour)
	h.dev.readCh <- tcpWithFlags(natTunAddrForHarness, aiHost, 50105, 443, fSYN, 0)
	h.lastAI().recv(t)
	h.mu.Lock()
	n := len(h.dConns)
	h.mu.Unlock()
	if n != 1 {
		t.Fatalf("the tunnel was re-dialed %d times because of an ai failure", n)
	}
}

// default 会话断线重连：新隧道同样带 ai 会话，旧复用层连同 ai 会话一起关闭；AI 地址登记跨重连保留。
func TestAIChannelSurvivesTunnelReconnect(t *testing.T) {
	h := startAIHarness(t, bothTransports, true)
	h.waitState(t, AIChannelUp)
	h.eng.aiCls.ai.Add(aiHost, time.Hour)
	oldD, oldAI := h.lastD(), h.lastAI()
	oldD.readErr <- net.ErrClosed // default 会话断开
	waitUntil(t, "new default session", func() bool { return h.lastD() != oldD })
	waitUntil(t, "new ai session", func() bool { return h.lastAI() != oldAI })
	h.waitState(t, AIChannelUp)
	waitUntil(t, "old ai session closed", func() bool { return oldAI.closeCalls.Load() > 0 })
	if !h.eng.aiCls.ai.Contains(aiHost) {
		t.Fatal("learned AI addresses were lost on reconnect")
	}
	// 旧数据泵里还卡在 dev.Read 的协程会吃掉重连后的第一个包（已有行为，TCP 会重传）：像 TCP 一样重试。
	ai := h.lastAI()
	waitUntil(t, "a retransmitted SYN to reach the new ai session", func() bool {
		select {
		case h.dev.readCh <- tcpWithFlags(natTunAddrForHarness, aiHost, 50106, 443, fSYN, 0):
		default:
		}
		select {
		case p := <-ai.out:
			return netip.AddrFrom4([4]byte(p[12:16])) == natAI
		case <-time.After(50 * time.Millisecond):
			return false
		}
	})
}

func TestAIChannelStopResetsState(t *testing.T) {
	h := startAIHarness(t, bothTransports, true)
	h.waitState(t, AIChannelUp)
	ai := h.lastAI()
	if err := h.eng.Stop(); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "ai session closed on stop", func() bool { return ai.closeCalls.Load() > 0 })
	if s, r := h.eng.AIChannel(); s != "" || r != "" {
		t.Fatalf("state after Stop: %q %q", s, r)
	}
	if !h.eng.AIChannelEnabled() {
		t.Fatal("Stop must keep the user's switch")
	}
}

// DNS 处理器登记的 AI 地址进入引擎的分类器（端到端接线）。
func TestEngineDNSFeedsAIClassifier(t *testing.T) {
	eng := NewEngine()
	eng.dnsHandler.SetDoHResolver(func(ctx context.Context, req []byte) ([]byte, error) {
		qname, _ := extractDNSQuestionAndType(req)
		return buildAResponse(req, qname, net.ParseIP("104.18.7.192").To4()), nil
	})
	if eng.aiCls.ai.Contains(aiHost) {
		t.Fatal("setup")
	}
	eng.dnsHandler.HandleQuery(buildDNSQuery("api.openai.com", dnsTypeA), net.ParseIP("10.88.0.2"), 5000)
	if !eng.aiCls.ai.Contains(aiHost) {
		t.Fatal("AI answer did not reach the engine classifier")
	}
}

// ---- 审核发现的竞态与时序 ----

// 重拨成功后新链路立刻失败：不能丢掉这次失败（单飞窗口），最终必须有一条存活的链路且状态一致。
func TestAIChannelRedialDoesNotLoseAFailureRightAfterAttach(t *testing.T) {
	h := startAIHarnessErr(t, bothTransports, true, &EdgeRejectError{Op: "connect-ip", Status: 503, Code: "connection_limit_exceeded"})
	h.waitState(t, AIChannelUnavailable)
	// 之后的前 8 条 ai 会话一建立就读失败，随后才稳定：每次失败都必须触发新的重拨。
	var made, inflight, maxInflight atomic.Int32
	hook := func(ctx context.Context) (IPPacketConn, netip.Addr, error) {
		n := inflight.Add(1)
		defer inflight.Add(-1)
		for {
			cur := maxInflight.Load()
			if n <= cur || maxInflight.CompareAndSwap(cur, n) {
				break
			}
		}
		time.Sleep(3 * time.Millisecond) // 让并发的拨号有机会重叠
		c := newFakeConn()
		if made.Add(1) <= 8 {
			c.readErr <- net.ErrClosed
		}
		h.mu.Lock()
		h.aiConns = append(h.aiConns, c)
		h.mu.Unlock()
		return c, natAI, nil
	}
	h.aiHook.Store(&hook)
	h.waitState(t, AIChannelUp)
	waitUntil(t, "a stable ai link", func() bool {
		h.eng.ai.mu.Lock()
		m := h.eng.ai.mux
		h.eng.ai.mu.Unlock()
		s, _ := h.eng.AIChannel()
		return m != nil && m.AIAvailable() && s == AIChannelUp && made.Load() > 8
	})
	if got := maxInflight.Load(); got != 1 {
		t.Fatalf("up to %d concurrent ai dials for one multiplexer, want exactly 1 at a time", got)
	}
	// 稳定之后状态与链路保持一致，不会漂移。
	time.Sleep(100 * time.Millisecond)
	h.eng.ai.mu.Lock()
	m := h.eng.ai.mux
	h.eng.ai.mu.Unlock()
	if s, _ := h.eng.AIChannel(); s != AIChannelUp || !m.AIAvailable() {
		t.Fatalf("inconsistent: state=%s available=%v", s, m.AIAvailable())
	}
}

// Stop 之后，仍在运行的重拨协程不能再改状态或重拨。
func TestAIChannelStopSilencesRedial(t *testing.T) {
	h := startAIHarnessErr(t, bothTransports, true, &EdgeRejectError{Op: "connect-ip", Status: 503, Code: "connection_limit_exceeded"})
	h.waitState(t, AIChannelUnavailable)
	if err := h.eng.Stop(); err != nil {
		t.Fatal(err)
	}
	dials := h.aiDials.Load()
	for i := 0; i < 20; i++ {
		if s, r := h.eng.AIChannel(); s != "" || r != "" {
			t.Fatalf("state written after Stop: %q %q", s, r)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := h.aiDials.Load(); got > dials+1 { // 正在进行的那一次可以完成，之后不得再拨
		t.Fatalf("ai redial kept running after Stop (%d -> %d)", dials, got)
	}
}

// 拨号期间用户关闭了通道：拨号完成后链路必须被断开，状态为 off。
func TestAIChannelDisabledDuringDialEndsDetached(t *testing.T) {
	gate := make(chan struct{})
	h := startAIHarnessErr(t, bothTransports, true, &EdgeRejectError{Op: "connect-ip", Status: 503, Code: "connection_limit_exceeded"})
	h.waitState(t, AIChannelUnavailable)
	entered := make(chan struct{})
	var once sync.Once
	hook := func(ctx context.Context) (IPPacketConn, netip.Addr, error) {
		once.Do(func() { close(entered) })
		<-gate // 卡在拨号中
		c := newFakeConn()
		h.mu.Lock()
		h.aiConns = append(h.aiConns, c)
		h.mu.Unlock()
		return c, natAI, nil
	}
	h.aiHook.Store(&hook)
	select {
	case <-entered: // 确认拨号已经开始，再关开关
	case <-time.After(5 * time.Second):
		t.Fatal("the redial never reached the dial function")
	}
	h.eng.SetAIChannel(false)
	close(gate)
	h.waitState(t, AIChannelOff)
	waitUntil(t, "no ai link", func() bool {
		h.eng.ai.mu.Lock()
		m := h.eng.ai.mux
		h.eng.ai.mu.Unlock()
		return m != nil && !m.AIAvailable()
	})
	time.Sleep(50 * time.Millisecond)
	if s, _ := h.eng.AIChannel(); s != AIChannelOff {
		t.Fatalf("state drifted to %s", s)
	}
}

// retire 只撤销当前复用层；旧复用层的撤销不能影响新隧道。
func TestAIChannelRetireOnlyAffectsCurrentMux(t *testing.T) {
	var a aiChannel
	oldM := &ipMux{}
	newM := &ipMux{}
	a.mux = oldM
	a.mux = newM // 新隧道发布了自己的复用层
	a.state = AIChannelUp
	a.retire(oldM) // 旧隧道的中止路径迟到
	if a.mux != newM || a.state != AIChannelUp {
		t.Fatal("retiring a stale mux disturbed the current one")
	}
	if a.setFor(oldM, AIChannelUnavailable, "X") || a.state != AIChannelUp {
		t.Fatal("a stale mux wrote the state")
	}
	a.retire(newM)
	if a.mux != nil || a.state != "" {
		t.Fatal("retire did not clear the current mux")
	}
}

func (a *aiChannel) redialingCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.redialing)
}

// ---- aiChannel 单元：令牌、发布、状态写入的前置条件 ----

func TestAIChannelRedialTokenDoesNotRemoveALaterRegistration(t *testing.T) {
	var a aiChannel
	m := &ipMux{}
	a.mux = m
	first := a.register(m, 0)
	if first == nil || a.register(m, 0) != nil {
		t.Fatal("a second goroutine was registered for the same mux")
	}
	a.release(m, 0, first) // 第一个协程放开单飞
	second := a.register(m, 0)
	if second == nil {
		t.Fatal("registration after release failed")
	}
	a.release(m, 0, first) // 第一个协程的 defer 迟到：不能删掉第二个的登记
	if a.register(m, 0) != nil {
		t.Fatal("a stale release removed a later registration: two goroutines could dial for one mux")
	}
	a.release(m, 0, second)
	if a.register(m, 0) == nil {
		t.Fatal("registration not released by its owner")
	}
	if (&aiChannel{}).register(m, 0) != nil {
		t.Fatal("registered a mux that is not current")
	}
}

func TestAIChannelPublishRespectsCancellation(t *testing.T) {
	var a aiChannel
	mNew, mOld := &ipMux{}, &ipMux{}
	if !a.publish(context.Background(), mNew) || a.mux != mNew {
		t.Fatal("publish with a live context failed")
	}
	// 旧重连协程在 Stop、Start 之后才发布：它的 ctx 已取消，不能覆盖新隧道的复用层。
	dead, cancel := context.WithCancel(context.Background())
	cancel()
	if a.publish(dead, mOld) || a.mux != mNew {
		t.Fatal("a cancelled tunnel setup overwrote the current multiplexer")
	}
	if a.publish(dead, nil) || a.mux != mNew {
		t.Fatal("a cancelled tunnel setup cleared the current multiplexer")
	}
}

func TestAIChannelStateWritesNeedTheirPreconditions(t *testing.T) {
	var a aiChannel
	m := &ipMux{}
	a.mux = m
	// 用户已关闭：拨号失败记为 off，而不是 unavailable。
	a.setUnavailable(m, "EDGE_X", false)
	if a.state != AIChannelOff || a.reason != "" {
		t.Fatalf("disabled + failure: %q %q", a.state, a.reason)
	}
	a.setUnavailable(m, "EDGE_X", true)
	if a.state != AIChannelUnavailable || a.reason != "EDGE_X" {
		t.Fatalf("enabled + failure: %q %q", a.state, a.reason)
	}
	// 链路不存在时不写 up（接入后立刻失败的情形）。
	if a.setUp(m) || a.state != AIChannelUnavailable {
		t.Fatal("up was written without a live ai link")
	}
	if a.setUnavailable(&ipMux{}, "Y", true) {
		t.Fatal("a stale mux wrote the state")
	}
}

// ai 会话必须建在承载同一代 default 会话的 Session 上：重连后新复用层用新 Session，
// 旧复用层的重拨协程不会读到新连接的 Session。
func TestAIChannelDialsOnTheSessionCarryingDefault(t *testing.T) {
	h := startAIHarness(t, bothTransports, true)
	h.waitState(t, AIChannelUp)
	h.mu.Lock()
	if len(h.dSess) != 1 || len(h.aiSess) != 1 || h.aiSess[0] != h.dSess[0] {
		h.mu.Unlock()
		t.Fatalf("首次 ai 拨号应使用 default 所在的 Session: d=%d ai=%d", len(h.dSess), len(h.aiSess))
	}
	first := h.dSess[0]
	h.mu.Unlock()

	oldD, oldAI := h.lastD(), h.lastAI()
	oldD.readErr <- net.ErrClosed
	waitUntil(t, "new default session", func() bool { return h.lastD() != oldD })
	waitUntil(t, "new ai session", func() bool { return h.lastAI() != oldAI })
	h.waitState(t, AIChannelUp)

	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.dSess) < 2 {
		t.Fatalf("重连后应有第二个 default Session: %d", len(h.dSess))
	}
	last := h.dSess[len(h.dSess)-1]
	got := h.aiSess[len(h.aiSess)-1]
	if got != last || got == first {
		t.Fatalf("重连后的 ai 拨号应使用新的 default Session（got=%p last=%p first=%p）", got, last, first)
	}
}

// 重连窗口：管理器里的登记已被新 default 会话改成新 Session，旧复用层的重拨协程还在跑时，
// 它必须仍然用自己绑定的 Session（复用层创建时承载 default 会话的那个），不能读到新连接的 Session。
func TestAIChannelRedialUsesTheSessionBoundToItsMux(t *testing.T) {
	h := startAIHarness(t, bothTransports, true)
	h.waitState(t, AIChannelUp)
	h.mu.Lock()
	bound := h.dSess[0]
	h.mu.Unlock()

	other := &Session{addr: "203.0.113.9:443"}
	h.eng.sessionMgr.mu.Lock()
	h.eng.sessionMgr.ipSession = other // 模拟新的 default 会话刚登记
	h.eng.sessionMgr.mu.Unlock()

	first := h.lastAI()
	first.readErr <- context.DeadlineExceeded // 旧复用层的 ai 会话断开 → 重拨
	waitUntil(t, "second ai session", func() bool { return h.lastAI() != first })

	h.mu.Lock()
	defer h.mu.Unlock()
	for i, s := range h.aiSess {
		if s != bound {
			t.Fatalf("第 %d 次 ai 拨号用了别的 Session（应一直是复用层绑定的那个）", i)
		}
	}
}

func (e *StackEngine) currentConn() IPPacketConn {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.conn
}

// ---- ADR-0023 S2b：多槽位 ----

func TestClientRSessionsEnv(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want int
	}{{"", maxNodeRSessions}, {"4", 4}, {" 4 ", 4}, {"0", 1}, {"-3", 1}, {"99", maxNodeRSessions}, {"abc", 1}, {"2.5", 1}} {
		t.Setenv(rSessionsEnv, tc.env)
		if got := clientRSessions(); got != tc.want {
			t.Errorf("%s=%q: got %d, want %d", rSessionsEnv, tc.env, got, tc.want)
		}
	}
}

func (h *aiHarness) waitSlotsUp(t *testing.T, n int) *ipMux {
	t.Helper()
	var m *ipMux
	waitUntil(t, "all ai slots up", func() bool {
		h.eng.ai.mu.Lock()
		m = h.eng.ai.mux
		h.eng.ai.mu.Unlock()
		if m == nil {
			return false
		}
		for i := 0; i < n; i++ {
			if !m.AILinkUp(i) {
				return false
			}
		}
		return true
	})
	return m
}

// 槽位数 = min(客户端上限, 节点 r_sessions)；客户端上限缺省 16（跟随节点），节点没声明或没改配置时仍是 1 条。
func TestAIChannelSlotCount(t *testing.T) {
	for _, tc := range []struct {
		name  string
		env   string
		nodeR int
		want  int
	}{
		{"default env follows node 4", "", 4, 4},
		{"default env follows node 16", "", 16, 16},
		{"default env node undeclared", "", 0, 1},
		{"client 1 forces one", "1", 4, 1},
		{"client 4 node 4", "4", 4, 4},
		{"client 8 node 2", "8", 2, 2},
		{"client 4 node undeclared", "4", 0, 1},
		{"client 2 node 16", "2", 16, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(rSessionsEnv, tc.env)
			h := startAIHarnessSlots(t, bothTransports, true, nil, tc.nodeR, func(int) error { return nil })
			h.waitState(t, AIChannelUp)
			h.waitSlotsUp(t, tc.want)
			time.Sleep(50 * time.Millisecond) // 多出来的槽位不应再被拨
			for i := 0; i < tc.want; i++ {
				if got := h.dialsOf(i); got != 1 {
					t.Errorf("slot %d dialed %d times, want 1", i, got)
				}
			}
			if got := int(h.aiDials.Load()); got != tc.want {
				t.Errorf("total ai dials %d, want %d (indexes %v)", got, tc.want, h.aiIdx)
			}
		})
	}
}

// 单个槽位的链路失败：只重拨它，其余槽位不动，状态始终是 up。
func TestAIChannelOneSlotLossRedialsOnlyThatSlot(t *testing.T) {
	t.Setenv(rSessionsEnv, "4")
	h := startAIHarnessSlots(t, bothTransports, true, nil, 4, func(int) error { return nil })
	h.waitState(t, AIChannelUp)
	m := h.waitSlotsUp(t, 4)
	old := h.slotConn(2)
	old.readErr <- net.ErrClosed
	waitUntil(t, "slot 2 redialed", func() bool { return h.dialsOf(2) == 2 && m.AILinkUp(2) && h.slotConn(2) != old })
	for _, i := range []int{0, 1, 3} {
		if got := h.dialsOf(i); got != 1 {
			t.Errorf("slot %d was redialed (%d dials)", i, got)
		}
	}
	if s, _ := h.eng.AIChannel(); s != AIChannelUp {
		t.Fatalf("state %q during a single-slot loss, want up", s)
	}
}

// 槽位 k>0 被节点以 unsupported_class_index 拒绝：只丢掉该槽位，不重拨，ai 通道整体保持 up。
func TestAIChannelUnsupportedClassIndexDropsOnlyThatSlot(t *testing.T) {
	t.Setenv(rSessionsEnv, "4")
	rej := &EdgeRejectError{Op: "connect-ip", Status: 400, Code: "unsupported_class_index", Details: "EDGE_UNSUPPORTED_CLASS"}
	h := startAIHarnessSlots(t, bothTransports, true, nil, 4, func(idx int) error {
		if idx == 2 {
			return rej
		}
		return nil
	})
	h.waitState(t, AIChannelUp)
	m := h.waitSlotsUp(t, 2)
	waitUntil(t, "slot 3 up", func() bool { return m.AILinkUp(3) })
	time.Sleep(150 * time.Millisecond) // 退避只有 10~40ms：若被错误地重拨，这里会看到多次拨号
	if got := h.dialsOf(2); got != 1 {
		t.Fatalf("slot 2 dialed %d times after unsupported_class_index, want 1", got)
	}
	if m.AILinkUp(2) {
		t.Fatal("slot 2 should stay empty")
	}
	if s, r := h.eng.AIChannel(); s != AIChannelUp || r != "" {
		t.Fatalf("state %q/%q, want up", s, r)
	}
}

// 槽位 0 起初失败（状态 unavailable）：其余槽位等它成功之后才开始拨；恢复后全部到位。
func TestAIChannelExtraSlotsWaitForSlotZero(t *testing.T) {
	t.Setenv(rSessionsEnv, "3")
	var zeroOK atomic.Bool
	h := startAIHarnessSlots(t, bothTransports, true, nil, 3, func(idx int) error {
		if idx == 0 && !zeroOK.Load() {
			return &EdgeRejectError{Op: "connect-ip", Status: 503, Code: "connection_limit_exceeded"}
		}
		return nil
	})
	h.waitState(t, AIChannelUnavailable)
	time.Sleep(100 * time.Millisecond)
	if h.dialsOf(1) != 0 || h.dialsOf(2) != 0 {
		t.Fatalf("extra slots dialed before slot 0 succeeded: %v", h.aiIdx)
	}
	zeroOK.Store(true)
	h.waitState(t, AIChannelUp)
	h.waitSlotsUp(t, 3)
}

// 全部链路都丢失：状态必须变成 unavailable，之后各槽位各自重拨恢复。
func TestAIChannelAllSlotsLostBecomesUnavailableThenRecovers(t *testing.T) {
	t.Setenv(rSessionsEnv, "3")
	var block atomic.Bool
	h := startAIHarnessSlots(t, bothTransports, true, nil, 3, func(int) error {
		if block.Load() {
			return &EdgeRejectError{Op: "connect-ip", Status: 503, Code: "connection_limit_exceeded"}
		}
		return nil
	})
	h.waitState(t, AIChannelUp)
	m := h.waitSlotsUp(t, 3)
	block.Store(true)
	for i := 0; i < 3; i++ {
		h.slotConn(i).readErr <- net.ErrClosed
	}
	h.waitState(t, AIChannelUnavailable)
	if m.AIAvailable() {
		t.Fatal("links remain after all of them failed")
	}
	block.Store(false)
	h.waitState(t, AIChannelUp)
	h.waitSlotsUp(t, 3)
}

// 用户关闭再打开：先重拨槽位 0，成功后其余槽位随之回来。
func TestAIChannelToggleRestoresAllSlots(t *testing.T) {
	t.Setenv(rSessionsEnv, "3")
	h := startAIHarnessSlots(t, bothTransports, true, nil, 3, func(int) error { return nil })
	h.waitState(t, AIChannelUp)
	m := h.waitSlotsUp(t, 3)
	h.eng.SetAIChannel(false)
	h.waitState(t, AIChannelOff)
	if m.AIAvailable() {
		t.Fatal("links remain after disabling")
	}
	h.eng.SetAIChannel(true)
	h.waitState(t, AIChannelUp)
	h.waitSlotsUp(t, 3)
}

// 重拨登记按槽位区分：同一复用层的不同槽位可以各有一个协程，同一槽位只能有一个；retire 清掉该复用层的全部登记。
func TestAIChannelRedialRegistrationIsPerSlot(t *testing.T) {
	var a aiChannel
	m := &ipMux{}
	a.mux = m
	t0, t1 := a.register(m, 0), a.register(m, 1)
	if t0 == nil || t1 == nil {
		t.Fatal("different slots must register independently")
	}
	if a.register(m, 1) != nil {
		t.Fatal("a slot got two goroutines")
	}
	a.release(m, 0, t1) // 令牌属于槽位 1：不能删掉槽位 0 的登记
	if a.register(m, 0) != nil {
		t.Fatal("a token from another slot removed this slot's registration")
	}
	a.retire(m)
	if a.redialingCount() != 0 {
		t.Fatal("retire left registrations behind")
	}
}

// 只剩部分槽位失败时，状态不能被写成 unavailable；没有任何链路时才写。
func TestAIChannelStateIgnoresPartialSlotFailure(t *testing.T) {
	f := newMuxFixture(t)
	var a aiChannel
	a.mux = f.m
	a.state = AIChannelUp
	if err := f.m.AttachAI(1, newFakeConn(), netip.MustParseAddr("10.88.128.11")); err != nil {
		t.Fatal(err)
	}
	if !a.setUnavailable(f.m, "EDGE_X", true) || a.state != AIChannelUp || a.reason != "" {
		t.Fatalf("a partial failure changed the state: %q %q", a.state, a.reason)
	}
	f.m.DetachAI()
	a.setUnavailable(f.m, "EDGE_X", true)
	if a.state != AIChannelUnavailable || a.reason != "EDGE_X" {
		t.Fatalf("no links left but state is %q %q", a.state, a.reason)
	}
}

// unsupported_class_index 只丢掉该槽位：即使此刻没有任何链路，也不能覆盖槽位 0 留下的真实原因，也不重拨。
func TestAIChannelUnsupportedClassIndexNeverTouchesState(t *testing.T) {
	f := newMuxFixture(t)
	e := NewEngine()
	e.ai.enabled.Store(true)
	e.ai.mux = f.m
	e.ai.state, e.ai.reason = AIChannelUnavailable, "EDGE_HTTP_503"
	rej := &EdgeRejectError{Op: "connect-ip", Status: 400, Code: "unsupported_class_index"}
	e.aiDialFailed(f.m, 3, rej)
	if s, r := e.ai.snapshot(); s != AIChannelUnavailable || r != "EDGE_HTTP_503" {
		t.Fatalf("state overwritten by a slot-local error: %q %q", s, r)
	}
	if e.ai.redialingCount() != 0 {
		t.Fatal("a slot rejected with unsupported_class_index was scheduled for redial")
	}
}

// 订阅未加载、或当前地址不在订阅里时必须是 1 条：客户端上限放大后也不能多开（ADR-0023）。
func TestAISlotCountWithoutNodeDeclaration(t *testing.T) {
	t.Setenv(rSessionsEnv, "")
	e := &Engine{}
	if got := e.aiSlotCount(); got != 1 {
		t.Errorf("no applied subscription: got %d, want 1", got)
	}
	e.appliedSub = &Applied{Servers: []ServerConfig{{Address: "a.example:443", RSessions: 6}}}
	e.activeAddr = "other.example:443"
	if got := e.aiSlotCount(); got != 1 {
		t.Errorf("active node not in subscription: got %d, want 1", got)
	}
	e.activeAddr = "a.example:443"
	if got := e.aiSlotCount(); got != 6 {
		t.Errorf("active node declares 6: got %d, want 6", got)
	}
}
