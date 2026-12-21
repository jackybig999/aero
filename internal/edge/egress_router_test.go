// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSocks 是测试用的 SOCKS5 上游：mode 决定它怎么回应。
//
//	ok         握手与 CONNECT 都成功，随后写 "PROXY"
//	reply:N    握手成功，CONNECT 回拒绝码 N（目标特定的拒绝）
//	deadport   握手成功，但所有 CONNECT 都回 0x01（端口通、上游已断，如 WARP 断开）
//	hangup     接受连接后立刻关闭（不是活的 SOCKS5 服务）
type fakeSocks struct {
	mu       sync.Mutex
	ln       net.Listener
	addr     string
	mode     string
	accepted atomic.Int32
	connects atomic.Int32
	wg       sync.WaitGroup
}

func startFakeSocks(t *testing.T, addr, mode string) *fakeSocks {
	t.Helper()
	f := &fakeSocks{mode: mode}
	f.listen(t, addr)
	t.Cleanup(f.stop)
	return f
}

func (f *fakeSocks) listen(t *testing.T, addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen %s: %v", addr, err)
	}
	f.mu.Lock()
	f.ln, f.addr = ln, ln.Addr().String()
	f.mu.Unlock()
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.accepted.Add(1)
			f.wg.Add(1)
			go func() { defer f.wg.Done(); f.serve(c) }()
		}
	}()
}

func (f *fakeSocks) setMode(m string) { f.mu.Lock(); f.mode = m; f.mu.Unlock() }
func (f *fakeSocks) getMode() string  { f.mu.Lock(); defer f.mu.Unlock(); return f.mode }

// stop 关闭监听（已建立的连接由客户端关闭）。
func (f *fakeSocks) stop() {
	f.mu.Lock()
	ln := f.ln
	f.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (f *fakeSocks) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	mode := f.getMode()
	if mode == "hangup" {
		return
	}
	hello := make([]byte, 3)
	if _, err := io.ReadFull(c, hello); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	var rest int
	switch hdr[3] {
	case 0x01:
		rest = 4 + 2
	case 0x04:
		rest = 16 + 2
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return
		}
		rest = int(l[0]) + 2
	}
	addrBytes := make([]byte, rest)
	if _, err := io.ReadFull(c, addrBytes); err != nil {
		return
	}
	f.connects.Add(1)
	if strings.HasPrefix(mode, "reply:") && hdr[3] == 0x01 && bytes.Equal(addrBytes[:4], []byte{1, 1, 1, 1}) {
		mode = "ok" // 目标特定的拒绝不影响端到端探测目标（1.1.1.1）
	}
	bnd := []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	switch {
	case mode == "ok":
		_, _ = c.Write(bnd)
		_, _ = c.Write([]byte("PROXY"))
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.Copy(io.Discard, c)
	case mode == "deadport":
		bnd[1] = 0x01
		_, _ = c.Write(bnd)
	case strings.HasPrefix(mode, "reply:"):
		var code int
		_, _ = fmt.Sscanf(mode, "reply:%d", &code)
		bnd[1] = byte(code)
		_, _ = c.Write(bnd)
	}
}

func banner(t *testing.T, c net.Conn) string {
	t.Helper()
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 6)
	n, _ := io.ReadFull(c, b[:min(len(b), 5)])
	if n == 5 && string(b[:5]) == "PROXY" {
		return "PROXY"
	}
	rest, _ := io.ReadAll(io.LimitReader(c, 8))
	return string(b[:n]) + string(rest)
}

// fakeDirect 返回一个直连拨号函数：连接上读到 "DIRECT"；同时统计被调用次数与目标。
type fakeDirect struct {
	calls atomic.Int32
}

func (d *fakeDirect) dial(_, _ string, _ time.Duration) (net.Conn, error) {
	d.calls.Add(1)
	a, b := net.Pipe()
	go func() { _, _ = b.Write([]byte("DIRECT")); _ = b.Close() }()
	return a, nil
}

func writeEgressFile(t *testing.T, path, final, socksAddr string) {
	t.Helper()
	host, port, _ := net.SplitHostPort(socksAddr)
	body := fmt.Sprintf(`{"outbounds":[{"type":"direct","tag":"direct"},{"type":"socks","tag":"warp","server":%q,"server_port":%s}],"route":{"final":%q}}`, host, port, final)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

type routerEnv struct {
	r      *egressRouter
	store  *egressStore
	path   string
	direct *fakeDirect
	socks  *fakeSocks
	probes atomic.Int32
}

// newRouterEnv 起一个 fake SOCKS5 上游与路由器；统一目的地址检查用真实的 DialGuard.checkTarget。
func newRouterEnv(t *testing.T, mode, final string) *routerEnv {
	t.Helper()
	e := &routerEnv{direct: &fakeDirect{}}
	e.socks = startFakeSocks(t, "127.0.0.1:0", mode)
	e.path = filepath.Join(t.TempDir(), "egress.json")
	writeEgressFile(t, e.path, final, e.socks.addr)
	e.store = newEgressStore(e.path, func() (string, bool) { return "", false })
	e.store.Reload()
	g := NewDialGuard(8)
	g.lookupIP = func(_ context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	t.Cleanup(g.Close)
	e.r = newEgressRouter(e.store, egressOptions{
		checkTarget:          g.checkTarget,
		dialDirect:           e.direct.dial,
		probeTimeout:         time.Second,
		healthyProbeEvery:    20 * time.Millisecond,
		degradedProbeEvery:   20 * time.Millisecond,
		healthyFailThreshold: 2,
		recoverThreshold:     2,
	})
	t.Cleanup(e.r.Close)
	return e
}

func captureLog(t *testing.T) *syncBuf {
	t.Helper()
	b := &syncBuf{}
	prevW, prevF := log.Writer(), log.Flags()
	log.SetOutput(b)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevW); log.SetFlags(prevF) })
	return b
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

const publicTarget = "93.184.216.34:443"

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("等待超时: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// final=direct：只走直连，不碰代理。
func TestEgressRouterDirectFinal(t *testing.T) {
	e := newRouterEnv(t, "ok", "direct")
	c, err := e.r.DialTCP("tcp", publicTarget, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := banner(t, c); got != "DIRECT" {
		t.Fatalf("banner=%q", got)
	}
	if e.socks.accepted.Load() != 0 {
		t.Fatal("final=direct 不应连接代理")
	}
	if _, err := e.r.DialUDPOutbound(publicTarget, time.Second); !errors.Is(err, errEgressDirect) {
		t.Fatalf("final=direct 时 UDP 应走直连路径: %v", err)
	}
	st := e.r.Status()
	if st.Final != "direct" || st.Active != "direct" || !st.Healthy {
		t.Fatalf("status=%+v", st)
	}
}

// final=warp 且健康：走代理。
func TestEgressRouterProxyFinal(t *testing.T) {
	e := newRouterEnv(t, "ok", "warp")
	c, err := e.r.DialTCP("tcp", publicTarget, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := banner(t, c); got != "PROXY" {
		t.Fatalf("banner=%q", got)
	}
	if e.direct.calls.Load() != 0 {
		t.Fatal("健康时不应直连")
	}
}

// 统一目的地址检查：经代理出站拨号前必须拒绝内网/元数据地址，且不得连接代理。
func TestEgressRouterBlocksPrivateTargetsBeforeProxy(t *testing.T) {
	e := newRouterEnv(t, "ok", "warp")
	for _, tgt := range []string{"10.0.0.1:80", "169.254.169.254:80", "127.0.0.1:22", "[::1]:80", "192.168.1.1:443"} {
		if _, err := e.r.DialTCP("tcp", tgt, time.Second); !errors.Is(err, errBlockedTarget) {
			t.Errorf("%s: 应返回 errBlockedTarget，实际 %v", tgt, err)
		}
		if _, err := e.r.DialUDPOutbound(tgt, time.Second); !errors.Is(err, errBlockedTarget) {
			t.Errorf("UDP %s: 应返回 errBlockedTarget，实际 %v", tgt, err)
		}
	}
	if e.socks.accepted.Load() != 0 || e.direct.calls.Load() != 0 {
		t.Fatalf("被拒目标不得触达代理或直连: accepted=%d direct=%d", e.socks.accepted.Load(), e.direct.calls.Load())
	}
}

// 上游连不上：当次请求回落直连（网络不断），状态降级并有醒目日志，之后的新连接直接走直连、不再碰代理。
func TestEgressRouterFallbackWhenUpstreamDown(t *testing.T) {
	logs := captureLog(t)
	e := newRouterEnv(t, "ok", "warp")
	e.socks.stop()
	time.Sleep(20 * time.Millisecond)

	c, err := e.r.DialTCP("tcp", publicTarget, time.Second)
	if err != nil {
		t.Fatalf("上游挂了应回落直连而不是失败: %v", err)
	}
	if got := banner(t, c); got != "DIRECT" {
		t.Fatalf("banner=%q", got)
	}
	st := e.r.Status()
	if st.Healthy || st.Active != "direct" || st.Final != "warp" || st.LastError == "" || st.DegradedSince == 0 {
		t.Fatalf("应为降级状态: %+v", st)
	}
	if !strings.Contains(logs.String(), "[EGRESS] degraded:") {
		t.Fatalf("缺少降级日志: %q", logs.String())
	}
	if strings.Contains(logs.String(), "93.184.216.34") {
		t.Fatalf("日志不得包含目标地址: %q", logs.String())
	}
	// UDP 同样回落
	if _, err := e.r.DialUDPOutbound(publicTarget, time.Second); !errors.Is(err, errEgressDirect) {
		t.Fatalf("降级后 UDP 应走直连路径: %v", err)
	}
	if c, err := e.r.DialTCP("tcp", publicTarget, time.Second); err != nil {
		t.Fatal(err)
	} else if banner(t, c) != "DIRECT" {
		t.Fatal("降级后新连接应直连")
	}
}

// 代理接受连接却不是活的 SOCKS5 服务（握手失败）同样算上游故障。
func TestEgressRouterHandshakeFailureDegrades(t *testing.T) {
	e := newRouterEnv(t, "hangup", "warp")
	c, err := e.r.DialTCP("tcp", publicTarget, time.Second)
	if err != nil {
		t.Fatalf("握手失败应回落直连: %v", err)
	}
	if banner(t, c) != "DIRECT" || e.r.Status().Healthy {
		t.Fatalf("应降级并直连: %+v", e.r.Status())
	}
}

// 目标特定的拒绝（上游已答复）：只算该请求失败，不降级、不回落、不直连。
func TestEgressRouterTargetRejectionDoesNotDegrade(t *testing.T) {
	for _, code := range []int{0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08} {
		e := newRouterEnv(t, fmt.Sprintf("reply:%d", code), "warp")
		for i := 0; i < 5; i++ {
			c, err := e.r.DialTCP("tcp", publicTarget, time.Second)
			var re *socksReplyError
			if err == nil || !errors.As(err, &re) || int(re.code) != code {
				if c != nil {
					c.Close()
				}
				t.Fatalf("code=%#x 应原样返回拒绝错误，实际 %v", code, err)
			}
		}
		if st := e.r.Status(); !st.Healthy || st.Active != "warp" {
			t.Fatalf("code=%#x 目标拒绝不应降级: %+v", code, st)
		}
		if e.direct.calls.Load() != 0 {
			t.Fatalf("code=%#x 目标拒绝不应回落直连", code)
		}
		if _, err := e.r.DialUDPOutbound(publicTarget, time.Second); errors.Is(err, errEgressDirect) {
			t.Fatalf("code=%#x 之后 UDP 仍应走代理路径", code)
		}
		e.socks.stop()
	}
}

// 恢复：上游回来后，端到端探测连续成功 N 次才恢复，之后新连接重新走代理；进行中的连接不受影响。
func TestEgressRouterRecovery(t *testing.T) {
	logs := captureLog(t)
	e := newRouterEnv(t, "ok", "warp")
	addr := e.socks.addr
	e.socks.stop()
	time.Sleep(20 * time.Millisecond)
	c0, err := e.r.DialTCP("tcp", publicTarget, time.Second) // 触发降级
	if err != nil {
		t.Fatal(err)
	}
	c0.Close()
	if e.r.Status().Healthy {
		t.Fatal("应已降级")
	}
	e.r.Start()

	// 上游仍是坏的：探测失败，保持降级
	time.Sleep(100 * time.Millisecond)
	if e.r.Status().Healthy {
		t.Fatal("上游没恢复前不应恢复")
	}
	e.socks.listen(t, addr)
	e.socks.setMode("ok")
	eventually(t, "恢复", func() bool { return e.r.Status().Healthy })
	c, err := e.r.DialTCP("tcp", publicTarget, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if banner(t, c) != "PROXY" {
		t.Fatal("恢复后新连接应走代理")
	}
	if !strings.Contains(logs.String(), "[EGRESS] recovered:") {
		t.Fatalf("缺少恢复日志: %q", logs.String())
	}
}

// 端口通但上游已断（所有 CONNECT 都被回 0x01，如 WARP 断开）：普通请求仍算目标拒绝，
// 由端到端探测连续失败发现并降级；降级后新连接直连；上游恢复后自动回来。
func TestEgressRouterProbeDetectsDeadUpstream(t *testing.T) {
	e := newRouterEnv(t, "ok", "warp")
	e.r.Start()
	time.Sleep(60 * time.Millisecond)
	if !e.r.Status().Healthy {
		t.Fatal("健康的上游不应降级")
	}
	e.socks.setMode("deadport")
	eventually(t, "探测发现降级", func() bool { return !e.r.Status().Healthy })
	if st := e.r.Status(); st.LastError != "end-to-end probe failed" {
		t.Fatalf("LastError=%q", st.LastError)
	}
	c, err := e.r.DialTCP("tcp", publicTarget, time.Second)
	if err != nil || banner(t, c) != "DIRECT" {
		t.Fatalf("降级后应直连: %v", err)
	}
	e.socks.setMode("ok")
	eventually(t, "恢复", func() bool { return e.r.Status().Healthy })
}

// 目标拒绝不得单独引起探测降级：探测目标被拒才算探测失败，普通请求的拒绝与探测无关。
func TestEgressRouterRejectionsDoNotAccumulateIntoDegrade(t *testing.T) {
	e := newRouterEnv(t, "ok", "warp")
	// 探测走 ok 的代理；这里把“拒绝”混入普通请求不应改变探测计数
	e.r.Start()
	for i := 0; i < 20; i++ {
		e.socks.setMode("reply:5")
		_, _ = e.r.DialTCP("tcp", publicTarget, time.Second)
		e.socks.setMode("ok")
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if !e.r.Status().Healthy {
		t.Fatalf("目标拒绝不应让出站降级: %+v", e.r.Status())
	}
}

// 配置热切换：final 改为 direct → 直连；改回代理出站 → 从健康重新开始（不继承旧的降级）。
func TestEgressRouterConfigSwitchResetsHealth(t *testing.T) {
	e := newRouterEnv(t, "ok", "warp")
	addr := e.socks.addr
	e.socks.stop()
	time.Sleep(20 * time.Millisecond)
	if c, err := e.r.DialTCP("tcp", publicTarget, time.Second); err != nil {
		t.Fatal(err)
	} else {
		c.Close()
	}
	if e.r.Status().Healthy {
		t.Fatal("应已降级")
	}
	// 切到关闭
	writeEgressFile(t, e.path, "direct", addr)
	e.store.Reload()
	e.r.probeOnce() // final 不是代理出站：清掉降级状态
	if st := e.r.Status(); st.Final != "direct" || !st.Healthy {
		t.Fatalf("status=%+v", st)
	}
	// 上游恢复，再切回接管：必须先走代理，而不是继承旧降级
	e.socks.listen(t, addr)
	writeEgressFile(t, e.path, "warp", addr)
	e.store.Reload()
	c, err := e.r.DialTCP("tcp", publicTarget, time.Second)
	if err != nil || banner(t, c) != "PROXY" {
		t.Fatalf("切回接管后应走代理: %v", err)
	}
}

// 降级期间的提醒限频：每 reminderEvery 一行，不刷屏；日志只含出站 tag。
func TestEgressRouterReminderRateLimited(t *testing.T) {
	logs := captureLog(t)
	e := newRouterEnv(t, "ok", "warp")
	var now atomic.Int64
	base := time.Now()
	now.Store(0)
	e.r.opt.now = func() time.Time { return base.Add(time.Duration(now.Load())) }
	e.r.opt.reminderEvery = 5 * time.Minute
	e.socks.stop()
	time.Sleep(20 * time.Millisecond)
	if c, err := e.r.DialTCP("tcp", publicTarget, time.Second); err != nil {
		t.Fatal(err)
	} else {
		c.Close()
	}
	count := func() int { return strings.Count(logs.String(), "[EGRESS] still degraded:") }
	for i := 0; i < 10; i++ {
		now.Add(int64(20 * time.Second))
		e.r.probeOnce()
	}
	if count() != 0 {
		t.Fatalf("5 分钟内不应提醒: %q", logs.String())
	}
	now.Store(int64(5*time.Minute + time.Second))
	e.r.probeOnce()
	e.r.probeOnce()
	if count() != 1 {
		t.Fatalf("到点只提醒一次，实际 %d: %q", count(), logs.String())
	}
	now.Store(int64(10*time.Minute + 2*time.Second))
	e.r.probeOnce()
	if count() != 2 {
		t.Fatalf("下一个 5 分钟应再提醒，实际 %d", count())
	}
	if strings.Contains(logs.String(), "93.184.216.34") {
		t.Fatalf("日志不得包含目标地址")
	}
}

// 并发：大量拨号 + 上游反复挂掉/恢复 + 配置热切换，-race 下不得有数据竞争或 panic，且每个请求都得到结果（不挂死）。
func TestEgressRouterConcurrentStress(t *testing.T) {
	e := newRouterEnv(t, "ok", "warp")
	addr := e.socks.addr
	e.r.Start()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var done atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if c, err := e.r.DialTCP("tcp", publicTarget, 500*time.Millisecond); err == nil {
					c.Close()
				}
				_, _ = e.r.DialUDPOutbound(publicTarget, 200*time.Millisecond)
				_ = e.r.Status()
				done.Add(1)
			}
		}()
	}
	for i := 0; i < 6; i++ {
		e.socks.stop()
		time.Sleep(15 * time.Millisecond)
		e.socks.listen(t, addr)
		final := "warp"
		if i%2 == 1 {
			final = "direct"
		}
		writeEgressFile(t, e.path, final, addr)
		e.store.Reload()
		time.Sleep(15 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	if done.Load() == 0 {
		t.Fatal("没有完成任何拨号")
	}
}

func TestSocksErrorClassification(t *testing.T) {
	var up error = &socksUpstreamError{kind: socksFaultConnect, err: errors.New("x")}
	var re error = &socksReplyError{code: 5, what: "connect"}
	var u *socksUpstreamError
	var r *socksReplyError
	if !errors.As(up, &u) || errors.As(up, &r) || errors.As(re, &u) || !errors.As(re, &r) {
		t.Fatal("两类错误必须互不混淆")
	}
	if re.Error() != "socks5 connect rejected by upstream: 0x05" {
		t.Fatalf("文本应保持旧格式: %q", re.Error())
	}
}

// 恢复防抖：连续成功 N 次才恢复；中间夹一次失败要从头数（手动驱动 probeOnce，不依赖后台时序）。
func TestEgressRouterRecoveryNeedsConsecutiveSuccesses(t *testing.T) {
	e := newRouterEnv(t, "ok", "warp")
	e.socks.setMode("hangup")
	if c, err := e.r.DialTCP("tcp", publicTarget, time.Second); err != nil {
		t.Fatal(err)
	} else {
		c.Close()
	}
	if e.r.Status().Healthy {
		t.Fatal("应已降级")
	}
	probe := func(mode string) bool {
		e.socks.setMode(mode)
		e.r.probeOnce()
		return e.r.Status().Healthy
	}
	if probe("ok") { // 第 1 次成功
		t.Fatal("只成功 1 次不应恢复（阈值 2）")
	}
	if probe("deadport") { // 失败：计数清零
		t.Fatal("失败时不应恢复")
	}
	if probe("ok") { // 又是第 1 次
		t.Fatal("失败后要重新数，1 次成功不应恢复")
	}
	if !probe("ok") { // 连续第 2 次
		t.Fatal("连续成功 2 次应恢复")
	}
}

// 同一个 tag 的地址变了（运维改了端口）：按新出站从健康开始，不继承旧地址上的降级。
func TestEgressRouterSameTagNewAddressResetsHealth(t *testing.T) {
	e := newRouterEnv(t, "ok", "warp")
	e.socks.stop()
	time.Sleep(20 * time.Millisecond)
	if c, err := e.r.DialTCP("tcp", publicTarget, time.Second); err != nil {
		t.Fatal(err)
	} else {
		c.Close()
	}
	if e.r.Status().Healthy {
		t.Fatal("应已降级")
	}
	other := startFakeSocks(t, "127.0.0.1:0", "ok")
	writeEgressFile(t, e.path, "warp", other.addr)
	e.store.Reload()
	c, err := e.r.DialTCP("tcp", publicTarget, time.Second)
	if err != nil || banner(t, c) != "PROXY" {
		t.Fatalf("新地址应从健康开始并走代理: %v", err)
	}
	if !e.r.Status().Healthy {
		t.Fatalf("status=%+v", e.r.Status())
	}
}

// checkTarget 没传时 fail-closed：经代理的出站一律拒绝，不得静默失去 SSRF 防护。
func TestEgressRouterNilCheckTargetFailsClosed(t *testing.T) {
	socks := startFakeSocks(t, "127.0.0.1:0", "ok")
	path := filepath.Join(t.TempDir(), "egress.json")
	writeEgressFile(t, path, "warp", socks.addr)
	store := newEgressStore(path, func() (string, bool) { return "", false })
	store.Reload()
	d := &fakeDirect{}
	r := newEgressRouter(store, egressOptions{dialDirect: d.dial})
	defer r.Close()
	if _, err := r.DialTCP("tcp", publicTarget, time.Second); !errors.Is(err, errBlockedTarget) {
		t.Fatalf("未配置目的地址检查应拒绝: %v", err)
	}
	if _, err := r.DialUDPOutbound(publicTarget, time.Second); !errors.Is(err, errBlockedTarget) {
		t.Fatalf("UDP 同样应拒绝: %v", err)
	}
	if socks.accepted.Load() != 0 {
		t.Fatal("不得连接代理")
	}
}

// UDP 路径自己遇到上游故障：降级并返回 errEgressDirect（不依赖 TCP 先降级）。
func TestEgressRouterUDPUpstreamFaultDegrades(t *testing.T) {
	e := newRouterEnv(t, "ok", "warp")
	e.socks.stop()
	time.Sleep(20 * time.Millisecond)
	if _, err := e.r.DialUDPOutbound(publicTarget, time.Second); !errors.Is(err, errEgressDirect) {
		t.Fatalf("UDP 上游故障应返回 errEgressDirect: %v", err)
	}
	if st := e.r.Status(); st.Healthy || st.Active != "direct" {
		t.Fatalf("UDP 故障应使出站降级: %+v", st)
	}
}

// 降级会立即触发一次探测（kick），不必等满间隔；Close 后探测协程退出。
func TestEgressRouterDegradeKicksProbeAndCloseStops(t *testing.T) {
	e := newRouterEnv(t, "ok", "warp")
	e.r.opt.healthyProbeEvery = time.Hour
	e.r.opt.degradedProbeEvery = time.Hour
	e.r.Start()
	time.Sleep(20 * time.Millisecond)
	before := e.socks.accepted.Load()
	e.socks.setMode("hangup")
	if c, err := e.r.DialTCP("tcp", publicTarget, time.Second); err != nil {
		t.Fatal(err)
	} else {
		c.Close()
	}
	// 间隔是 1 小时：能多出一次连接只可能来自 kick 触发的探测
	eventually(t, "kick 触发探测", func() bool { return e.socks.accepted.Load() >= before+2 })
	done := make(chan struct{})
	go func() { e.r.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close 应让探测协程退出")
	}
}

// 探测期间配置变了：旧出站上的探测结果作废，不得影响新出站的状态。
func TestEgressRouterProbeResultDiscardedWhenConfigChanges(t *testing.T) {
	e := newRouterEnv(t, "ok", "warp")
	other := startFakeSocks(t, "127.0.0.1:0", "ok")
	e.r.opt.healthyFailThreshold = 1
	e.r.opt.dialSocks = func(proxyAddr, target string, timeout time.Duration) (net.Conn, error) {
		// 探测进行中，运维把 warp 改到了另一个地址；这次探测本身失败
		writeEgressFile(t, e.path, "warp", other.addr)
		e.store.Reload()
		return nil, &socksUpstreamError{kind: socksFaultConnect, err: errors.New("boom")}
	}
	e.r.probeOnce()
	// 先直接看内部状态：Status 会按新配置重置状态，会掩盖“旧结果被错误应用”
	e.r.mu.Lock()
	healthy, streak := e.r.st.healthy, e.r.st.failStreak
	e.r.mu.Unlock()
	if !healthy || streak != 0 {
		t.Fatalf("探测期间配置变了，旧结果应作废: healthy=%v failStreak=%d", healthy, streak)
	}
	if st := e.r.Status(); !st.Healthy {
		t.Fatalf("旧出站的探测失败不应让新出站降级: %+v", st)
	}
}

// DialGuard 接入：egress.json 改动后热加载生效（接管 → 关闭 → 写坏沿用上一份 → 再接管），拨号路径真的按文件走。
func TestDialGuardEgressFileHotReload(t *testing.T) {
	socks := startFakeSocks(t, "127.0.0.1:0", "ok")
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("DIRECT"))
			_ = c.Close()
		}
	}()
	path := filepath.Join(t.TempDir(), "egress.json")
	writeEgressFile(t, path, "warp", socks.addr)

	dg := NewDialGuard(8)
	defer dg.Close()
	dg.AllowLocal = true
	dg.store.pollInterval = 20 * time.Millisecond
	dg.AttachEgressFile(path)

	via := func() string {
		c, err := dg.DialTimeout("tcp", target.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		b := make([]byte, 6)
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		n, _ := io.ReadFull(c, b[:5])
		c.Close()
		if n == 5 && string(b[:5]) == "PROXY" {
			return "PROXY"
		}
		return "DIRECT"
	}
	if got := via(); got != "PROXY" {
		t.Fatalf("接管时应经代理，实际 %s", got)
	}
	writeEgressFile(t, path, "direct", socks.addr)
	eventually(t, "切到关闭后直连", func() bool { return via() == "DIRECT" })
	if err := os.WriteFile(path, []byte(`{"outbounds": [`), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if got := via(); got != "DIRECT" {
		t.Fatalf("写坏后应沿用上一份可用配置（关闭），实际 %s", got)
	}
	writeEgressFile(t, path, "warp", socks.addr)
	eventually(t, "再切回接管", func() bool { return via() == "PROXY" })
}
