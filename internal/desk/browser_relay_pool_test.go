// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// poolTestUpstream 是一个无认证的 SOCKS5 上游，可以让“问候”故意变慢（模拟住宅网关），并能一次性关掉所有已接受的连接。
type poolTestUpstream struct {
	host          string
	port          int
	accepted      atomic.Int32
	closed        atomic.Int32
	mu            sync.Mutex
	conns         []net.Conn
	rejectAuth    bool         // 要求用户名密码并一律拒绝（模拟账密失效）
	blackholeUpTo atomic.Int32 // 序号 <= 该值的连接在问候之后不再回应 CONNECT（模拟被静默丢弃的待命连接）
	target        string       // 非空时 CONNECT 一律转到这个地址（模拟能真正转发的网关）；为空则回显
}

func newPoolTestUpstream(t *testing.T, greetDelay time.Duration, target ...string) *poolTestUpstream {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &poolTestUpstream{}
	if len(target) > 0 {
		u.target = target[0]
	}
	h, ps, _ := net.SplitHostPort(ln.Addr().String())
	u.host = h
	u.port, _ = strconv.Atoi(ps)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			idx := u.accepted.Add(1)
			u.mu.Lock()
			u.conns = append(u.conns, c)
			u.mu.Unlock()
			go func() {
				defer func() { _ = c.Close(); u.closed.Add(1) }()
				var g [4]byte
				if _, err := io.ReadFull(c, g[:3]); err != nil {
					return
				}
				if g[1] == 2 { // 带账密的问候是 05 02 00 02，多读掉最后一个字节
					if _, err := io.ReadFull(c, g[3:]); err != nil {
						return
					}
				}
				time.Sleep(greetDelay)
				if u.rejectAuth {
					_, _ = c.Write([]byte{5, 2})
					buf := make([]byte, 256)
					_, _ = c.Read(buf)
					_, _ = c.Write([]byte{1, 1}) // 认证失败
					return
				}
				if g[1] == 2 {
					if _, err := c.Write([]byte{5, 2}); err != nil {
						return
					}
					buf := make([]byte, 256)
					if _, err := c.Read(buf); err != nil { // 认证报文
						return
					}
					if _, err := c.Write([]byte{1, 0}); err != nil {
						return
					}
				} else if _, err := c.Write([]byte{5, 0}); err != nil {
					return
				}
				if idx <= u.blackholeUpTo.Load() {
					_, _ = io.Copy(io.Discard, c) // 不回应 CONNECT，直到连接被关
					return
				}
				var hd [5]byte // 05 01 00 03 len
				if _, err := io.ReadFull(c, hd[:]); err != nil {
					return
				}
				rest := make([]byte, int(hd[4])+2)
				if _, err := io.ReadFull(c, rest); err != nil {
					return
				}
				if u.target != "" {
					dst, err := net.DialTimeout("tcp", u.target, 3*time.Second)
					if err != nil {
						_, _ = c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
						return
					}
					defer dst.Close()
					if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
						return
					}
					go func() { _, _ = io.Copy(dst, c); _ = dst.Close() }()
					_, _ = io.Copy(c, dst)
					return
				}
				if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				_, _ = io.Copy(c, c) // 回显
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		u.closeAll()
	})
	return u
}

func (u *poolTestUpstream) closeAll() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, c := range u.conns {
		_ = c.Close() // 测试用，关闭失败无影响
	}
}

func poolTestWaitIdle(t *testing.T, r *browserRelay, atLeast int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, _, idle := r.poolStats(); idle >= atLeast {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("待命连接没有在 5 秒内建立（需要 %d 个）", atLeast)
}

// 握手慢的 SOCKS5 上游：第一次要等完整握手，之后待命池里有已完成问候的连接，后来的浏览器连接几乎立刻就绪。
func TestRelayPoolHidesSlowHandshake(t *testing.T) {
	const delay = 400 * time.Millisecond
	up := newPoolTestUpstream(t, delay)
	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "socks5", Host: up.host, Port: up.port}})
	r.pool.slowGate = 100 * time.Millisecond

	start := time.Now()
	c1, rep := relayTestSocksClient(t, r.Addr(), "a.test", 443)
	if rep != 0 {
		t.Fatalf("回复码 = %d", rep)
	}
	relayTestExpectEcho(t, c1)
	if d := time.Since(start); d < delay {
		t.Fatalf("第一次应要等完整握手（>= %v），实际 %v", delay, d)
	}
	poolTestWaitIdle(t, r, 1)

	start = time.Now()
	c2, rep := relayTestSocksClient(t, r.Addr(), "b.test", 443)
	if rep != 0 {
		t.Fatalf("回复码 = %d", rep)
	}
	relayTestExpectEcho(t, c2)
	if d := time.Since(start); d >= delay {
		t.Errorf("用待命连接后不应再等问候（%v），实际 %v", delay, d)
	}
	st := r.Stats()
	if st.PoolHits < 1 || st.Failed != 0 || st.HandshakeAvg < delay/2 {
		t.Errorf("Stats = %+v", st)
	}
	if st.PoolIdle > browserRelayPoolTarget {
		t.Errorf("待命数超过上限: %d", st.PoolIdle)
	}
}

// 握手快的上游不启用待命池：不会多占上游连接。
func TestRelayPoolDisabledForFastUpstream(t *testing.T) {
	up := newPoolTestUpstream(t, 0)
	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "socks5", Host: up.host, Port: up.port}})
	for i := 0; i < 5; i++ {
		c, rep := relayTestSocksClient(t, r.Addr(), "a.test", 443)
		if rep != 0 {
			t.Fatalf("回复码 = %d", rep)
		}
		relayTestExpectEcho(t, c)
	}
	time.Sleep(200 * time.Millisecond)
	if n := up.accepted.Load(); n != 5 {
		t.Errorf("快上游不应有额外的待命连接：上游收到 %d 个连接，浏览器只开了 5 个", n)
	}
	if st := r.Stats(); st.PoolIdle != 0 || st.PoolHits != 0 {
		t.Errorf("Stats = %+v", st)
	}
}

// 待命连接被上游关掉后：改走新建，浏览器不受影响，也不算失败。
func TestRelayPoolStaleIdleFallsBack(t *testing.T) {
	up := newPoolTestUpstream(t, 300*time.Millisecond)
	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "socks5", Host: up.host, Port: up.port}})
	r.pool.slowGate = 50 * time.Millisecond
	c1, _ := relayTestSocksClient(t, r.Addr(), "a.test", 443)
	relayTestExpectEcho(t, c1)
	poolTestWaitIdle(t, r, 1)
	up.closeAll() // 上游回收了所有会话，包括待命的
	time.Sleep(100 * time.Millisecond)

	c2, rep := relayTestSocksClient(t, r.Addr(), "b.test", 443)
	if rep != 0 {
		t.Fatalf("待命连接失效后应改走新建，回复码 = %d", rep)
	}
	relayTestExpectEcho(t, c2)
	if st := r.Stats(); st.Failed != 0 {
		t.Errorf("失效的待命连接不应计为失败: %+v", st)
	}
}

// 关闭中继时待命连接一并关闭，并且不再补充。
func TestRelayPoolClosedWithRelay(t *testing.T) {
	up := newPoolTestUpstream(t, 200*time.Millisecond)
	r, err := startBrowserRelay(browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "socks5", Host: up.host, Port: up.port}})
	if err != nil {
		t.Fatal(err)
	}
	r.pool.slowGate = 50 * time.Millisecond
	c1, _ := relayTestSocksClient(t, r.Addr(), "a.test", 443)
	relayTestExpectEcho(t, c1)
	poolTestWaitIdle(t, r, 1)
	_ = r.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && up.closed.Load() < up.accepted.Load() {
		time.Sleep(20 * time.Millisecond)
	}
	if up.closed.Load() != up.accepted.Load() {
		t.Errorf("关闭后上游应看到所有连接都已关闭: accepted=%d closed=%d", up.accepted.Load(), up.closed.Load())
	}
}

// 待命连接被网关静默丢弃（不回应 CONNECT）：待命那次单独限时，之后仍有足够余量新建，浏览器只多等一小会儿。
func TestRelayPoolSilentIdleLeavesBudgetForFreshDial(t *testing.T) {
	up := newPoolTestUpstream(t, 200*time.Millisecond)
	r := relayTestStart(t, browserRelayConfig{
		Upstream:    browserRelayUpstream{Scheme: "socks5", Host: up.host, Port: up.port},
		DialTimeout: 4 * time.Second, // 待命 CONNECT 限时 1s，新建还剩 >= 3s
	})
	r.pool.slowGate = 50 * time.Millisecond
	c1, _ := relayTestSocksClient(t, r.Addr(), "a.test", 443)
	relayTestExpectEcho(t, c1)
	poolTestWaitIdle(t, r, 1)
	up.blackholeUpTo.Store(up.accepted.Load()) // 到目前为止的连接（含待命的）都不再回应 CONNECT

	start := time.Now()
	c2, rep := relayTestSocksClient(t, r.Addr(), "b.test", 443)
	if rep != 0 {
		t.Fatalf("待命连接失效后应改走新建，回复码 = %d（耗时 %v）", rep, time.Since(start))
	}
	relayTestExpectEcho(t, c2)
	if d := time.Since(start); d > 3500*time.Millisecond {
		t.Errorf("等待过长: %v", d)
	}
	if st := r.Stats(); st.Failed != 0 {
		t.Errorf("不应计为失败: %+v", st)
	}
}

// 账密失效时待命会失败：必须停用池，不能每来一个连接、每 5 秒就再发一遍账密。
func TestRelayPoolStopsAfterAuthFailure(t *testing.T) {
	up := newPoolTestUpstream(t, 50*time.Millisecond)
	up.rejectAuth = true
	r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "socks5", Host: up.host, Port: up.port, Username: "u", Password: "p"}})
	r.pool.slowGate = time.Millisecond
	r.noteHandshake(time.Second) // 假装握手很慢，池应启用
	r.pool.mu.Lock()
	r.pool.lastUse = time.Now()
	r.pool.mu.Unlock()
	r.kickWarm()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !func() bool { r.pool.mu.Lock(); defer r.pool.mu.Unlock(); return r.pool.authFailed }() {
		time.Sleep(20 * time.Millisecond)
	}
	first := up.accepted.Load()
	if first == 0 || first > browserRelayPoolTarget {
		t.Fatalf("应有 1~%d 次待命尝试，实际 %d", browserRelayPoolTarget, first)
	}
	for i := 0; i < 5; i++ {
		r.kickWarm()
	}
	time.Sleep(300 * time.Millisecond)
	if n := up.accepted.Load(); n != first {
		t.Errorf("认证失败后不应再发起待命连接：%d -> %d", first, n)
	}
}
