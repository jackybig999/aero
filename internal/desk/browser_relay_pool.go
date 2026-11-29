// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// 上游待命池：慢网关的 SOCKS5 握手。
//
// 实测某住宅网关的 SOCKS5 端口，问候要 5~7 秒才回应（同一网关的 HTTP 端口只要零点几秒）。浏览器每开一个连接，
// 中继就要向上游新建一次，每个都白等这几秒，网页就一直在“转圈”。慢的是“问候/认证”这一步，与目标无关，
// 所以可以提前做：平均握手变慢（超过 browserRelaySlowHandshake）时，中继在后台保持少量已经完成问候与认证的上游连接，
// 浏览器来了只需再发一个 CONNECT。握手快的网关不启用，不多占一个连接。
//
// 约束：只对 socks5 上游（HTTP 上游的 CONNECT 带着目标，没法提前）；待命连接数有上限、有存活时限，
// 浏览器闲置一段时间后不再补充（不让网关长期看到我们的空闲会话）；待命连接用掉后若发现已被对端关闭，直接改走新建，不算失败。

const (
	browserRelayPoolTarget    = 4                       // 最多同时待命的连接数
	browserRelayPoolTTL       = 15 * time.Second        // 待命连接的最长存活（网关多半会回收空闲会话）
	browserRelaySlowHandshake = 1500 * time.Millisecond // 平均握手超过它才启用待命池
	browserRelayPoolIdleStop  = 60 * time.Second        // 浏览器这么久没来新连接就不再补充
)

type browserRelayIdle struct {
	c  net.Conn
	at time.Time
}

// browserRelayPool 是待命池与握手耗时统计；所有字段由 mu 保护。
type browserRelayPool struct {
	mu       sync.Mutex
	idle     []browserRelayIdle
	warming  int           // 正在后台建立的数量
	ema      time.Duration // 完整握手（TCP+问候+认证+CONNECT）耗时的指数平均
	samples  int
	slowest  time.Duration
	hits     uint64    // 浏览器连接直接用到待命连接的次数
	lastUse  time.Time // 最近一次有浏览器连接来取
	closed   bool
	janitor  bool
	slowGate time.Duration // 测试可改；零值取 browserRelaySlowHandshake

	// 待命失败的退避：认证类失败（凭据可能已失效）停用池，直到浏览器自己新建的连接成功；其它失败指数退避。
	authFailed bool
	failStreak int
	retryAfter time.Time
}

// noteHandshake 记录一次成功的完整握手耗时。
func (r *browserRelay) noteHandshake(d time.Duration) {
	p := &r.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.samples == 0 {
		p.ema = d
	} else {
		p.ema = (p.ema*7 + d) / 8
	}
	p.samples++
	if d > p.slowest {
		p.slowest = d
	}
}

// poolWanted 报告现在是否应该维持待命池：socks5 上游且平均握手偏慢。
func (r *browserRelay) poolWanted() bool {
	if r.cfg.Upstream.Scheme != "socks5" {
		return false
	}
	p := &r.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	gate := p.slowGate
	if gate <= 0 {
		gate = browserRelaySlowHandshake
	}
	return !p.closed && !p.authFailed && p.samples > 0 && p.ema > gate && !time.Now().Before(p.retryAfter)
}

// poolWarmFailed 记录一次待命失败：认证类失败停用池（避免对失效的账密反复重发），其它失败按 2s、4s…最多 60s 退避。
func (r *browserRelay) poolWarmFailed(err error) {
	p := &r.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	var nr *browserRelayNoRetry
	if errors.Is(err, errBrowserRelayAuth) || errors.As(err, &nr) {
		p.authFailed = true
		return
	}
	p.failStreak++
	back := time.Duration(1<<min(p.failStreak, 6)) * time.Second
	p.retryAfter = time.Now().Add(min(back, 60*time.Second))
}

// poolRecovered 在浏览器自己新建的上游连接成功后调用：说明凭据与上游都正常，解除停用与退避。
func (r *browserRelay) poolRecovered() {
	p := &r.pool
	p.mu.Lock()
	p.authFailed, p.failStreak, p.retryAfter = false, 0, time.Time{}
	p.mu.Unlock()
}

// takeIdle 取一个还没过期的待命连接；没有返回 nil。过期的当场关闭。
func (r *browserRelay) takeIdle() net.Conn {
	p := &r.pool
	p.mu.Lock()
	p.lastUse = time.Now()
	var got net.Conn
	var expired []net.Conn
	for len(p.idle) > 0 {
		e := p.idle[len(p.idle)-1] // 取最新的
		p.idle = p.idle[:len(p.idle)-1]
		if time.Since(e.at) > browserRelayPoolTTL {
			expired = append(expired, e.c)
			continue
		}
		got = e.c
		break
	}
	for _, e := range p.idle { // 更旧的一并清掉
		if time.Since(e.at) > browserRelayPoolTTL {
			expired = append(expired, e.c)
		}
	}
	keep := p.idle[:0]
	for _, e := range p.idle {
		if time.Since(e.at) <= browserRelayPoolTTL {
			keep = append(keep, e)
		}
	}
	p.idle = keep
	p.mu.Unlock()
	for _, c := range expired {
		_ = c.Close() // 过期的待命连接，关闭失败无可补救
	}
	return got
}

// kickWarm 视需要在后台补充待命连接（每个一个 goroutine，数量受 browserRelayPoolTarget 约束，随中继关闭退出）。
func (r *browserRelay) kickWarm() {
	if !r.poolWanted() {
		return
	}
	p := &r.pool
	p.mu.Lock()
	n := browserRelayPoolTarget - len(p.idle) - p.warming
	if p.closed || n <= 0 || time.Since(p.lastUse) > browserRelayPoolIdleStop {
		p.mu.Unlock()
		return
	}
	p.warming += n
	p.mu.Unlock()
	for i := 0; i < n; i++ {
		r.wg.Add(1)
		go r.warmOne()
	}
}

// warmOne 建一个完成问候与认证的上游连接放进池。拿不到拨号名额（浏览器的连接优先）就放弃这次。
func (r *browserRelay) warmOne() {
	defer r.wg.Done()
	p := &r.pool
	done := func() {
		p.mu.Lock()
		p.warming--
		p.mu.Unlock()
	}
	select {
	case r.dialSem <- struct{}{}:
	default:
		done()
		return
	}
	ctx, cancel := context.WithTimeout(r.ctx, r.cfg.DialTimeout/2)
	t0 := time.Now()
	c, err := browserDialSocksNegotiated(ctx, r.cfg.dial, r.cfg.Upstream)
	cancel()
	<-r.dialSem
	if err != nil {
		r.poolWarmFailed(err)
		done()
		return // 待命失败不计入失败统计（浏览器没有因此受影响）；退避后才会再补
	}
	r.noteHandshake(time.Since(t0)) // 待命建立也贡献握手样本：命中待命池时没有新样本，没有它平均值会冻结、池开了就关不掉
	p.mu.Lock()
	p.failStreak = 0
	p.mu.Unlock()
	p.mu.Lock()
	p.warming--
	if p.closed || len(p.idle) >= browserRelayPoolTarget {
		p.mu.Unlock()
		_ = c.Close() // 中继已关闭或池已满，多出来的关掉
		return
	}
	p.idle = append(p.idle, browserRelayIdle{c: c, at: time.Now()})
	p.mu.Unlock()
}

// poolJanitor 定期关闭过期的待命连接，并在浏览器还在用时补充。随中继关闭退出。
func (r *browserRelay) poolJanitor() {
	defer r.wg.Done()
	t := time.NewTicker(browserRelayPoolTTL / 3)
	defer t.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-t.C:
			p := &r.pool
			p.mu.Lock()
			var expired []net.Conn
			keep := p.idle[:0]
			for _, e := range p.idle {
				if time.Since(e.at) > browserRelayPoolTTL {
					expired = append(expired, e.c)
				} else {
					keep = append(keep, e)
				}
			}
			p.idle = keep
			p.mu.Unlock()
			for _, c := range expired {
				_ = c.Close() // 过期的待命连接，关闭失败无可补救
			}
			r.kickWarm()
		}
	}
}

// closePool 关闭所有待命连接并禁止继续补充（Close 时调用）。
func (r *browserRelay) closePool() {
	p := &r.pool
	p.mu.Lock()
	p.closed = true
	idle := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, e := range idle {
		_ = e.c.Close() // 中继关闭，关闭失败无可补救
	}
}

// poolStats 返回握手耗时统计与待命命中次数。
func (r *browserRelay) poolStats() (avg, slowest time.Duration, hits uint64, idle int) {
	p := &r.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ema, p.slowest, p.hits, len(p.idle)
}

// browserDialSocksNegotiated 连上 SOCKS5 上游并完成问候与认证（不发 CONNECT），连接交给调用方。
func browserDialSocksNegotiated(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), u browserRelayUpstream) (net.Conn, error) {
	raw, err := dial(ctx, "tcp", u.addr())
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() }) // ctx 结束时打断握手读写
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl) // 连接已坏时后续读写会直接报错
	}
	if err := browserRelaySocksNegotiate(raw, u.Username, u.Password); err != nil {
		stop()
		_ = raw.Close() // 握手失败，关闭失败无可补救
		return nil, err
	}
	if !stop() { // ctx 已结束，连接可能已被关闭
		_ = raw.Close() // 同上
		return nil, ctx.Err()
	}
	_ = raw.SetDeadline(time.Time{}) // 连接已坏时后续读写会直接报错
	return raw, nil
}

// requestOnIdle 在待命连接上发 CONNECT。返回 stale=true 表示连接已被对端关闭（改走新建，不算失败）。
func (r *browserRelay) requestOnIdle(ctx context.Context, c net.Conn, host string, port int) (stale bool, err error) {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() }) // ctx 结束时打断读写
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl) // 连接已坏时后续读写会直接报错
	}
	if err := browserRelaySocksRequest(c, host, port); err != nil {
		stop()
		_ = c.Close() // 请求失败，连接不能再用
		return browserRelayTransient(err), err
	}
	if !stop() { // ctx 已结束，连接可能已被关闭
		_ = c.Close() // 同上
		return false, ctx.Err()
	}
	_ = c.SetDeadline(time.Time{}) // 连接已坏时后续读写会直接报错
	return false, nil
}
