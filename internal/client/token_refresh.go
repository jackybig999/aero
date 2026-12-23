// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"sync/atomic"
	"time"
)

// 订阅的后台刷新，两条线：
//
// C3 签名 token 的到期刷新（api/token.md §4：有效期 24 小时，剩余 25% 时刷新）。客户端不验签，
// 只读取载荷中的 iat/exp 决定何时重新拉取订阅。拿到新 token 后关闭旧会话：数据泵检测到断线，
// 既有重连逻辑以新 token 重建 CONNECT-IP；edge 按 uid 租约分配地址，隧道地址不变。
//
// 定时刷新（ADR-0034）：中台会给账户换节点，每小时拉一次订阅。节点没变时只就地更新，不动会话；
// 节点不在订阅里了才由 Apply 切换。节点连不上（哨兵连续探活失败、点“连接”拨不通）时不等定时，立即拉一次。

var (
	tokenRefreshIdle = 10 * time.Minute // 没有签名 token 时的复查间隔
	// tokenRefreshMaxWait：计时器按单调时钟计时，系统休眠期间不走；每次最多等这么久就按实际时间重新判断，
	// 避免休眠一夜醒来后仍用过期 token。
	tokenRefreshMaxWait    = 5 * time.Minute
	authRefreshMinInterval = time.Minute // 因 401 或节点连不上而刷新订阅的最小间隔（两类各自计）
	tokenRefreshNow        = time.Now
)

// 刷新失败后的退避下限与上限、定时刷新间隔（纳秒）。用原子量，测试可在引擎协程运行时安全地缩短。
var (
	tokenRefreshMinRetryNs atomic.Int64
	tokenRefreshMaxRetryNs atomic.Int64
	subRefreshIntervalNs   atomic.Int64
)

func init() {
	tokenRefreshMinRetryNs.Store(int64(30 * time.Second))
	tokenRefreshMaxRetryNs.Store(int64(10 * time.Minute))
	subRefreshIntervalNs.Store(int64(time.Hour))
}

func tokenRefreshMinRetry() time.Duration { return time.Duration(tokenRefreshMinRetryNs.Load()) }
func tokenRefreshMaxRetry() time.Duration { return time.Duration(tokenRefreshMaxRetryNs.Load()) }

// tokenLifetime 读取 aero1 token 的签发与到期时间；非签名 token 或格式错误时 ok=false。
func tokenLifetime(tok string) (iat, exp time.Time, ok bool) {
	rest, found := strings.CutPrefix(tok, "aero1.")
	if !found {
		return time.Time{}, time.Time{}, false
	}
	payload, _, found := strings.Cut(rest, ".")
	if !found {
		return time.Time{}, time.Time{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return time.Time{}, time.Time{}, false
	}
	var c struct {
		Iat int64 `json:"iat"`
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(raw, &c) != nil || c.Exp <= c.Iat || c.Iat <= 0 {
		return time.Time{}, time.Time{}, false
	}
	return time.Unix(c.Iat, 0), time.Unix(c.Exp, 0), true
}

// nextTokenRefresh 返回应刷新的时刻：有效期过去 75% 时。
func nextTokenRefresh(tok string) (time.Time, bool) {
	iat, exp, ok := tokenLifetime(tok)
	if !ok {
		return time.Time{}, false
	}
	return iat.Add(exp.Sub(iat) * 3 / 4), true
}

// kickTokenRefresh 通知刷新协程重新计算（订阅已应用）；首次调用时启动两个刷新协程（没有订阅的引擎不需要它们）。
func (e *Engine) kickTokenRefresh() {
	e.tokenRefreshOnce.Do(func() {
		go e.runTokenRefresher()
		go e.runSubscriptionRefresher()
	})
	select {
	case e.tokenRefreshKick <- struct{}{}:
	default:
	}
}

// runSubscriptionRefresher 每小时刷新一次订阅，随 daemonCtx 运行到引擎关闭。计时同 token 刷新：按实际时间判断，
// 系统休眠后不会再等满一个小时。失败只记日志，等下一次。
func (e *Engine) runSubscriptionRefresher() {
	last := tokenRefreshNow().Round(0) // Round(0) 去掉单调时钟读数，之后按墙上时间算
	for {
		interval := time.Duration(subRefreshIntervalNs.Load())
		timer := time.NewTimer(min(interval, tokenRefreshMaxWait))
		select {
		case <-e.daemonCtx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		// 差值为负说明系统时钟被往回调了，按到期处理，否则要等时钟追上来
		if d := tokenRefreshNow().Sub(last); d >= 0 && d < interval {
			continue
		}
		last = tokenRefreshNow().Round(0)
		e.mu.RLock()
		src := e.savedSubURL
		e.mu.RUnlock()
		if src == "" {
			continue
		}
		if _, _, err := e.loadAndApplySubscription(src, true); err != nil {
			log.Printf("[SUB] periodic refresh failed: %s; next attempt in %v", refreshErrReason(err), interval)
			continue
		}
		e.rotateRejectedSession()
	}
}

// refreshErrReason 是刷新失败写进日志的原因：拉取错误的原文带订阅地址（路径里含订阅标识），只给类别；
// “没有落地”的原文是本包自己写的，照实记。
func refreshErrReason(err error) string {
	if errors.Is(err, errRefreshSkipped) {
		return err.Error()
	}
	return subErrKind(err)
}

// sessionToken 返回决定换会话时刻、判断“token 换了没有”的那个 token：当前会话实际在用的；没有会话时是活动节点的。
// 后台刷新只更新活动 token，会话仍用建立时的那个：按活动 token 算，换会话时刻会被一再推迟，直到节点按到期硬断。
func (e *Engine) sessionToken() string {
	if s := e.sessionMgr.liveSession(); s != nil {
		return s.token
	}
	_, tok, _, _ := getActiveEdge()
	return tok
}

// rotateSession 关掉旧会话，让重连以活动节点的新 token 重建；edge 按 uid 归还同一隧道地址。
func (e *Engine) rotateSession() {
	log.Printf("[TOKEN] refreshed; rotating session to the new token")
	if e.sessionMgr != nil {
		e.sessionMgr.Reset()
	}
}

// rotateRejectedSession：会话已被 401 而活动 token 是另一个时换会话。401 回调每个会话只触发一次，那次刷新
// 失败的话，之后拿到新 token 也得有人换。
func (e *Engine) rotateRejectedSession() {
	s := e.sessionMgr.liveSession()
	if s == nil || s.authRejected.Load() == nil {
		return
	}
	if _, tok, _, _ := getActiveEdge(); tok != s.token {
		e.rotateSession()
	}
}

// runTokenRefresher 随 daemonCtx 运行到引擎关闭。
func (e *Engine) runTokenRefresher() {
	retry := tokenRefreshMinRetry()
	for {
		e.mu.RLock()
		src := e.savedSubURL
		e.mu.RUnlock()

		wait := tokenRefreshIdle
		at, signed := nextTokenRefresh(e.sessionToken())
		if signed && src != "" {
			wait = min(max(at.Sub(tokenRefreshNow()), 0), tokenRefreshMaxWait)
		}
		timer := time.NewTimer(wait)
		select {
		case <-e.daemonCtx.Done():
			timer.Stop()
			return
		case <-e.tokenRefreshKick:
			timer.Stop()
			retry = tokenRefreshMinRetry()
			continue
		case <-timer.C:
		}
		// 等待期间会话可能已经换过（重连时用了更新的 token），按现在的会话重新判断
		tok := e.sessionToken()
		at, signed = nextTokenRefresh(tok)
		if !signed || src == "" || tokenRefreshNow().Before(at) {
			continue // 尚未到刷新时刻（等待被截断为 tokenRefreshMaxWait）
		}
		// 定时刷新已经拿到还没到刷新点的新 token：直接换会话，不依赖此刻能连上订阅服务
		if _, active, _, _ := getActiveEdge(); active != tok {
			if next, ok := nextTokenRefresh(active); ok && tokenRefreshNow().Before(next) {
				retry = tokenRefreshMinRetry()
				e.rotateSession()
				continue
			}
		}
		applied, shared, err := e.loadAndApplySubscription(src, true)
		if err == nil && shared && !applied.FromCache {
			// 合并进了一次更早开始的导入（例如刚导入订阅时 Apply 的 kick 唤醒了本协程，那次拉取发生在 token 轮换之前）：
			// 它拿到的不一定是新 token，在途的那次已经结束，重拉一次即可，不必按失败退避。
			if _, curTok, _, _ := getActiveEdge(); curTok == tok {
				applied, _, err = e.loadAndApplySubscription(src, true)
			}
		}
		// Apply 会 kick 本协程；那是自己引起的，不是新订阅。不清掉的话下一轮会重置退避并立刻重拉（空转）。
		e.drainTokenRefreshKick()
		_, newTok, _, _ := getActiveEdge()
		var failure string
		switch {
		case err != nil:
			failure = refreshErrReason(err)
		case applied != nil && applied.FromCache:
			failure = "subscription service unreachable, only the cached copy is available" // 缓存里的 token 不是新签发的
		case newTok == tok:
			failure = "subscription still carries the old token"
		}
		if failure != "" {
			// 失败、来自缓存、token 未变都按退避重试，且不重置 retry；否则离线或订阅服务 5xx 时会空转。
			log.Printf("[TOKEN] refresh failed: %s; retry in %v", failure, retry)
			backoff := time.NewTimer(retry)
			select {
			case <-e.daemonCtx.Done():
				backoff.Stop()
				return
			case <-e.tokenRefreshKick:
				// 退避期间有新的订阅被应用（自己的 kick 已在上面清掉）：重置退避，立即按新状态重试
				backoff.Stop()
				retry = tokenRefreshMinRetry()
				continue
			case <-backoff.C:
			}
			retry = min(retry*2, tokenRefreshMaxRetry())
			continue
		}
		retry = tokenRefreshMinRetry()
		e.rotateSession()
	}
}

// drainTokenRefreshKick 丢弃挂起的 kick（刷新协程自己的 Apply 产生的）。
func (e *Engine) drainTokenRefreshKick() {
	select {
	case <-e.tokenRefreshKick:
	default:
	}
}

// claimRefresh 按 authRefreshMinInterval 限频：距 last 够久就记下现在并返回 true。
func (e *Engine) claimRefresh(last *time.Time) bool {
	e.authRefreshMu.Lock()
	defer e.authRefreshMu.Unlock()
	now := time.Now()
	if now.Sub(*last) < authRefreshMinInterval {
		return false
	}
	*last = now
	return true
}

// refreshForUnreachableNode：节点连不上，账户可能已经换到别的节点，先拉一次订阅；至多每分钟一次。
func (e *Engine) refreshForUnreachableNode() {
	e.mu.RLock()
	src := e.savedSubURL
	e.mu.RUnlock()
	if src == "" || !e.claimRefresh(&e.lastDownRefresh) {
		return
	}
	if _, _, err := e.loadAndApplySubscription(src, true); err != nil {
		log.Printf("[SUB] refresh for the unreachable node failed: %s", refreshErrReason(err))
	}
}

// refreshAfterConnectFailure：点“连接”拨不通节点。下次点“连接”不再复用上次导入的结果，并在后台拉一次订阅
// （本次启动结束后才落地）。
func (e *Engine) refreshAfterConnectFailure() {
	e.mu.Lock()
	e.subAppliedAt = time.Time{}
	e.mu.Unlock()
	go e.refreshForUnreachableNode()
}

// refreshAfterAuthFailure：edge 以 401 拒绝了当前 token（被吊销、过期、或订阅已更换）。立即重新拉取订阅换 token；
// 至多每分钟一次。订阅里的 token 与会话在用的不同就重置会话，以新 token 重建；相同则保持被拒状态，由重连节奏决定何时再试。
func (e *Engine) refreshAfterAuthFailure() {
	if !e.claimRefresh(&e.lastAuthRefresh) {
		go e.rotateRejectedSession() // 这里是在请求路径里回调的，不同步关会话
		return
	}
	e.mu.RLock()
	src := e.savedSubURL
	e.mu.RUnlock()
	if src == "" {
		return
	}
	go func() {
		oldTok := e.sessionToken() // 被拒的是会话在用的 token，定时刷新可能已经把活动 token 换掉了
		applied, _, err := e.loadAndApplySubscription(src, true)
		if err != nil {
			log.Printf("[TOKEN] refresh after authentication failure failed: %s", refreshErrReason(err))
			e.rotateRejectedSession() // 定时刷新可能早已拿到新 token
			return
		}
		if applied != nil && applied.FromCache {
			// 拿到的是缓存（订阅服务不可达），不能据此判断 token 是否被吊销，也不是新签发的 token；
			// 缓存的 Apply 产生的 kick 也不是新订阅，清掉以免刷新协程跳过退避立刻重拉。
			e.drainTokenRefreshKick()
			log.Printf("[TOKEN] refresh after authentication failure failed: subscription service unreachable, only the cached copy is available")
			e.rotateRejectedSession()
			return
		}
		if _, newTok, _, _ := getActiveEdge(); newTok != oldTok {
			log.Printf("[TOKEN] edge rejected the token; switched to the token from the refreshed subscription")
			if e.sessionMgr != nil {
				e.sessionMgr.Reset()
			}
			return
		}
		log.Printf("[TOKEN] edge rejected the token and the subscription still carries it (revoked, expired or suspended subscription)")
	}()
}
