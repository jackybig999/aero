// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"time"
)

// 断线恢复（M2-9）：CONNECT-IP 数据泵断开（网络切换、edge 重启、故障切换、NAT 变化）后，
// 带退避重新建立隧道并恢复数据泵。路由与 TUN 保持不变，断线期间流量不会从物理网卡漏出；
// edge 按 token 粘性分配地址，地址通常不变，变化时只替换 TUN 地址（tunHost.SetIPv4，路由保持）。

var (
	reconnectMinBackoff  = 500 * time.Millisecond
	reconnectMaxBackoff  = 15 * time.Second
	reconnectDialTimeout = 8 * time.Second
)

var errReconnectAborted = errors.New("engine stopped during reconnect")

// startReconnector 注册数据泵断线回调并启动重连协程；协程随 ctx（rootCtx）退出。
func (e *Engine) startReconnector(ctx context.Context, stack *StackEngine, host tunHost, prefix netip.Prefix) {
	trigger := make(chan struct{}, 1)
	stack.SetOnDisconnect(func(err error) {
		if ctx.Err() != nil {
			return
		}
		log.Printf("[ENGINE] tunnel down (%v); reconnecting", err)
		select {
		case trigger <- struct{}{}:
		default:
		}
	})
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-trigger:
			}
			backoff := reconnectMinBackoff
			for {
				p, err := e.reconnectOnce(ctx, stack, host, prefix)
				if err == nil {
					prefix = p
					e.clearDeviceKickedError()
					log.Printf("[ENGINE] tunnel restored (%s)", prefix)
					break
				}
				if ctx.Err() != nil || errors.Is(err, errReconnectAborted) {
					return
				}
				if errors.Is(err, ErrDeviceKicked) {
					// 被同用户较新设备顶替：停止自动重连（再拨会反过来顶掉别的设备），等用户手动重连解除熔断。
					e.setDeviceKickedError()
					log.Printf("[ENGINE] reconnect paused: %v", err)
					if !waitDeviceKickCleared(ctx) {
						return
					}
					backoff = reconnectMinBackoff
					continue
				}
				// 抖动避免 edge 重启后大量客户端同时重连
				wait := backoff/2 + rand.N(backoff/2+1)
				if rej, ok := asRejection(err); ok {
					wait = e.rejectionWait(ctx, rej, wait)
				}
				log.Printf("[ENGINE] reconnect failed: %v; retry in ~%v", err, wait)
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
				backoff = min(backoff*2, reconnectMaxBackoff)
			}
		}
	}()
}

// reconnectOnce 拨号不持锁（不阻塞 Stop）；切换时持 lifecycleMu 并确认引擎仍在运行，
// 否则关闭新连接。返回新的地址前缀。
func (e *Engine) reconnectOnce(ctx context.Context, stack *StackEngine, host tunHost, cur netip.Prefix) (netip.Prefix, error) {
	dctx, cancel := context.WithTimeout(ctx, reconnectDialTimeout)
	conn, prefixStr, err := dialIPFn(dctx, e.sessionMgr)
	cancel()
	if err != nil {
		return cur, err
	}
	e.attachGameHook(conn)
	p, err := netip.ParsePrefix(prefixStr)
	if err == nil {
		p, err = tunAddress(p)
	}
	if err != nil {
		_ = conn.Close()
		return cur, fmt.Errorf("assigned prefix %q: %w", prefixStr, err)
	}

	// ai 会话在持锁之前建立（最长 aiDialTimeout），不阻塞 Stop；中止路径关闭的是复用层，两个会话一起关。
	conn = e.wrapAI(ctx, conn, p)

	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()
	e.mu.RLock()
	curStack := e.stackEngine
	e.mu.RUnlock()
	if ctx.Err() != nil || !e.running.Load() || curStack != stack {
		e.retireAIConn(conn)
		_ = conn.Close()
		return cur, errReconnectAborted
	}
	if p != cur {
		if err := host.SetIPv4(p); err != nil {
			e.retireAIConn(conn)
			_ = conn.Close()
			return cur, fmt.Errorf("update TUN address to %s: %w", p, err)
		}
	}
	if err := stack.RestartWithConn(conn); err != nil {
		e.retireAIConn(conn) // RestartWithConn 失败时没有人接管 conn：关闭它（含 ai 会话），不留泄漏
		_ = conn.Close()
		return p, err
	}
	return p, nil
}

// 被 edge 明确拒绝时的重试节奏（C1 §5）：
//   - 401：换 token（refreshAfterAuthFailure）；两次尝试至少间隔 authRetryMin，保证每分钟少于 5 次，
//     不触发 edge 的防爆破封禁（5 次/分钟 → 封禁 15 分钟）；
//   - 429：按 Retry-After 等待；
//   - 节点不可用（关闭 CONNECT-IP、地址池耗尽、连接数满）：至少等待 nodeUnavailableRetry。
const (
	authRetryMin           = 15 * time.Second
	accountBlockedRetry    = time.Minute // 超额/停用：等续费，不再 15 秒一次打节点（ADR-0022）
	nodeUnavailableRetry   = time.Minute
	nodeUnavailableCooling = 10 * time.Minute // 不可用节点在此期间不作为换节点的候选
)

// markNodeUnavailable 记录节点暂不可用；nodeUnavailable 报告是否仍在冷却期。
func (e *Engine) markNodeUnavailable(addr string) {
	if addr == "" {
		return
	}
	e.unavailableMu.Lock()
	defer e.unavailableMu.Unlock()
	if e.unavailableNodes == nil {
		e.unavailableNodes = make(map[string]time.Time)
	}
	now := time.Now()
	for a, until := range e.unavailableNodes {
		if now.After(until) {
			delete(e.unavailableNodes, a)
		}
	}
	e.unavailableNodes[addr] = now.Add(nodeUnavailableCooling)
}

func (e *Engine) nodeUnavailable(addr string) bool {
	e.unavailableMu.Lock()
	defer e.unavailableMu.Unlock()
	until, ok := e.unavailableNodes[addr]
	return ok && time.Now().Before(until)
}

func (e *Engine) rejectionWait(ctx context.Context, r *EdgeRejectError, wait time.Duration) time.Duration {
	e.setRejection(r)
	switch {
	case r.AccountBlocked():
		e.refreshAfterAuthFailure() // 每分钟至多一次；续费后新订阅/新状态生效即可重连
		return max(wait, accountBlockedRetry)
	case r.AuthFailure():
		e.refreshAfterAuthFailure()
		return max(wait, authRetryMin)
	case r.Status == http.StatusTooManyRequests:
		return max(wait, r.RetryAfter, authRetryMin)
	case r.NodeUnavailable():
		// 本节点不能提供服务：记入冷却名单并换到其他可达节点；换成功则立即重连
		e.mu.RLock()
		cur, sentinel := e.activeAddr, e.sentinel
		e.mu.RUnlock()
		e.markNodeUnavailable(cur)
		if sentinel != nil && sentinel.failover(ctx) {
			return reconnectMinBackoff
		}
		return max(wait, nodeUnavailableRetry)
	}
	return wait
}

// setDeviceKickedError 把“被较新设备顶替”写入最后错误，界面据此提示手动重连。
func (e *Engine) setDeviceKickedError() {
	e.lastErrMu.Lock()
	e.lastErr = ErrDeviceKicked.Error()
	e.lastErrCode = "EDGE_DEVICE_LIMIT"
	e.lastErrMu.Unlock()
	if f := e.onDeviceKicked.Load(); f != nil {
		(*f)() // 通知界面（如刷新托盘图标）：熔断发生时没有别的事件会触发刷新
	}
}

// SetOnDeviceKicked 登记熔断发生时的回调（在重连协程里调用，须快速返回、不得阻塞）；nil 取消。
func (e *Engine) SetOnDeviceKicked(f func()) {
	if f == nil {
		e.onDeviceKicked.Store(nil)
		return
	}
	e.onDeviceKicked.Store(&f)
}

// clearDeviceKickedError 在重连成功后清掉遗留的“被顶替”错误；其他错误码不动。
func (e *Engine) clearDeviceKickedError() {
	e.lastErrMu.Lock()
	if e.lastErrCode == "EDGE_DEVICE_LIMIT" {
		e.lastErr = ""
		e.lastErrCode = ""
	}
	e.lastErrMu.Unlock()
}

// deviceKickPoll 是等待熔断解除时的检查间隔。
const deviceKickPoll = 500 * time.Millisecond

// waitDeviceKickCleared 阻塞到熔断被解除（用户手动启动）；ctx 结束返回 false。
func waitDeviceKickCleared(ctx context.Context) bool {
	t := time.NewTicker(deviceKickPoll)
	defer t.Stop()
	for DeviceKicked() {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
		}
	}
	return true
}
