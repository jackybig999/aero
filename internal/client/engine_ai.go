// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// AI 稳定通道（ADR-0017）：在 default 会话之外，再开一条 ai 会话（DATAGRAM capsule，流上可靠传输），
// AI 域名的 TCP 连接走它。节点必须在订阅里声明 capsule；ai 会话的任何问题都只让 ai 降级，不影响整条隧道。

// AI 通道状态（对外，界面据此显示）。
const (
	AIChannelOff         = "off"         // 用户关闭
	AIChannelUnsupported = "unsupported" // 当前节点没有声明 capsule（旧节点、或订阅不带 transports）
	AIChannelConnecting  = "connecting"  // 正在建立或重建
	AIChannelUp          = "up"          // 已建立
	AIChannelUnavailable = "unavailable" // 不可用（AI 新连接被拒绝，fail-closed），原因见 reason
)

// 重拨节奏（测试中会缩短）。
var (
	aiDialTimeout = 5 * time.Second
	aiRedialMin   = 2 * time.Second
	aiRedialMax   = 2 * time.Minute
)

const transportCap = "capsule"

// errSlotRemoved 表示拨号完成时该槽位已被自动回收（ADR-0025），拨到的连接已关闭，不是故障。
var errSlotRemoved = errors.New("ai slot removed by auto-scale")

// rSessionsEnv 可显式限制客户端的 ai 会话数上限（ADR-0023）。缺省（未设置）不限制：上限取 maxNodeRSessions，
// 实际条数完全由节点订阅里的 r_sessions 决定，用户无需配置；显式设置时取值钳到 1..maxNodeRSessions（设 1 可强制只用一条），
// 无法解析的值保守按 1（用户想限制但写错了，不放大）。
const rSessionsEnv = "AERO_R_SESSIONS"

// clientRSessions 读取客户端的 ai 会话数上限。
func clientRSessions() int {
	v := strings.TrimSpace(os.Getenv(rSessionsEnv))
	if v == "" {
		return maxNodeRSessions
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		log.Printf("[AI] ignoring %s=%q: not a number, using 1", rSessionsEnv, v)
		return 1
	}
	return clampRSessions(n)
}

// dialAIFn 在 sess（承载 default 会话的 Session）上建立第 idx 条 ai 会话并返回它分到的 IPv4 地址；可在测试中替换。
// idx 为 0 时不带 Aero-Class-Index（与旧节点兼容），大于 0 时带该请求头。
var dialAIFn = func(ctx context.Context, sess *Session, idx int) (IPPacketConn, netip.Addr, error) {
	if sess == nil || !sess.IsAlive() {
		return nil, netip.Addr{}, errNoPinnedSession
	}
	conn, prefixes, err := sess.DialIPClassIndex(ctx, classNameAI, idx)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	for _, p := range prefixes {
		if p.IsValid() && p.Addr().Is4() {
			if !tunPool.Contains(p.Addr()) {
				_ = conn.Close()
				return nil, netip.Addr{}, fmt.Errorf("ai session address %v is outside the tunnel pool %v", p.Addr(), tunPool)
			}
			return conn, p.Addr(), nil
		}
	}
	_ = conn.Close()
	return nil, netip.Addr{}, errors.New("ai session response has no valid IPv4 prefix")
}

// aiChannel 是引擎里与 ai 通道有关的状态。
type aiChannel struct {
	enabled atomic.Bool // 用户开关，默认开

	mu        sync.Mutex
	state     string
	reason    string
	mux       *ipMux                     // 当前隧道的复用层；节点不支持 capsule 或没有隧道时为 nil
	slots     int                        // 当前复用层要开的会话数（槽位 0..slots-1）；自动模式下随连接数增减，不超过 cap
	cap       int                        // 会话数上限：客户端上限与节点订阅 r_sessions 的较小者（ADR-0025）
	redialing map[redialKey]*redialToken // 正在重拨的槽位及其协程的令牌（每个复用层的每个槽位最多一个重拨协程）
}

// redialKey 标识一个重拨对象：某个复用层的某个槽位。
type redialKey struct {
	m   *ipMux
	idx int
}

// redialToken 标识一个重拨协程：协程退出时只删除自己登记的项，不会误删后来者。
type redialToken struct{ _ byte }

// publish 在 ctx 仍有效时把 m 登记为当前复用层（m 为 nil 表示当前隧道没有复用层）。
// 检查与登记在同一把锁内：Stop 先取消 ctx 再 resetAIState，迟到的重连协程要么在取消之前登记（随即被重置清掉），
// 要么看到 ctx 已取消而不登记，不会把新隧道的复用层覆盖掉。
func (a *aiChannel) publish(ctx context.Context, m *ipMux) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ctx.Err() != nil {
		return false
	}
	a.mux = m
	return true
}

// register 为 m 的槽位 idx 登记一个重拨协程；m 已失效或该槽位已有协程时返回 nil。
func (a *aiChannel) register(m *ipMux, idx int) *redialToken {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.mux != m {
		return nil
	}
	if a.redialing == nil {
		a.redialing = make(map[redialKey]*redialToken)
	}
	k := redialKey{m, idx}
	if _, running := a.redialing[k]; running {
		return nil
	}
	tok := &redialToken{}
	a.redialing[k] = tok
	return tok
}

// release 只在登记项仍是 tok 时删除它。
func (a *aiChannel) release(m *ipMux, idx int, tok *redialToken) {
	a.mu.Lock()
	k := redialKey{m, idx}
	if a.redialing[k] == tok {
		delete(a.redialing, k)
	}
	a.mu.Unlock()
}

// setUnavailable 记录 ai 不可用；用户开关已关闭时记为 off（拨号失败与 SetAIChannel(false) 并发时不显示不可用）。
// 多条链路时，只要还有链路在用，某一条失败不改变状态（仍是 up）；返回值只表示 m 是否仍是当前复用层。
// 持 a.mu 时读取 m 的链路状态（锁顺序 a.mu → m.mu，同 setUp）。
func (a *aiChannel) setUnavailable(m *ipMux, reason string, enabled bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.mux != m {
		return false
	}
	if !enabled {
		a.state, a.reason = AIChannelOff, ""
		return true
	}
	if m.AIAvailable() {
		return true
	}
	a.state, a.reason = AIChannelUnavailable, reason
	return true
}

// setUp 只在链路确实存在时写 up：链路在接入后、写状态之前就失败时，由 aiLinkLost 记为不可用，这里不能盖掉。
// 持 a.mu 时读取 m 的链路状态（锁顺序 a.mu → m.mu；ipMux 从不在持 m.mu 时回调引擎）。
func (a *aiChannel) setUp(m *ipMux) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.mux != m || !m.AIAvailable() {
		return false
	}
	a.state, a.reason = AIChannelUp, ""
	return true
}

// set 无条件写状态：只用于没有复用层的场景（节点不支持、用户关闭且没有隧道）。
func (a *aiChannel) set(state, reason string) {
	a.mu.Lock()
	a.state, a.reason = state, reason
	a.mu.Unlock()
}

// setFor 只在 m 仍是当前复用层时写状态：Stop、重连之后，旧复用层的协程不能覆盖新隧道的状态。
func (a *aiChannel) setFor(m *ipMux, state, reason string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.mux != m {
		return false
	}
	a.state, a.reason = state, reason
	return true
}

// retire 在 m 仍是当前复用层时撤销它并清空状态；无论如何都不再把它当作重拨对象。
func (a *aiChannel) retire(m *ipMux) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.mux == m {
		a.mux = nil
		a.slots = 0
		a.state, a.reason = "", ""
	}
	for k := range a.redialing {
		if k.m == m {
			delete(a.redialing, k)
		}
	}
}

func (a *aiChannel) snapshot() (state, reason string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state, a.reason
}

// AIChannel 返回 AI 稳定通道的状态与原因（隧道未建立时状态为空）。
func (e *Engine) AIChannel() (state, reason string) { return e.ai.snapshot() }

// AIChannelEnabled 返回用户开关。
func (e *Engine) AIChannelEnabled() bool { return e.ai.enabled.Load() }

// SetAIChannel 打开或关闭 AI 稳定通道，对正在运行的隧道立即生效。
// 关闭后所有 TCP 都走 default 会话；已经建立在 ai 会话上的连接因源地址改变会中断，这是用户的显式操作。
func (e *Engine) SetAIChannel(enabled bool) {
	e.ai.enabled.Store(enabled)
	e.ai.mu.Lock()
	m := e.ai.mux
	e.ai.mu.Unlock()
	if m == nil { // 没有隧道，或节点不支持：下次建立隧道时按开关决定
		if !enabled {
			if st, _ := e.ai.snapshot(); st != "" {
				e.ai.set(AIChannelOff, "")
			}
		}
		return
	}
	if !enabled {
		e.aiCls.enabled.Store(false)
		m.DetachAI()
		e.ai.setFor(m, AIChannelOff, "")
		return
	}
	e.aiCls.enabled.Store(true)
	if !m.AIAvailable() {
		e.ai.setFor(m, AIChannelConnecting, "")
		e.startAIRedial(m, 0, 0) // 槽位 0 接入后会带起其余槽位
	}
}

// aiSlotCount 返回当前隧道要开的 ai 会话数：客户端上限与节点订阅里 r_sessions 的较小者，至少 1。
func (e *Engine) aiSlotCount() int {
	node := 1
	e.mu.RLock()
	if e.appliedSub != nil {
		if srv, ok := findActiveServer(e.appliedSub, e.activeAddr); ok {
			node = clampRSessions(srv.RSessions)
		}
	}
	e.mu.RUnlock()
	return min(clientRSessions(), node)
}

// activeNodeSupports 报告当前节点是否在订阅里声明了某种传输方式。
func (e *Engine) activeNodeSupports(transport string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.appliedSub == nil {
		return false
	}
	srv, ok := findActiveServer(e.appliedSub, e.activeAddr)
	return ok && slices.Contains(srv.Transports, transport)
}

// wrapAI 在 default 会话 d 之外按需接入 ai 会话，返回交给数据泵的连接：
// 节点支持 capsule 时是复用层，否则原样返回 d（零额外开销，行为与引入 ai 通道之前完全一致）。
// ai 会话建立失败不影响隧道：状态记为 unavailable，后台按退避重试。调用方不得持有 e.mu 或 lifecycleMu 以外的长锁。
func (e *Engine) wrapAI(ctx context.Context, d IPPacketConn, prefix netip.Prefix) IPPacketConn {
	if e.sessionMgr == nil || !e.activeNodeSupports(transportCap) {
		if !e.ai.publish(ctx, nil) { // 隧道建立已被取消（Stop）：不碰状态
			return d
		}
		if e.ai.enabled.Load() {
			e.ai.set(AIChannelUnsupported, "")
		} else {
			e.ai.set(AIChannelOff, "")
		}
		if meter := newFlowMeter(e.dnsNameOf); meter != nil {
			return &meterConn{IPPacketConn: d, meter: meter}
		}
		return d
	}
	m := newIPMux(d, prefix.Addr(), e.aiCls)
	m.meter = newFlowMeter(e.dnsNameOf)
	// 此刻刚建立完 default 会话（调用方串行），管理器里记着的就是承载它的 Session；绑定后不再读管理器。
	// 在 publish 之前设置：重拨协程经 publish 的锁才能看到复用层。
	m.carrier = e.sessionMgr.pinnedSession()
	m.SetAIDownHandler(func(idx int, err error) { e.aiLinkLost(m, idx, err) })
	if !e.ai.publish(ctx, m) { // 已取消：不登记也不拨号，交给调用方的中止路径关闭
		return m
	}
	capN := e.aiSlotCount()
	slots := capN                                     // 连上时按上限开满；空闲久了由自动增减回收（ADR-0025）
	auto := autoRSessionsEnabled() && capN > autoMinR // 上限不超过回收下限时没有可回收的
	e.ai.mu.Lock()
	if e.ai.mux == m {
		e.ai.slots, e.ai.cap = slots, capN
	}
	e.ai.mu.Unlock()
	if auto { // 控制协程在槽位 0 接入前、用户开关关闭时自己跳过，所以这里无条件启动：首拨失败后靠重拨恢复、隧道建立后再打开通道也都会生效
		e.startAIAutoScale(m)
	}
	if !e.ai.enabled.Load() {
		e.aiCls.enabled.Store(false)
		e.ai.setFor(m, AIChannelOff, "")
		return m
	}
	e.aiCls.enabled.Store(true)
	e.ai.setFor(m, AIChannelConnecting, "")
	tr := e.startTr.Load()
	if err := e.dialAIOnce(ctx, m, 0); err != nil {
		reason, _ := aiReason(err)
		tr.note("ai=failed(%s)", reason)
		e.aiDialFailed(m, 0, err)
	} else {
		tr.note("ai=up")
		e.aiAttached(m)
		e.startAIExtraSlots(m)
		tr.note("ai_slots=%d ai_cap=%d auto=%v", slots, capN, auto)
	}
	return m
}

// aiAttached 在 ai 会话接入后更新状态。用户开关可能在拨号期间被关闭：先写状态再复查，
// 无论与 SetAIChannel(false) 怎样交错，最终都是“已断开且状态为 off”。
func (e *Engine) aiAttached(m *ipMux) {
	if !e.ai.enabled.Load() {
		m.DetachAI()
		e.ai.setFor(m, AIChannelOff, "")
		return
	}
	e.ai.setUp(m)
	if !e.ai.enabled.Load() {
		m.DetachAI()
		e.ai.setFor(m, AIChannelOff, "")
	}
}

// retireAIConn 在隧道建立中止时撤销（若是）复用层，避免它占着当前复用层的位置。
func (e *Engine) retireAIConn(conn IPPacketConn) {
	if m, ok := conn.(*ipMux); ok {
		e.ai.retire(m)
	}
}

// dialAIOnce 建立一次第 idx 条 ai 会话并接入复用层。
func (e *Engine) dialAIOnce(ctx context.Context, m *ipMux, idx int) error {
	dctx, cancel := context.WithTimeout(ctx, aiDialTimeout)
	defer cancel()
	conn, addr, err := dialAIFn(dctx, m.carrier, idx)
	if err != nil {
		return err
	}
	e.ai.mu.Lock()
	stale := idx > 0 && (e.ai.mux != m || idx >= e.ai.slots)
	e.ai.mu.Unlock()
	if stale { // 拨号期间槽位被自动回收：不接入（接入再撤下会让刚固定上去的流收到 RST）
		_ = conn.Close()
		return errSlotRemoved
	}
	return m.AttachAI(idx, conn, addr)
}

// startAIExtraSlots 为槽位 1..slots-1 各启动一个后台拨号协程（并发建立）。槽位 0 接入成功后调用；
// 重复调用无害：已有协程的槽位不会再起，已接入的槽位协程一进循环就退出。
func (e *Engine) startAIExtraSlots(m *ipMux) {
	e.ai.mu.Lock()
	n := e.ai.slots
	if e.ai.mux != m {
		n = 0
	}
	e.ai.mu.Unlock()
	for idx := 1; idx < n; idx++ {
		e.startAIRedial(m, idx, 0)
	}
}

// aiReason 把拨号错误归为状态里的原因码。permanent 表示重试没有意义（类别被拒绝、传输方式不符），
// 需等到下次建立隧道时再试。
func aiReason(err error) (reason string, permanent bool) {
	var rej *EdgeRejectError
	switch {
	case errors.Is(err, ErrTransportMismatch):
		return "CLIENT_TRANSPORT_MISMATCH", true
	case errors.As(err, &rej):
		switch rej.Code {
		case "class_not_allowed":
			return "EDGE_CLASS_NOT_ALLOWED", true
		case "unsupported_class":
			return "EDGE_UNSUPPORTED_CLASS", true
		case "unsupported_class_index": // 序号被节点拒绝：只丢掉该槽位，ai 类整体不受影响（见 aiSlotIsolated）
			return "EDGE_UNSUPPORTED_CLASS_INDEX", true
		case "connection_limit_exceeded", "address_pool_exhausted", "connect_ip_disabled":
			return "EDGE_" + upperSnake(rej.Code), false
		}
		if rej.AuthFailure() {
			return "EDGE_AUTH", false
		}
		return fmt.Sprintf("EDGE_HTTP_%d", rej.Status), false
	}
	return "AI_DIAL_FAILED", false
}

// aiSlotIsolated 报告该错误只影响出错的那个槽位，不应改变 ai 通道整体状态。
func aiSlotIsolated(err error) bool {
	var rej *EdgeRejectError
	return errors.As(err, &rej) && rej.Code == "unsupported_class_index"
}

func upperSnake(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
	}
	return string(b)
}

// aiDialFailed 记录第 idx 条 ai 会话建立失败：没有任何链路可用时状态为 unavailable（只剩部分槽位失败时状态不变）；
// 非永久性错误则按槽位后台重试。
func (e *Engine) aiDialFailed(m *ipMux, idx int, err error) {
	reason, permanent := aiReason(err)
	log.Printf("[AI] session %d dial failed (reason=%s, permanent=%v): %v", idx, reason, permanent, err)
	if aiSlotIsolated(err) { // 只丢掉该槽位：不写状态，也不重拨
		return
	}
	if !e.ai.setUnavailable(m, reason, e.ai.enabled.Load()) { // 复用层已失效（Stop、重连）：不写状态、不重拨
		return
	}
	if permanent || !e.ai.enabled.Load() {
		return
	}
	e.startAIRedial(m, idx, aiRedialMin)
}

// aiLinkLost 是复用层的回调：第 idx 条 ai 会话在运行中失败。
func (e *Engine) aiLinkLost(m *ipMux, idx int, err error) {
	e.ai.mu.Lock()
	current := e.ai.mux == m
	e.ai.mu.Unlock()
	if !current || !e.ai.enabled.Load() {
		return
	}
	e.aiDialFailed(m, idx, err)
}

// startAIRedial 为复用层 m 的槽位 idx 启动后台拨号/重拨（同一个槽位同一时刻只有一个协程）。first 是第一次尝试前的等待。
func (e *Engine) startAIRedial(m *ipMux, idx int, first time.Duration) {
	tok := e.ai.register(m, idx)
	if tok == nil { // m 已失效，或该槽位已有协程在重拨
		return
	}
	go func() {
		defer e.ai.release(m, idx, tok)
		// 拨号随复用层关闭而取消：Stop 之后不必再等 aiDialTimeout。
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-m.closeCh:
				cancel()
			case <-ctx.Done():
			}
		}()
		wait, backoff := first, aiRedialMin
		for {
			if wait > 0 {
				select {
				case <-m.closeCh:
					return
				case <-time.After(wait/2 + rand.N(wait/2+1)): // 抖动：避免节点重启后大量客户端同时重拨
				}
			}
			select {
			case <-m.closeCh:
				return
			default:
			}
			e.ai.mu.Lock()
			current := e.ai.mux == m
			within := idx < e.ai.slots // 自动回收（ADR-0025）后超出当前条数的槽位不再拨
			e.ai.mu.Unlock()
			if !current || !within || !e.ai.enabled.Load() || m.AILinkUp(idx) {
				return
			}
			err := e.dialAIOnce(ctx, m, idx)
			if errors.Is(err, errSlotRemoved) {
				return
			}
			if err == nil {
				// 先放开单飞再复查：拨号成功到这里之间新链路若已失败，aiLinkLost 看到“正在重拨”会直接返回，
				// 不放开就会永远断着。放开用本协程的令牌，之后 defer 里的 release 不会误删后来者的登记。
				e.ai.release(m, idx, tok)
				if !m.AILinkUp(idx) {
					e.startAIRedial(m, idx, aiRedialMin)
					return
				}
				e.aiAttached(m)
				if idx == 0 { // 槽位 0 起来之后才带起其余槽位（0 先失败再恢复的情形也在这里补上）
					e.startAIExtraSlots(m)
				}
				return
			}
			reason, permanent := aiReason(err)
			log.Printf("[AI] session %d redial failed (reason=%s, permanent=%v): %v", idx, reason, permanent, err)
			if aiSlotIsolated(err) {
				return
			}
			if !e.ai.setUnavailable(m, reason, e.ai.enabled.Load()) || permanent || !e.ai.enabled.Load() {
				return
			}
			wait = backoff
			backoff = min(backoff*2, aiRedialMax)
		}
	}()
}

// resetAIState 在隧道释放时清除 ai 通道的运行状态（保留用户开关）。
func (e *Engine) resetAIState() {
	e.ai.mu.Lock()
	e.ai.mux = nil
	e.ai.slots = 0
	e.ai.cap = 0
	e.ai.state, e.ai.reason = "", ""
	e.ai.redialing = nil
	e.ai.mu.Unlock()
}

// dnsNameOf 把远端地址反查成最近解析过的域名（只用于日志）。
func (e *Engine) dnsNameOf(a netip.Addr) string {
	if e.dnsHandler == nil {
		return ""
	}
	return e.dnsHandler.NameOf(a)
}

// meterConn 给没有复用层的连接（节点不支持 capsule）加上逐连接监控：所有流量都走 default，路径记为 D。
type meterConn struct {
	IPPacketConn
	meter *flowMeter
}

func (c *meterConn) ReadPacket(b []byte) (int, error) {
	n, err := c.IPPacketConn.ReadPacket(b)
	if err == nil {
		c.meter.down(b[:n])
	}
	return n, err
}

func (c *meterConn) WritePacket(b []byte) ([]byte, error) {
	c.meter.up(b, "D")
	return c.IPPacketConn.WritePacket(b)
}

func (c *meterConn) Close() error {
	defer c.meter.stop()
	return c.IPPacketConn.Close()
}
