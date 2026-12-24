// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"errors"
	"log"
	"math/rand/v2"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

var backoffDurations = []time.Duration{
	10 * time.Second,
	30 * time.Second,
	60 * time.Second,
	120 * time.Second,
}

// nodeSentinel 节点健康哨兵，负责定期探活及故障自动转移
type nodeSentinel struct {
	engine           *Engine
	wakeupCh         chan struct{}
	failureCount     int
	failureHost      string // failureCount 是对哪个节点计的（受 mu 保护）
	backoffIdx       int
	mu               sync.Mutex
	dialFn           func(ctx context.Context, cfg *TransportConfig) (*Client, error)
	checkInterval    time.Duration
	backoffDurations []time.Duration
	lastRTT          atomic.Int64

	// failoverMu 串行化故障转移：哨兵与重连协程（engine_reconnect.go）都会调用 failover，
	// 同时对同一活动节点做切换会互相覆盖。
	failoverMu sync.Mutex
	// unreachableMsg 是哨兵写入引擎 lastErr 的文案（受 mu 保护）；空表示哨兵没有设置错误。
	unreachableMsg string

	// pingFn 在现有数据会话上做一次往返；suspectInterval 是探活失败后的复查间隔。
	pingFn          func(ctx context.Context, addr string) (rtt time.Duration, known bool, err error)
	suspectInterval time.Duration

	// 切回主节点的状态（failoverMu 保护）。failbackEvery 是基础间隔；failbackWait 是当前间隔，
	// 主节点拨不通或刚切回就又掉线时翻倍；primaryProbed 是上次拨主节点（或发现切到备用）的时间。
	failbackEvery time.Duration
	failbackWait  time.Duration
	primaryProbed time.Time
	switchedBack  time.Time
	primaryOK     int
	primaryHost   string // primaryOK 数的是哪个主节点
}

const (
	// sentinelPingTimeout：会话往返超过这个时间就改用独立拨号确认。
	sentinelPingTimeout = 3 * time.Second
	// sentinelSuspectInterval：探活失败后的复查间隔。一次失败的探活要先后等会话往返和独立拨号两次超时，
	// 缩短复查间隔使判定节点故障的总用时不比原来长。
	sentinelSuspectInterval = 3 * time.Second
)

// unreachableErrText 全部候选节点不可用时展示的错误；数据面保持，由重连协程负责恢复会话。
const unreachableErrText = "no reachable node: all candidates failed, retrying with backoff"

// LastRTT 获取最近一次探活 RTT
func (s *nodeSentinel) LastRTT() time.Duration {
	return time.Duration(s.lastRTT.Load())
}

// newNodeSentinel 创建节点健康哨兵
func newNodeSentinel(e *Engine) *nodeSentinel {
	return &nodeSentinel{
		engine:           e,
		wakeupCh:         make(chan struct{}, 1),
		checkInterval:    10 * time.Second,
		backoffDurations: backoffDurations,
		dialFn:           Dial,
		pingFn:           e.pingSession,
		suspectInterval:  sentinelSuspectInterval,
		failbackEvery:    time.Minute,
	}
}

// pingSession 在到 addr 所在主机的当前数据会话上做一次往返。known=false 表示没有可用会话；不会触发拨号。
// 必须是往返：只看“有没有收到包”发现不了上行单向丢包（节点的保活和重传仍在到达）。
func (e *Engine) pingSession(ctx context.Context, addr string) (time.Duration, bool, error) {
	sess := e.sessionMgr.liveSession()
	if sess == nil || echOverrideKey(sess.addr) != echOverrideKey(addr) { // 只比主机名：端口跳频后端口可能不同
		return 0, false, nil
	}
	rtt, err := sess.Ping(ctx)
	return rtt, true, err
}

// wakeup 重置退避并唤醒探活循环
func (s *nodeSentinel) wakeup() {
	s.mu.Lock()
	s.failureCount = 0
	s.backoffIdx = 0
	s.mu.Unlock()

	select {
	case s.wakeupCh <- struct{}{}:
	default:
	}
}

// run 哨兵后台主循环
func (s *nodeSentinel) run(ctx context.Context) {
	interval := s.checkInterval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wakeupCh:
			s.mu.Lock()
			s.failureCount = 0
			s.backoffIdx = 0
			s.mu.Unlock()
			ticker.Reset(interval)
		case <-ticker.C:
		}

		if !s.check(ctx) {
			return
		}

		nextDuration := s.nextInterval(interval)
		ticker.Reset(nextDuration)
	}
}

// nextInterval 返回下一次探活的间隔：没有退避时用 base，否则取 backoffDurations[backoffIdx]（封顶于最后一档）。
func (s *nodeSentinel) nextInterval(base time.Duration) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.backoffIdx <= 0 {
		if s.failureCount > 0 && s.failureCount < 3 && s.suspectInterval > 0 {
			return min(base, s.suspectInterval)
		}
		return base
	}
	durations := s.backoffDurations
	if len(durations) == 0 {
		durations = backoffDurations
	}
	idx := s.backoffIdx
	if idx >= len(durations) {
		idx = len(durations) - 1
	}
	return durations[idx]
}

// check 执行一轮健康检查。返回 false 仅表示 ctx 已取消（哨兵应退出）；
// 全部候选节点不可用时不停止引擎：数据面与 TUN 保持，记录可见错误并按 backoffDurations 退避后重试。
func (s *nodeSentinel) check(ctx context.Context) bool {
	probed := s.activeHost()
	if s.isCurrentNodeHealthy(ctx) {
		s.mu.Lock()
		s.failureCount = 0
		s.backoffIdx = 0
		s.mu.Unlock()
		s.clearUnreachable()
		s.failback(ctx)
		return true
	}

	s.mu.Lock()
	if s.failureHost != probed { // 节点换过了（订阅刷新、手动切换）：上一个节点的失败不算到它头上
		s.failureHost = probed
		s.failureCount = 0
		s.backoffIdx = 0
	}
	s.failureCount++
	count := s.failureCount
	s.mu.Unlock()

	log.Printf("[SENTINEL] Current node health check failed (%d/3)", count)

	if count >= 3 {
		// 账户可能已被换到别的节点：先刷新订阅，换过去了就不再在候选里找（否则会从新节点上切走）
		s.engine.refreshForUnreachableNode()
		if s.activeHost() != probed { // 本次刷新或别处已经换了节点
			s.mu.Lock()
			s.failureCount = 0
			s.backoffIdx = 0
			s.mu.Unlock()
			s.clearUnreachable()
			return ctx.Err() == nil
		}
		if s.failover(ctx) {
			s.clearUnreachable()
		} else {
			if ctx.Err() != nil {
				return false
			}
			log.Printf("[SENTINEL] all candidate nodes failed, keeping data plane and retrying with backoff")
			s.reportUnreachable(ctx)
		}
	}
	return ctx.Err() == nil
}

// activeHost 返回活动节点的主机名（按主机名比：同一节点换端口不算换节点）。
func (s *nodeSentinel) activeHost() string {
	s.engine.mu.RLock()
	defer s.engine.mu.RUnlock()
	return echOverrideKey(s.engine.activeAddr)
}

// reportUnreachable 把“无可用节点”写入引擎状态（UI 可见）；引擎未运行或已停止时不写，避免覆盖 Stop 清空的状态。
func (s *nodeSentinel) reportUnreachable(ctx context.Context) {
	e := s.engine
	if !e.running.Load() {
		return
	}
	e.SetLastError(unreachableErrText)
	s.mu.Lock()
	s.unreachableMsg = unreachableErrText
	s.mu.Unlock()
	// 与 stopLocked 竞争：若期间已停止，撤销刚写入的错误
	if ctx.Err() != nil || !e.running.Load() {
		s.clearUnreachable()
	}
}

// clearUnreachable 清除哨兵自己写入的错误；别处（如重连协程的 edge 拒绝）写入的错误不动。
func (s *nodeSentinel) clearUnreachable() {
	s.mu.Lock()
	msg := s.unreachableMsg
	s.unreachableMsg = ""
	s.mu.Unlock()
	if msg == "" {
		return
	}
	e := s.engine
	e.lastErrMu.Lock()
	if e.lastErr == msg && e.lastErrCode == "CONNECT_ERROR" {
		e.lastErr = ""
		e.lastErrCode = ""
	}
	e.lastErrMu.Unlock()
}

// isPassiveHealthy 检查当前连接是否被动健康（连接正常且最后活跃在 15s 内）
func isPassiveHealthy(addr string, pool ISessionPool) bool {
	if addr == "" || pool == nil {
		return false
	}
	if checker, ok := pool.(interface{ IsPassiveHealthy(addr string) bool }); ok {
		return checker.IsPassiveHealthy(addr)
	}
	sp, ok := pool.(*SessionPool)
	if !ok || sp == nil {
		return false
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()

	client, ok := sp.clients[addr]
	if !ok || client == nil {
		return false
	}
	if client.conn != nil && client.conn.Context().Err() != nil {
		return false
	}
	last := client.lastActive.Load()
	if last <= 0 {
		return false
	}
	return time.Since(time.UnixMilli(last)) <= 15*time.Second
}

// isCurrentNodeHealthy 判定当前节点健康状态：有数据会话时在它上面做一次往返，否则看会话池；
// 都判不了健康时才发起独立轻量 Dial 探活（每次探活都是一次完整握手，连接正常时不应发生）。
func (s *nodeSentinel) isCurrentNodeHealthy(ctx context.Context) bool {
	// 地址、SNI、ECH、IP 在同一把锁里取：分开取时中途切换节点会拼出“A 的地址 + B 的 ECH”，节点名明文外泄
	s.engine.mu.RLock()
	addr := s.engine.activeAddr
	sni := s.engine.activeSNI
	pool := s.engine.sessionPool
	var ech []byte
	var ip net.IP
	var altPorts []int
	if sub := s.engine.appliedSub; sub != nil {
		ech = echForAddr(sub.ECHConfigs, addr)
		ip = lookupAppliedIPLocked(sub, addr)
		altPorts = sub.AltPorts[addr]
	}
	s.engine.mu.RUnlock()

	if addr == "" {
		return false
	}

	// 1. 有数据会话：在它上面做一次往返（不新建连接）；没有会话时退回会话池（最后活跃在 15s 内且连接正常）
	if s.pingFn != nil {
		pingCtx, pingCancel := context.WithTimeout(ctx, sentinelPingTimeout)
		rtt, known, err := s.pingFn(pingCtx, addr)
		pingCancel()
		if known && err == nil {
			s.lastRTT.Store(rtt.Nanoseconds())
			return true
		}
		if !known && isPassiveHealthy(addr, pool) {
			return true
		}
	}

	// 2. 主动探活：独立轻量 Dial。订阅里没记下 IP 或 ECH 时退回活动 edge 的值（仅当它指向同一主机）
	if edgeAddr, _, _, edgeIP := getActiveEdge(); echOverrideKey(edgeAddr) == echOverrideKey(addr) {
		if ip == nil {
			ip = edgeIP
		}
		if ech == nil {
			ech = getActiveEdgeECH()
		}
	}
	cfg := DefaultTransportConfig(addr, sni)
	cfg.ECHConfigList = ech // 探活也要带 ECH，否则节点名会明文出现在 SNI 里
	// 带上备用端口：订阅刷新会把地址写回缺省端口，只能走备用端口的健康节点不能因此被判故障
	cfg.AltPorts = altPorts
	if ip != nil {
		port := 443
		if _, portStr, err := net.SplitHostPort(addr); err == nil {
			if p, perr := strconv.Atoi(portStr); perr == nil && p > 0 {
				port = p
			}
		}
		cfg.RemoteUDPAddr = &net.UDPAddr{IP: ip, Port: port}
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	dial := s.dialFn
	if dial == nil {
		dial = Dial
	}

	start := time.Now()
	client, err := dial(probeCtx, cfg)
	if err != nil {
		return false
	}
	s.lastRTT.Store(time.Since(start).Nanoseconds())
	// 成功即 Close()，严禁入池
	_ = client.Close()
	return true
}

// failover 触发故障转移：浅拷贝 servers 快照并立即释放读锁，无锁探测各候选节点
//
// 分工：哨兵只负责“选哪个节点”（探测并 SwitchActiveNode），重连协程只负责“在当前节点上恢复会话”；
// 两者都可能调用 failover，故用 failoverMu 串行化，且等锁期间若活动节点已被对方切走则直接返回，
// 不再二次切换。
func (s *nodeSentinel) failover(ctx context.Context) bool {
	s.engine.mu.RLock()
	entryAddr := s.engine.activeAddr
	s.engine.mu.RUnlock()

	s.failoverMu.Lock()
	defer s.failoverMu.Unlock()

	s.engine.mu.RLock()
	currentAddr := s.engine.activeAddr
	var servers []ServerConfig
	var echs [][]byte // 与 servers 一一对应
	sub, gen := s.engine.appliedSub, s.engine.nodeGen
	if s.engine.appliedSub != nil {
		servers = append(servers, s.engine.appliedSub.Servers...)
		for _, srv := range servers {
			echs = append(echs, echForAddr(s.engine.appliedSub.ECHConfigs, srv.Address))
		}
	}
	s.engine.mu.RUnlock()

	// 按主机名比：订阅刷新可能只换了同一节点的端口，那不算切换
	if echOverrideKey(currentAddr) != echOverrideKey(entryAddr) {
		// 等锁期间另一方已完成切换
		return true
	}

	if len(servers) == 0 {
		s.enterBackoff()
		return false
	}

	// 无锁探测各候选节点（主备订阅按顺序，主节点优先）
	for i, srv := range servers {
		if srv.Address == "" || srv.Address == currentAddr || s.engine.nodeUnavailable(srv.Address) {
			continue
		}
		if ctx.Err() != nil {
			return false
		}
		targetAddr, ok := s.probeServer(ctx, sub, srv, echs[i])
		if !ok {
			continue
		}
		// 首个可达节点：订阅和活动节点在探测期间没变过才切换
		switchErr := s.engine.switchActiveNodeIfCurrent(targetAddr, sub, gen)
		if errors.Is(switchErr, errNodeSwitchSuperseded) {
			return true // 按新状态重新探活
		}
		if switchErr == nil {
			s.mu.Lock()
			s.failureCount = 0
			s.backoffIdx = 0
			s.mu.Unlock()
			log.Printf("[SENTINEL] failover: successfully switched from %s to %s", currentAddr, srv.Address)
			return true
		}
	}

	s.enterBackoff()
	return false
}

// probeServer 拨一次候选节点。通了返回应使用的地址（端口跳变时记回订阅 sub）。
func (s *nodeSentinel) probeServer(ctx context.Context, sub *Applied, srv ServerConfig, ech []byte) (string, bool) {
	candHost, candPortStr, err := net.SplitHostPort(srv.Address)
	if err != nil {
		candHost = srv.Address
		candPortStr = "443"
	}
	candPort := 443
	if p, perr := strconv.Atoi(candPortStr); perr == nil && p > 0 {
		candPort = p
	}

	var candIP net.IP
	if srv.IP != "" {
		if parsed := net.ParseIP(srv.IP); parsed != nil {
			candIP = parsed.To4()
		}
	}
	if candIP == nil {
		candIP, _ = resolvePhysicalIPv4(candHost)
	}
	if candIP == nil {
		return "", false
	}

	cfg := DefaultTransportConfig(srv.Address, srv.SNI)
	cfg.ECHConfigList = ech
	cfg.RemoteUDPAddr = &net.UDPAddr{IP: candIP, Port: candPort}
	if len(srv.AltPorts) > 0 {
		cfg.AltPorts = srv.AltPorts
	}

	dial := s.dialFn
	if dial == nil {
		dial = Dial
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	client, err := dial(probeCtx, cfg)
	cancel()
	if err != nil || client == nil {
		return "", false
	}
	defer func() { _ = client.Close() }()

	actualPort := client.ActualPort()
	if actualPort <= 0 || actualPort == candPort {
		return srv.Address, true
	}
	targetAddr := net.JoinHostPort(candHost, strconv.Itoa(actualPort))
	s.engine.mu.Lock()
	defer s.engine.mu.Unlock()
	if s.engine.appliedSub != nil && s.engine.appliedSub == sub {
		if sub.IPs != nil {
			sub.IPs[targetAddr] = candIP.String()
		}
		if sub.Tokens != nil {
			sub.Tokens[targetAddr] = srv.Token
		}
		if sub.SNIs != nil {
			sub.SNIs[targetAddr] = srv.SNI
		}
		if sub.ECHConfigs != nil && len(ech) > 0 {
			sub.ECHConfigs[targetAddr] = ech // 别处按完整地址查，漏写会退成明文 SNI
		}
		if sub.AltPorts != nil && len(srv.AltPorts) > 0 {
			sub.AltPorts[targetAddr] = portsAfterHop(candPort, srv.AltPorts, actualPort)
		}
		for i := range sub.Servers {
			if sub.Servers[i].Address == srv.Address {
				sub.Servers[i].AltPorts = portsAfterHop(candPort, srv.AltPorts, actualPort)
				sub.Servers[i].Address = targetAddr
				break
			}
		}
	}
	return targetAddr, true
}

// returnToPrimary 用在启动时（还没有流量可断）：停在备用节点上且主节点拨得通就直接回主节点。
func (s *nodeSentinel) returnToPrimary(ctx context.Context) bool {
	s.failoverMu.Lock()
	defer s.failoverMu.Unlock()

	s.engine.mu.RLock()
	sub, gen := s.engine.appliedSub, s.engine.nodeGen
	var primary ServerConfig
	var ech []byte
	onStandby := false
	if sub != nil && sub.Failover && len(sub.Servers) > 1 {
		primary = sub.Servers[0]
		ech = echForAddr(sub.ECHConfigs, primary.Address)
		onStandby = echOverrideKey(s.engine.activeAddr) != echOverrideKey(primary.Address)
	}
	s.engine.mu.RUnlock()

	if !onStandby || s.engine.nodeUnavailable(primary.Address) {
		return false
	}
	target, ok := s.probeServer(ctx, sub, primary, ech)
	return ok && s.engine.switchActiveNodeIfCurrent(target, sub, gen) == nil
}

// failbackMaxFactor 是拨主节点的间隔相对基础间隔的上限（默认 1 分钟 → 16 分钟）。
const failbackMaxFactor = 16

// failback：主备订阅下正用着备用节点时，定时拨主节点；连续两次连通后切回（旧会话随切换排空关闭）。
// 主节点多半是被封了：间隔带抖动、逐次拉长，避免固定节律地拨它成为特征，也避免来回切。
func (s *nodeSentinel) failback(ctx context.Context) {
	s.failoverMu.Lock()
	defer s.failoverMu.Unlock()

	s.engine.mu.RLock()
	sub, gen := s.engine.appliedSub, s.engine.nodeGen
	var primary ServerConfig
	var ech []byte
	onStandby := false
	if sub != nil && sub.Failover && len(sub.Servers) > 1 {
		primary = sub.Servers[0]
		ech = echForAddr(sub.ECHConfigs, primary.Address)
		onStandby = echOverrideKey(s.engine.activeAddr) != echOverrideKey(primary.Address)
	}
	s.engine.mu.RUnlock()

	if host := echOverrideKey(primary.Address); host != s.primaryHost { // 订阅换了主节点：连通次数与间隔重新数
		s.primaryHost, s.primaryOK, s.primaryProbed = host, 0, time.Time{}
		s.failbackWait = s.failbackEvery
	}
	maxWait := s.failbackEvery * failbackMaxFactor
	if !onStandby || s.engine.nodeUnavailable(primary.Address) {
		s.primaryOK, s.primaryProbed = 0, time.Time{}
		if time.Since(s.switchedBack) > maxWait {
			s.failbackWait = s.failbackEvery // 在主节点上稳定够久了
		}
		return
	}
	if s.primaryProbed.IsZero() {
		s.primaryProbed = time.Now() // 刚切到备用：先等一个间隔
		return
	}
	wait := max(s.failbackWait, s.failbackEvery)
	if s.primaryOK > 0 {
		wait = s.failbackEvery // 第一次已连通：确认用的第二次不必再等长间隔
	}
	if wait >= 4 {
		wait += rand.N(wait / 4)
	}
	if time.Since(s.primaryProbed) < wait {
		return
	}
	s.primaryProbed = time.Now()
	longer := min(max(s.failbackWait, s.failbackEvery)*2, maxWait)
	target, ok := s.probeServer(ctx, sub, primary, ech)
	if !ok {
		s.primaryOK, s.failbackWait = 0, longer
		return
	}
	if s.primaryOK++; s.primaryOK < 2 {
		return
	}
	if err := s.engine.switchActiveNodeIfCurrent(target, sub, gen); err == nil {
		log.Printf("[SENTINEL] primary node is back; switched to %s", target)
		s.primaryOK, s.failbackWait, s.switchedBack = 0, longer, time.Now()
	}
}

func (s *nodeSentinel) enterBackoff() {
	s.mu.Lock()
	durations := s.backoffDurations
	if len(durations) == 0 {
		durations = backoffDurations
	}
	if s.backoffIdx < len(durations)-1 {
		s.backoffIdx++
	}
	curIdx := s.backoffIdx
	curDuration := durations[curIdx]
	s.mu.Unlock()

	log.Printf("[SENTINEL] failover: all candidates unreachable, entering backoff level %d (%v)", curIdx, curDuration)
}
