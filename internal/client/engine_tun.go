// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"
)

// Engine 与宿主网络的唯一接口（ADR-0013、ADR-0014）：只经 tunHost 修改宿主，全部状态挂在自有网卡上；
// 释放只有一个入口 releaseTunLocked。

var (
	openTunHostFn      = openTunHost
	systemDNSServersFn = systemDNSServers
)

const (
	tunName = "aero0"
	tunMTU  = 1224 // 隧道 IPv4 内层 MTU：PMTU 探测完成前单个 QUIC DATAGRAM 可承载的上限
)

// tunAddress 把 edge 分配的地址（/32）放到隧道地址池 tunPool 的前缀长度下：池内其余地址（含虚拟网关）
// 经地址池路由进入 TUN。地址不在池内时拒绝。
func tunAddress(assigned netip.Prefix) (netip.Prefix, error) {
	a := assigned.Addr()
	if !a.Is4() || !tunPool.Contains(a) {
		return netip.Prefix{}, fmt.Errorf("assigned address %v is outside the tunnel pool %v", assigned, tunPool)
	}
	return netip.PrefixFrom(a, tunPool.Bits()), nil
}

// tunGateway 返回地址池内的虚拟网关（本网卡 DNS）：池内第一个主机地址，与本机地址相同时取下一个。
func tunGateway(p netip.Prefix) netip.Addr {
	gw := p.Masked().Addr().Next()
	if gw == p.Addr() {
		gw = gw.Next()
	}
	return gw
}

// tunPlanInputLocked 由当前订阅、直连名单与系统 DNS 生成路由规划输入。调用方持 e.mu（读）。
// 订阅中全部节点地址与当前活跃节点都放入 Bypass，切换到订阅内节点无需改路由。
func (e *Engine) tunPlanInputLocked(extra ...net.IP) RoutePlanInput {
	var in RoutePlanInput
	// 直连网段 = 内置 APNIC 快照 ∪ 服务端下发的 IPv4 网段；分流引擎尚未创建时退回内置快照
	var cidrs []string
	if e.splitEngine != nil {
		cidrs = e.splitEngine.ChinaCIDRs()
	} else if GlobalDefaultChinaMatcher != nil {
		cidrs = GlobalDefaultChinaMatcher.ExportCIDRs()
	}
	for _, s := range cidrs {
		if p, err := netip.ParsePrefix(s); err == nil {
			in.Direct = append(in.Direct, p)
		}
	}
	addBypass := func(ip net.IP) {
		if a, ok := netip.AddrFromSlice(ip); ok && a.IsValid() && !a.IsUnspecified() {
			in.Bypass = append(in.Bypass, a.Unmap())
		}
	}
	if e.appliedSub != nil {
		for _, s := range e.appliedSub.IPs {
			addBypass(net.ParseIP(s))
		}
	}
	if _, _, _, active := getActiveEdge(); active != nil { // 当前节点可能是运行时解析出的地址
		addBypass(active)
	}
	for _, ip := range extra {
		addBypass(ip)
	}
	dns, err := systemDNSServersFn()
	if err != nil {
		// 读不到时仍由各平台 DNS 防护（WFP、resolved 链路配置）兜底
		log.Printf("[ENGINE] read system DNS servers: %v", err)
	}
	in.Capture = dns
	if e.term.Load() != nil {
		// TUN 内终结 TCP（ADR-0029）：虚拟对端地址必须有一条挂在 TUN 上的 /32 路由，否则内核的回包无路可走，
		// 入站包也会被反向路径过滤丢弃。两个候选都放进去，Start 时选与 TUN 地址不同的那个。
		in.Capture = append(in.Capture, termPeerCandidates()...)
	}
	return e.withinRouteBudget(in)
}

// withinRouteBudget 保证路由规划不超过 maxTUNRoutes。挂到 TUN 上的是“全集减去直连”的补集，
// 下发的 IPv4 网段若很稀疏（大量互不相邻的小网段），每段空隙都会被拆成多条前缀，条数远超网段数，
// 行数上限与覆盖率总闸都挡不住。此时丢弃下发网段、只用内置快照，保证 TUN 能起来。
func (e *Engine) withinRouteBudget(in RoutePlanInput) RoutePlanInput {
	if !e.splitEngine.hasDirectV4() {
		return in
	}
	_, err := PlanTUNRoutes(in)
	if err == nil {
		return in
	}
	log.Printf("[ENGINE] downloaded direct ranges exceed the TUN route budget, using built-in ranges only: %v", err)
	in.Direct = in.Direct[:0:0]
	for _, s := range e.splitEngine.BuiltinChinaCIDRs() {
		if p, err := netip.ParsePrefix(s); err == nil {
			in.Direct = append(in.Direct, p)
		}
	}
	return in
}

// refreshTunRoutes 在订阅、直连名单、系统 DNS 或节点地址变化后重新规划并增量下发路由。
// 下发失败时网卡状态不确定：记录错误并停止引擎，避免在未知路由下继续运行。
func (e *Engine) refreshTunRoutes(extra ...net.IP) {
	e.mu.RLock()
	host := e.tunHost
	if host == nil { // 没有 TUN（本地代理模式或还没连上）：不必规划路由
		e.mu.RUnlock()
		return
	}
	in := e.tunPlanInputLocked(extra...)
	e.mu.RUnlock()
	plan, err := PlanTUNRoutes(in)
	if err == nil {
		err = host.ApplyRoutes(plan)
	}
	if errors.Is(err, errTunHostClosed) {
		return // 引擎已停止
	}
	if err != nil {
		log.Printf("[ENGINE] refresh TUN routes failed, stopping: %v", err)
		e.SetLastError(fmt.Sprintf("refresh TUN routes: %v", err))
		go func() { _ = e.Stop() }()
	}
}

// bringUpTunLocked 建立 CONNECT-IP、创建自有网卡并启动数据面。失败时已建立的部分全部释放。
// startCtx 是本次启动的取消域：Stop/Close/BeginStop 取消它即可中断拨号，不必等持 lifecycleMu 的启动自然超时。
func (e *Engine) bringUpTunLocked(startCtx context.Context, nodeIP net.IP) error {
	tr := e.startTr.Load() // 只写日志；直接调用（测试）时为 nil，各方法对 nil 安全
	dialCtx, cancel := context.WithTimeout(startCtx, 8*time.Second)
	ipConn, prefixStr, err := dialIPFn(dialCtx, e.sessionMgr)
	cancel()
	if err != nil {
		return fmt.Errorf("dial CONNECT-IP: %w", err)
	}
	e.attachGameHook(ipConn)
	prefix, err := netip.ParsePrefix(prefixStr)
	if err == nil {
		prefix, err = tunAddress(prefix)
	}
	if err != nil {
		return errors.Join(fmt.Errorf("CONNECT-IP assigned prefix %q: %w", prefixStr, err), ipConn.Close())
	}

	// 逐连接监控（AERO_FLOWLOG，只写日志）；默认关闭时原样使用。
	ipConn = e.wrapMeter(ipConn)
	// TUN 内用内核栈终结 TCP（ADR-0029）：必须在最外层，TCP 包先交给它；监听口在 TUN 地址配好之后才开。
	if tcpTermEnabled() {
		e.term.Store(newTCPTerm(e.daemonCtx, e.dialTCPEarly, e.residentDialTimeout))
	} else {
		e.term.Store(nil)
	}
	ipConn = e.wrapTerm(ipConn)
	tr.enter("tun-open")
	closeConn := ipConn.Close

	e.mu.RLock()
	in := e.tunPlanInputLocked(nodeIP)
	e.mu.RUnlock()
	plan, err := PlanTUNRoutes(in)
	if err != nil {
		return errors.Join(fmt.Errorf("plan TUN routes: %w", err), closeConn())
	}
	host, err := openTunHostFn(tunHostConfig{Name: tunName, MTU: tunMTU, IPv4: prefix, DNS: tunGateway(prefix), Plan: plan})
	if err != nil {
		return errors.Join(fmt.Errorf("%w: open TUN: %w", ErrTunUnavailable, err), closeConn())
	}
	e.mu.Lock() // refreshTunRoutes 在 e.mu 下读取 tunHost
	e.tunHost = host
	e.mu.Unlock()

	termStarted := e.startTerm(startCtx, prefix.Addr())
	tr.enter("data-plane")
	se := NewStackEngineWithConn(host.Device(), ipConn, e.dnsHandler)
	se.SetKillSwitch(e.killSwitch.Load())
	if err := se.Start(); err != nil {
		se.Stop() // se 还没发布到 e.stackEngine，releaseTunLocked 摘不到它
		e.releaseTunLocked()
		return fmt.Errorf("start data plane: %w", err)
	}
	e.mu.Lock()
	se.SetKillSwitch(e.killSwitch.Load())
	e.stackEngine = se
	e.mu.Unlock()
	// 断线恢复：数据泵断开后自动重建 CONNECT-IP（M2-9）
	if termStarted {
		e.term.Load().SetInjector(se.injectToDevice) // SYN 补发走当前数据泵的写路径
		e.verifyTermAsync(e.term.Load())             // 数据泵已在运行：用一次真实握手验证整条链路
	}
	e.startReconnector(e.rootCtx, se, host, prefix)
	se.SetWebRTCActive(true)
	tr.finish()
	log.Printf("[ENGINE] TUN %s up: %s, %d IPv4 + %d IPv6 routes", tunName, prefix, len(plan.IPv4), len(plan.IPv6))
	return nil
}

// releaseTunLocked 停止数据面并销毁自有网卡（其上的地址、路由、DNS 及防护规则随之清除）；幂等。
// 调用方不得持有 e.mu（本函数在 e.mu 下摘下 stackEngine 与 tunHost，再在锁外关闭）。
func (e *Engine) releaseTunLocked() {
	if t := e.term.Swap(nil); t != nil {
		t.Shutdown()
	}
	e.mu.Lock()
	se, host := e.stackEngine, e.tunHost
	e.stackEngine, e.tunHost = nil, nil
	e.mu.Unlock()
	if se != nil {
		se.SetWebRTCActive(false)
		se.Stop()
	}
	if host != nil {
		if err := host.Close(); err != nil {
			log.Printf("[ENGINE] close TUN: %v", err)
		}
	}
}

// wrapTerm 给连接套上“TUN 内终结 TCP”（未启用时原样返回）。重连时新连接也经它，终结器本身随 TUN 存活。
func (e *Engine) wrapTerm(c IPPacketConn) IPPacketConn {
	if t := e.term.Load(); t != nil {
		return &tcpTermConn{IPPacketConn: c, t: t}
	}
	return c
}

// startTerm 在 TUN 地址上开监听口。Windows 上刚配好的地址可能还没就绪，短暂重试（可被 ctx 取消）；
// 仍失败就不终结（TCP 回到走 D 数据报），记日志，不让连接失败。成功返回 true。
func (e *Engine) startTerm(ctx context.Context, tunIP netip.Addr) bool {
	t := e.term.Load()
	if t == nil {
		return false
	}
	var err error
	for i := 0; i < 10; i++ {
		if err = t.Start(tunIP); err == nil {
			log.Printf("[TERM] TUN 内终结 TCP 已启用（监听 %s，内核栈 → H3 CONNECT 流）", tunIP)
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(200 * time.Millisecond):
		}
	}
	log.Printf("[TERM] 无法在 %s 上开监听口，TCP 回到走 D 数据报: %v", tunIP, err)
	return false
}

// verifyTermAsync 在数据泵运行之后做一次真实握手自检；失败自动回退到 D（见 tcpTerm.Verify）。
func (e *Engine) verifyTermAsync(t *tcpTerm) {
	if t == nil {
		return
	}
	go func() {
		if t.Verify(3 * time.Second) {
			log.Printf("[TERM] 自检通过：应用 → TUN → 内核栈 → 应用 的握手已验证")
		}
	}()
}

// rebindTerm 在 TUN 地址变化后把监听口换到新地址（旧地址上的连接本来就已失效）。
func (e *Engine) rebindTerm(ctx context.Context, tunIP netip.Addr) {
	if t := e.term.Load(); t != nil && t.Ready() {
		if e.startTerm(ctx, tunIP) {
			e.verifyTermAsync(t)
		}
	}
}

// dialTCPEarly 给 TUN 内终结的连接拨远端流：沿用 Engine.DialTCP 的全部逻辑（分流、直连、链式、登记），
// 只是在 ctx 里标记“可抢先发送”——节点支持 CONNECT-TCP 时，会话层不等响应就返回（省一个往返，ADR-0030）。
// 内核已经接受了应用的连接，所以失败时对应用的表现与等响应时一样（连接结束）。
func (e *Engine) dialTCPEarly(ctx context.Context, target string) (net.Conn, error) {
	return e.DialTCP(context.WithValue(ctx, tcpEarlyKey{}, true), target)
}
