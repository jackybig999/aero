// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"sync"
	"time"
)

// 出站路由器（ADR-0033 §3.3、§4）：按 egress.json 的 route.final 选出站，对 socks 出站维护健康状态机，
// 上游连不上时回落 direct（网络不断）并明显提示；本文件不认识 WARP，只认识出站 tag 与类型。
// A2 只提供组件与测试，拨号路径在 A3 接入。

// socks 拨号错误分类：区分“上游本身故障”与“上游已答复、只是拒绝了这个目标”。
const (
	socksFaultConnect   = "upstream connect failed"   // 连不上代理（拒绝、超时、不可达）
	socksFaultHandshake = "upstream handshake failed" // 问候/认证阶段失败（代理不是活的 SOCKS5 服务）
)

// socksUpstreamError：代理本身不可用。触发降级，当次请求回落直连。
type socksUpstreamError struct {
	kind string
	err  error
}

func (e *socksUpstreamError) Error() string { return e.err.Error() }
func (e *socksUpstreamError) Unwrap() error { return e.err }

// socksReplyError：代理已完成握手并明确答复了拒绝码。这说明代理是活的，只是该目标被拒绝（0x02/0x04/0x05 等）：
// 只算该请求失败，不触发降级，也不回落（2026-12-21 09:07 的事故正是把这种拒绝当成了上游故障）。
type socksReplyError struct {
	code byte
	what string
}

func (e *socksReplyError) Error() string {
	return fmt.Sprintf("socks5 %s rejected by upstream: 0x%02x", e.what, e.code)
}

// errEgressDirect 由 DialUDPOutbound 返回：当前不该经代理，调用方走自己原有的直连路径。
var errEgressDirect = errors.New("egress: use direct path")

// egressOptions 是路由器的外部依赖与时间参数（测试可替换）。
type egressOptions struct {
	// checkTarget 是统一的目的地址检查（SSRF）：socks 出站在拨号前必经它；直连出站由 dialDirect 在连接时按实际 IP 检查（无 TOCTOU）。
	checkTarget  func(address string, timeout time.Duration) error
	dialDirect   func(network, address string, timeout time.Duration) (net.Conn, error)
	dialSocks    func(proxyAddr, target string, timeout time.Duration) (net.Conn, error)
	dialSocksUDP func(proxyAddr, target string, timeout time.Duration) (net.Conn, error)

	probeTarget          string        // 端到端探测经出站连接的固定公网地址
	probeTimeout         time.Duration //
	healthyProbeEvery    time.Duration // 健康时的探测间隔（发现“端口通但上游已断”）
	degradedProbeEvery   time.Duration // 降级时的探测间隔
	healthyFailThreshold int           // 健康时连续探测失败几次才降级（防抖）
	recoverThreshold     int           // 降级时连续探测成功几次才恢复（防抖）
	reminderEvery        time.Duration // 降级期间的提醒间隔
	now                  func() time.Time
}

// 默认参数（估算，待真机实测调整；ADR-0033 §4）。
const (
	egressProbeTarget   = "1.1.1.1:443"
	egressProbeTimeout  = 5 * time.Second
	egressHealthyProbe  = 15 * time.Second
	egressDegradedProbe = 3 * time.Second
	egressHealthyFailN  = 3
	egressRecoverN      = 3
	egressReminderEvery = 5 * time.Minute
)

func (o *egressOptions) fillDefaults() {
	if o.dialSocks == nil {
		o.dialSocks = dialViaSOCKS5
	}
	if o.dialSocksUDP == nil {
		o.dialSocksUDP = dialUDPViaSOCKS5
	}
	if o.dialDirect == nil {
		o.dialDirect = safeDial
	}
	if o.checkTarget == nil {
		// fail-closed：忘了传目的地址检查时，经代理的出站一律拒绝，而不是静默失去 SSRF 防护
		o.checkTarget = func(string, time.Duration) error {
			return fmt.Errorf("%w: no target check configured", errBlockedTarget)
		}
	}
	if o.probeTarget == "" {
		o.probeTarget = egressProbeTarget
	}
	if o.probeTimeout <= 0 {
		o.probeTimeout = egressProbeTimeout
	}
	if o.healthyProbeEvery <= 0 {
		o.healthyProbeEvery = egressHealthyProbe
	}
	if o.degradedProbeEvery <= 0 {
		o.degradedProbeEvery = egressDegradedProbe
	}
	if o.healthyFailThreshold <= 0 {
		o.healthyFailThreshold = egressHealthyFailN
	}
	if o.recoverThreshold <= 0 {
		o.recoverThreshold = egressRecoverN
	}
	if o.reminderEvery <= 0 {
		o.reminderEvery = egressReminderEvery
	}
	if o.now == nil {
		o.now = time.Now
	}
}

// egressHealth 是被跟踪的 final 出站的健康状态；final 变了（或同 tag 的地址变了）就整体重置。
type egressHealth struct {
	key        EgressOutbound
	healthy    bool
	since      time.Time
	lastErr    string
	okStreak   int
	failStreak int
	lastRemind time.Time
}

// egressRouter 选出站、拨号、维护健康状态。读路径（direct 时）只有一次原子读取，不加锁。
type egressRouter struct {
	store *egressStore
	opt   egressOptions

	mu sync.Mutex
	st egressHealth

	kick      chan struct{}
	stop      chan struct{}
	wg        sync.WaitGroup
	startOnce sync.Once
	closeOnce sync.Once
}

func newEgressRouter(store *egressStore, opt egressOptions) *egressRouter {
	opt.fillDefaults()
	return &egressRouter{
		store: store,
		opt:   opt,
		kick:  make(chan struct{}, 1),
		stop:  make(chan struct{}),
	}
}

func socksAddr(ob EgressOutbound) string {
	return net.JoinHostPort(ob.Server, strconv.Itoa(ob.ServerPort))
}

// route 返回当前 final 出站，以及新连接是否应该走它的代理（socks 且健康）。
func (r *egressRouter) route() (fin EgressOutbound, useProxy bool) {
	cfg, _ := r.store.Current()
	fin, ok := cfg.Outbound(cfg.Route.Final)
	if !ok || fin.Type != egressTypeSocks {
		return fin, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.trackLocked(fin)
	return fin, r.st.healthy
}

// trackLocked 在 final 出站变化时重置健康状态（新出站从健康开始，由探测与拨号结果修正）。
func (r *egressRouter) trackLocked(fin EgressOutbound) {
	if r.st.key != fin {
		r.st = egressHealth{key: fin, healthy: true}
	}
}

// DialTCP 按 final 出站拨号。socks 出站：先过统一目的地址检查；上游故障 → 降级并当次回落直连；目标被拒 → 原样返回错误。
func (r *egressRouter) DialTCP(network, address string, timeout time.Duration) (net.Conn, error) {
	fin, useProxy := r.route()
	if !useProxy {
		return r.opt.dialDirect(network, address, timeout)
	}
	if err := r.opt.checkTarget(address, timeout); err != nil {
		return nil, err
	}
	c, err := r.opt.dialSocks(socksAddr(fin), address, timeout)
	if err == nil {
		return c, nil
	}
	var up *socksUpstreamError
	if errors.As(err, &up) {
		r.degrade(fin, up.kind)
		return r.opt.dialDirect(network, address, timeout)
	}
	return nil, err
}

// DialUDPOutbound 为 connect-udp 经 socks 出站拨号。返回 errEgressDirect 表示调用方走自己原有的直连路径
// （final 是 direct、出站已降级，或本次发现上游故障并已降级）。
func (r *egressRouter) DialUDPOutbound(address string, timeout time.Duration) (net.Conn, error) {
	fin, useProxy := r.route()
	if !useProxy {
		return nil, errEgressDirect
	}
	if err := r.opt.checkTarget(address, timeout); err != nil {
		return nil, err
	}
	c, err := r.opt.dialSocksUDP(socksAddr(fin), address, timeout)
	if err == nil {
		return c, nil
	}
	var up *socksUpstreamError
	if errors.As(err, &up) {
		r.degrade(fin, up.kind)
		return nil, errEgressDirect
	}
	return nil, err
}

// degrade 把 fin 标记为降级（只在它仍是被跟踪的健康出站时生效），并立即触发一次探测。
// 日志只写出站 tag 与错误类别，不写目标地址。
func (r *egressRouter) degrade(fin EgressOutbound, why string) {
	r.mu.Lock()
	if r.st.key != fin || !r.st.healthy {
		r.mu.Unlock()
		return
	}
	now := r.opt.now()
	r.st.healthy = false
	r.st.since, r.st.lastErr, r.st.okStreak, r.st.failStreak, r.st.lastRemind = now, why, 0, 0, now
	r.mu.Unlock()
	log.Printf("[EGRESS] degraded: outbound=%q %s; new connections fall back to direct (this VPS's own IP) until it recovers", fin.Tag, why)
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// probeOnce 做一次端到端探测：经 final 出站真实连固定公网地址（不只是端口通），并据结果更新状态。
func (r *egressRouter) probeOnce() {
	cfg, _ := r.store.Current()
	fin, ok := cfg.Outbound(cfg.Route.Final)
	if !ok || fin.Type != egressTypeSocks {
		// final 不是代理出站：清掉旧的健康状态，以后再切回代理出站时从健康重新开始，不继承很久以前的降级
		r.mu.Lock()
		r.st = egressHealth{}
		r.mu.Unlock()
		return
	}
	r.mu.Lock()
	r.trackLocked(fin)
	r.mu.Unlock()

	var perr error
	if c, err := r.opt.dialSocks(socksAddr(fin), r.opt.probeTarget, r.opt.probeTimeout); err != nil {
		perr = err
	} else {
		_ = c.Close()
	}

	// 探测期间配置可能变了：重新读取当前 final，与探测时的出站不同就作废（状态里的 key 只在下次 route/Status 时才更新，不能用它判断）
	curCfg, _ := r.store.Current()
	curFin, _ := curCfg.Outbound(curCfg.Route.Final)
	r.mu.Lock()
	if r.st.key != fin || curFin != fin {
		r.mu.Unlock()
		return
	}
	now := r.opt.now()
	switch {
	case r.st.healthy && perr == nil:
		r.st.failStreak = 0
		r.mu.Unlock()
	case r.st.healthy:
		r.st.failStreak++
		trip := r.st.failStreak >= r.opt.healthyFailThreshold
		r.mu.Unlock()
		if trip {
			r.degrade(fin, "end-to-end probe failed")
		}
	case perr == nil:
		r.st.okStreak++
		if r.st.okStreak < r.opt.recoverThreshold {
			r.mu.Unlock()
			return
		}
		down := now.Sub(r.st.since).Round(time.Second)
		r.st.healthy, r.st.since, r.st.lastErr, r.st.okStreak, r.st.failStreak = true, time.Time{}, "", 0, 0
		r.mu.Unlock()
		log.Printf("[EGRESS] recovered: outbound=%q is healthy again after %v; new connections use it again", fin.Tag, down)
	default:
		r.st.okStreak = 0
		remind := now.Sub(r.st.lastRemind) >= r.opt.reminderEvery
		since := r.st.since
		if remind {
			r.st.lastRemind = now
		}
		r.mu.Unlock()
		if remind {
			log.Printf("[EGRESS] still degraded: outbound=%q down for %v; traffic is going out with this VPS's own IP", fin.Tag, now.Sub(since).Round(time.Second))
		}
	}
}

// Start 启动后台探测循环；Close 停止并等待退出。
func (r *egressRouter) Start() {
	r.startOnce.Do(func() {
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			for {
				r.mu.Lock()
				wait := r.opt.healthyProbeEvery
				if r.st.key != (EgressOutbound{}) && !r.st.healthy { // 零值（final 不是代理出站、尚未跟踪）按健康间隔
					wait = r.opt.degradedProbeEvery
				}
				r.mu.Unlock()
				t := time.NewTimer(wait)
				select {
				case <-r.stop:
					t.Stop()
					return
				case <-r.kick:
					t.Stop()
				case <-t.C:
				}
				select {
				case <-r.stop:
					return
				default:
				}
				r.probeOnce()
			}
		}()
	})
}

// Close 停止后台探测，可重复调用。
func (r *egressRouter) Close() {
	r.closeOnce.Do(func() { close(r.stop) })
	r.wg.Wait()
}

// EgressStatus 是对外（C13、控制台、check）展示的出站状态；不含目标地址与凭据。
type EgressStatus struct {
	Final         string
	Active        string // 当前新连接实际使用的出站 tag；降级时是回落的 direct
	Healthy       bool
	DegradedSince int64 // Unix 秒；健康时为 0
	LastError     string
	Source        string // "file" | "legacy"
	ConfigError   string
	Outbounds     []EgressOutbound
}

// Status 返回当前状态快照。
func (r *egressRouter) Status() EgressStatus {
	cfg, src := r.store.Current()
	fin, _ := cfg.Outbound(cfg.Route.Final)
	s := EgressStatus{Final: cfg.Route.Final, Active: cfg.Route.Final, Healthy: true, ConfigError: r.store.LastError(), Outbounds: append([]EgressOutbound(nil), cfg.Outbounds...)}
	s.Source = "legacy"
	if src == egressSourceFile {
		s.Source = "file"
	}
	if fin.Type == egressTypeSocks {
		r.mu.Lock()
		r.trackLocked(fin)
		if !r.st.healthy {
			s.Healthy, s.Active, s.LastError = false, cfg.DirectTag(), r.st.lastErr
			s.DegradedSince = r.st.since.Unix()
		}
		r.mu.Unlock()
	}
	return s
}
