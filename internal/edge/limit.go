// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2025 Aero AI System

package edge

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ==========================================
// 1. Connection Limiter (Multi-tenant & Global)
// ==========================================

const (
	DefaultMaxGlobal = 4096 // Global active tunnel connection limit
	DefaultMaxPerTok = 1024 // Per-token connection limit
)

// ConnLimiter manages concurrent connections globally and per token
type ConnLimiter struct {
	maxGlobal int64
	maxPerTok int64

	global atomic.Int64

	mu     sync.Mutex
	perTok map[string]int64
}

// NewConnLimiter creates a new ConnLimiter
func NewConnLimiter(maxGlobal, maxPerTok int) *ConnLimiter {
	if maxGlobal <= 0 {
		maxGlobal = DefaultMaxGlobal
	}
	if maxPerTok <= 0 {
		maxPerTok = DefaultMaxPerTok
	}
	return &ConnLimiter{
		maxGlobal: int64(maxGlobal),
		maxPerTok: int64(maxPerTok),
		perTok:    make(map[string]int64),
	}
}

// TryAcquire attempts to acquire a connection slot for the given token.
// Returns false if global limit or per-token limit is exceeded.
func (l *ConnLimiter) TryAcquire(token string) bool {
	if token == "" {
		return false
	}
	// Global limit CAS
	for {
		cur := l.global.Load()
		if cur >= l.maxGlobal {
			return false
		}
		if l.global.CompareAndSwap(cur, cur+1) {
			break
		}
	}

	l.mu.Lock()
	n := l.perTok[token]
	if n >= l.maxPerTok {
		l.mu.Unlock()
		l.global.Add(-1)
		return false
	}
	l.perTok[token] = n + 1
	l.mu.Unlock()
	return true
}

// Release releases a connection slot for the given token.
func (l *ConnLimiter) Release(token string) {
	if token == "" {
		return
	}
	l.mu.Lock()
	if n, ok := l.perTok[token]; ok {
		if n <= 1 {
			delete(l.perTok, token)
		} else {
			l.perTok[token] = n - 1
		}
	}
	l.mu.Unlock()
	l.global.Add(-1)
}

// Active returns current global active count
func (l *ConnLimiter) Active() int64 {
	return l.global.Load()
}

// MaxGlobal returns maximum global limit
func (l *ConnLimiter) MaxGlobal() int64 { return l.maxGlobal }

// MaxPerTok returns maximum per-token limit
func (l *ConnLimiter) MaxPerTok() int64 { return l.maxPerTok }

// ==========================================
// 2. Bandwidth Limiter (Token Bucket per Token)
// ==========================================

// BandwidthLimiter 限制带宽（字节/秒），有两种互相独立、可叠加的限制：
//   - 固定上限 rate（bw_user，每个桶键各一份，0 = 不限）；
//   - 自适应公平 total（bw_total，节点出口带宽，0 = 不启用，ADR-0024）：聚合速率低于触发线时不限任何人，
//     达到触发线后按活跃用户最大最小公平分配，回落到释放线以下撤销。
//
// 桶键见 QUICServer.bwKey；"adm:" 前缀的键（管理员）只计量、从不限速。
type BandwidthLimiter struct {
	mu      sync.Mutex
	rate    float64 // 固定上限，bytes per second；0 = 无
	burst   float64
	buckets map[string]*bandwidthBucket
	// lastSweep / maxBuckets：token 24h 轮换，桶表以完整 token 为键，必须定期清扫并设容量上限（持 mu）
	lastSweep  time.Time
	maxBuckets int

	total float64 // 自适应公平的节点出口带宽，bytes per second；0 = 不启用
	fair  fairState
}

// fairState 是自适应公平控制器的状态（持 mu）。
type fairState struct {
	lastTick  time.Time
	congested bool
	aggRate   float64 // 上一个统计周期的聚合速率（含管理员，上下行合计）
	active    int     // 上一个统计周期的活跃用户数（不含管理员）
	level     float64 // 拥塞时每个普通用户的速率水位（bytes/s）；新建的桶直接按它限速
	overTicks int     // 连续达到触发线的周期数
	announced bool    // 本拥塞期内是否已打过“fair sharing ON”（只在有普通用户被限速时才打，期末据此选日志）
	scratch   []*bandwidthBucket
}

// FairStats 是自适应公平控制器的只读快照（供状态接口）。
type FairStats struct {
	TotalRate   float64 // 配置的节点出口带宽（bytes/s）；0 = 未启用
	Congested   bool    // 出口聚合已达触发线；不代表有人被限速——ActiveUsers 为 0（只有管理员流量）时无人受限
	AggRate     float64 // 上一个统计周期的聚合速率（bytes/s，上下行合计）
	ActiveUsers int
}

const (
	defaultMaxBandwidthBuckets = 65536
	bandwidthSweepInterval     = 30 * time.Second

	fairTick         = time.Second      // 统计与重算周期
	fairActiveWin    = 5 * time.Second  // 最近这段时间有流量才算活跃用户
	fairTriggerFrac  = 0.85             // 聚合速率达到 total 的 85% 进入公平模式
	fairReleaseFrac  = 0.70             // 回落到 70% 以下撤销（迟滞，避免来回抖动）
	fairEnterTicks   = 2                // 连续这么多个周期达到触发线才进入公平模式（一次测速或单秒突发不触发）
	fairSlack        = 0.95             // 用量低于水位的 95% 视为不受水位约束（水位填充的判定）
	fairMinAvailFrac = 0.2              // 管理员占用再多，普通用户仍至少共享 total 的 20%
	adminKeyPrefix   = "adm:"           // 管理员桶键前缀：只计量，不限速
	idleBucketTTL    = 30 * time.Second // 没有有限速率的桶，空闲这么久后清扫
)

type bandwidthBucket struct {
	tokens float64
	last   time.Time // 最近一次调用（既是补充令牌的基准，也是活跃判定）
	// curRate 是当前生效的有限速率（0 = 当前不限速）；速率变化时按新速率重置/截断突发额度。
	curRate  float64
	fairRate float64 // 公平模式分配给该桶的速率（0 = 不限）
	bytes    float64 // 当前统计周期已通过的字节
	usage    float64 // 上一个统计周期的速率（bytes/s）
	exempt   bool
}

// NewBandwidthLimiter creates a BandwidthLimiter; bytesPerSec <= 0 disables the fixed limit.
func NewBandwidthLimiter(bytesPerSec int) *BandwidthLimiter {
	return NewFairBandwidthLimiter(bytesPerSec, 0)
}

// NewFairBandwidthLimiter 在固定上限之外启用自适应公平（totalBytesPerSec>0）。
func NewFairBandwidthLimiter(bytesPerSec, totalBytesPerSec int) *BandwidthLimiter {
	l := &BandwidthLimiter{buckets: make(map[string]*bandwidthBucket), maxBuckets: defaultMaxBandwidthBuckets}
	if bytesPerSec > 0 {
		l.rate = float64(bytesPerSec)
		l.burst = l.rate * 2 // 2s burst capacity
	}
	if totalBytesPerSec > 0 {
		l.total = float64(totalBytesPerSec)
	}
	return l
}

// Enabled returns true if bandwidth limiting or metering is active
func (l *BandwidthLimiter) Enabled() bool {
	return l != nil && (l.rate > 0 || l.total > 0)
}

// FairStats 返回公平控制器的快照；未启用时全为零值。
func (l *BandwidthLimiter) FairStats() FairStats {
	if l == nil || l.total <= 0 {
		return FairStats{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return FairStats{TotalRate: l.total, Congested: l.fair.congested, AggRate: l.fair.aggRate, ActiveUsers: l.fair.active}
}

// TakeContext deducts n bytes; sleeps until the debt is repaid or until ctx is canceled
func (l *BandwidthLimiter) TakeContext(ctx context.Context, token string, n int) error {
	if l == nil || !l.Enabled() || n <= 0 || token == "" {
		return nil
	}
	wait := l.tryTake(token, n)
	if wait <= 0 {
		return nil
	}
	// 本次额度已作为欠账扣掉，睡满欠账时间即可，不必再重试（重试会再扣一次）。
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		l.refund(token, n) // 没有真正放行：把本次欠账退还，避免后来者被多罚
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// refund 退还 n 字节额度（不超过该桶的突发上限）。
func (l *BandwidthLimiter) refund(token string, n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.buckets[token]; ok && b.curRate > 0 {
		b.tokens = min(b.tokens+float64(n), 2*b.curRate)
	}
}

// Take deducts n bytes; sleeps until available if rate exceeded (backward compatibility wrapper)
func (l *BandwidthLimiter) Take(token string, n int) {
	_ = l.TakeContext(context.Background(), token, n)
}

// effectiveRateLocked 返回桶当前应遵守的速率（0 = 不限）：固定上限与公平份额取较小者；管理员不限。
func (l *BandwidthLimiter) effectiveRateLocked(b *bandwidthBucket) float64 {
	if b.exempt {
		return 0
	}
	r := l.rate
	if l.fair.congested && b.fairRate > 0 && (r == 0 || b.fairRate < r) {
		r = b.fairRate
	}
	return r
}

// tryTake 扣减 n 字节并返回需要等待的时间；令牌不足时余额记为负数（欠账），后来的调用者排在欠账之后，
// 总速率因此严格等于 rate。若像以前那样把余额清零再整额重试，余额永远凑不够 n，实际速率会掉到 rate 的一小部分。
func (l *BandwidthLimiter) tryTake(token string, n int) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.total > 0 {
		l.tickLocked(now)
	}
	b, ok := l.buckets[token]
	if !ok {
		l.sweepLocked(now)
		b = &bandwidthBucket{last: now, exempt: strings.HasPrefix(token, adminKeyPrefix)}
		if l.fair.congested && !b.exempt {
			b.fairRate = l.fair.level // 拥塞期间新加入的用户不能先跑满一个周期
		}
		l.buckets[token] = b
	}
	r := l.effectiveRateLocked(b)
	// 速率变化：从不限变为有限时给满额突发；有限速率之间变化时截断到新的突发上限。
	if r != b.curRate {
		if b.curRate == 0 {
			b.tokens = 2 * r
			if r != l.rate {
				b.tokens = r // 由公平模式引起的限速：只给 1 秒突发，避免进入拥塞时头一秒总量冲过 total
			}
		} else if b.tokens > 2*r {
			b.tokens = 2 * r
		}
		b.curRate = r
	}
	elapsed := now.Sub(b.last).Seconds()
	b.last = now
	b.bytes += float64(n)
	if r <= 0 {
		return 0
	}
	b.tokens += elapsed * r
	if b.tokens > 2*r {
		b.tokens = 2 * r
	}
	b.tokens -= float64(n)
	if b.tokens >= 0 {
		return 0
	}
	sec := -b.tokens / r
	if sec < 0.001 {
		sec = 0.001
	}
	return time.Duration(sec * float64(time.Second))
}

// tickLocked 每个统计周期重算一次公平分配（持 mu）。
// 聚合速率（含管理员，上下行合计）连续 fairEnterTicks 个周期达到触发线才进入公平模式，低于释放线撤销；
// 未拥塞时所有 fairRate 清零，即不限任何人。拥塞时把扣除管理员用量的可用带宽做最大最小公平的水位填充：
// 按用量从小到大，用量低于“剩余带宽/剩余人数”的用户视为不受约束（扣掉其用量），其余用户共享剩余带宽，
// 得到统一水位 level；之后所有普通用户（含轻载与新建的桶）都按 level 限速——轻载用户本来用不到 level，不受影响，
// 突然加量也不能超过水位。
func (l *BandwidthLimiter) tickLocked(now time.Time) {
	if l.fair.lastTick.IsZero() {
		l.fair.lastTick = now
		return
	}
	dt := now.Sub(l.fair.lastTick)
	if dt < fairTick {
		return
	}
	l.fair.lastTick = now
	sec := dt.Seconds()

	var agg, adminUse float64
	users := l.fair.scratch[:0]
	for _, b := range l.buckets {
		b.usage = b.bytes / sec
		b.bytes = 0
		agg += b.usage
		if b.exempt {
			adminUse += b.usage
		} else if now.Sub(b.last) <= fairActiveWin {
			users = append(users, b)
		}
	}
	l.fair.aggRate = agg
	l.fair.active = len(users)
	was := l.fair.congested
	if agg >= l.total*fairTriggerFrac {
		l.fair.overTicks++
		if l.fair.overTicks >= fairEnterTicks {
			l.fair.congested = true
		}
	} else {
		l.fair.overTicks = 0
		if agg < l.total*fairReleaseFrac {
			l.fair.congested = false
		}
	}
	// 日志语义：congested 只表示“出口聚合已达触发线”，不代表有人被限速——只有管理员流量时没有任何人受限。
	// 每个拥塞期最多两行：公平限速真正开始（有普通用户）时打 ON；结束时按是否打过 ON 打 OFF 或“egress busy ended”。
	switch {
	case l.fair.congested && len(users) > 0 && !l.fair.announced:
		l.fair.announced = true
		log.Printf("[BW] fair sharing ON: aggregate %.0f B/s of %.0f B/s, %d active user(s)", agg, l.total, len(users))
	case l.fair.congested && !was && len(users) == 0:
		log.Printf("[BW] egress busy: aggregate %.0f B/s of %.0f B/s, admin traffic only (no ordinary users active; nobody is rate-limited)", agg, l.total)
	case !l.fair.congested && was:
		if l.fair.announced {
			log.Printf("[BW] fair sharing OFF: aggregate %.0f B/s of %.0f B/s, %d active user(s)", agg, l.total, len(users))
		} else {
			log.Printf("[BW] egress busy ended: aggregate %.0f B/s of %.0f B/s (nobody was rate-limited)", agg, l.total)
		}
		l.fair.announced = false
	}
	if !l.fair.congested || len(users) == 0 {
		l.fair.level = 0
		for _, b := range l.buckets {
			b.fairRate = 0
		}
		l.fair.scratch = users[:0]
		return
	}

	avail := max(l.total-adminUse, l.total*fairMinAvailFrac)
	sort.Slice(users, func(i, j int) bool { return users[i].usage < users[j].usage })
	remaining := avail
	level := avail // 所有人都低于水位时等于不限
	for i, u := range users {
		fair := remaining / float64(len(users)-i)
		// 正被自己的限速压着的用户（用量贴着当前速率）测得的用量被截断，不能当作“不受约束”，
		// 否则周期抖动会让水位在“全员受限”与“全员不限”之间振荡。
		selfLimited := u.curRate > 0 && u.usage >= fairSlack*u.curRate
		if u.usage < fair*fairSlack && !selfLimited {
			remaining -= u.usage
			continue
		}
		level = fair
		break
	}
	l.fair.level = level
	for _, b := range l.buckets {
		if !b.exempt {
			b.fairRate = level
		}
	}
	l.fair.scratch = users[:0]
}

// sweepLocked 清理桶表（持 mu）：已补满（或不限速且空闲）的桶与新建桶等价，删除无损；
// 仍有欠账的桶必须保留，否则后来者拿到满额突发、欠账被免掉；
// 仍超过容量上限（大量并发活跃 token）时淘汰最久未用的桶，宁可让其重新得到一次突发额度，也不让表无限增长。
func (l *BandwidthLimiter) sweepLocked(now time.Time) {
	maxB := l.maxBuckets
	if maxB <= 0 {
		maxB = defaultMaxBandwidthBuckets
	}
	if len(l.buckets) < maxB && now.Sub(l.lastSweep) < bandwidthSweepInterval {
		return
	}
	l.lastSweep = now
	for k, b := range l.buckets {
		idle := now.Sub(b.last)
		if b.curRate == 0 {
			if idle > idleBucketTTL {
				delete(l.buckets, k)
			}
		} else if b.tokens+idle.Seconds()*b.curRate >= 2*b.curRate {
			delete(l.buckets, k)
		}
	}
	for len(l.buckets) >= maxB {
		var oldKey string
		var oldAt time.Time
		for k, b := range l.buckets {
			if oldKey == "" || b.last.Before(oldAt) {
				oldKey, oldAt = k, b.last
			}
		}
		delete(l.buckets, oldKey)
	}
}

// ==========================================
// 3. Dial Guard & SSRF Protection
// ==========================================

// IsBlockedTarget returns true if target must not be dialed (loopback, private, CGNAT, etc.)
func IsBlockedTarget(target string) (bool, string) {
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	host = strings.TrimSpace(host)
	if host == "" {
		return true, "empty host"
	}
	low := strings.ToLower(host)
	if low == "localhost" || low == "localhost." {
		return true, "localhost"
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false, ""
	}
	return IsBlockedIP(ip)
}

// IsBlockedIP 判定 ip 是否禁止作为代理目的地址，委托统一 ACL（dest_acl.go），
// 与 CONNECT-IP 路径同一套规则，并包含 edge 本机地址。
func IsBlockedIP(ip net.IP) (bool, string) {
	if ip == nil {
		return true, "nil ip"
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true, "invalid"
	}
	return destinationBlocked(addr, edgeLocalAddrs())
}

// WarpRouteConfig holds the upstream Cloudflare WARP proxy address and routing scope
type WarpRouteConfig struct {
	ProxyAddr string // e.g. "127.0.0.1:40000"
	WarpAll   bool   // true: route all outbound traffic; false: AI & Google domains only
}

// DialGuard provides concurrency limiting, SSRF protection, and intelligent Cloudflare WARP upstream routing
type DialGuard struct {
	sem          chan struct{}
	tokMu        sync.Mutex     // 保护 perTok
	perTok       map[string]int // 每个 token 正在拨号（含排队等待）的数量
	perTokMax    int            // 单个 token 的并发拨号上限
	AllowLocal   bool
	warpCfg      atomic.Pointer[WarpRouteConfig]
	warpHealthy  atomic.Bool
	probeTrigger chan struct{}
	stopCh       chan struct{}
	closeOnce    sync.Once
	lookupIP     func(ctx context.Context, host string) ([]net.IPAddr, error)
}

// maxDialsPerToken 是单个 token 并发拨号数的绝对上限；同时不超过总量的 1/8（见 NewDialGuard），
// 防止一个用户的批量拨号占满全局信号量，让其他用户排队到超时（估算，待实测）。
const maxDialsPerToken = 32

// 拨号路径的可判定错误：调用方据此映射 C1 §7 的拒绝响应，而不是依赖错误文本。
var (
	errDialTokenLimit = errors.New("per-token dial limit exceeded")
	errDialQueueFull  = errors.New("dial queue full")
	errBlockedTarget  = errors.New("blocked target IP")
	errWarpFailClosed = errors.New("AERO_WARP_FAIL_CLOSED")
)

// NewDialGuard creates a DialGuard; maxConcurrent <= 0 defaults to 256
func NewDialGuard(maxConcurrent int) *DialGuard {
	if maxConcurrent <= 0 {
		maxConcurrent = 256
	}
	perTokMax := maxConcurrent / 8
	if perTokMax > maxDialsPerToken {
		perTokMax = maxDialsPerToken
	}
	if perTokMax < 1 {
		perTokMax = 1
	}
	dg := &DialGuard{
		sem:          make(chan struct{}, maxConcurrent),
		perTok:       make(map[string]int),
		perTokMax:    perTokMax,
		probeTrigger: make(chan struct{}, 1),
		stopCh:       make(chan struct{}),
		lookupIP:     net.DefaultResolver.LookupIPAddr,
	}
	dg.warpCfg.Store(&WarpRouteConfig{})
	dg.warpHealthy.Store(true)
	go dg.backgroundWarpHealthChecker()
	return dg
}

// Close gracefully stops the background WARP health checker
func (g *DialGuard) Close() {
	if g != nil {
		g.closeOnce.Do(func() {
			close(g.stopCh)
		})
	}
}

// SetWarpProxy configures upstream Cloudflare WARP SOCKS5 proxy
func (g *DialGuard) SetWarpProxy(proxyAddr string, warpAll ...bool) {
	all := true
	if len(warpAll) > 0 {
		all = warpAll[0]
	}
	if g != nil {
		cleanAddr := strings.TrimSpace(proxyAddr)
		g.warpCfg.Store(&WarpRouteConfig{ProxyAddr: cleanAddr, WarpAll: all})
		if cleanAddr != "" {
			select {
			case g.probeTrigger <- struct{}{}:
			default:
			}
		}
	}
}

// GetWarpStatus returns the current WARP proxy address, full-route flag, enabled state, and health
func (g *DialGuard) GetWarpStatus() (proxy string, all bool, enabled bool, healthy bool) {
	if g == nil {
		return "", false, false, false
	}
	cfg := g.warpCfg.Load()
	if cfg == nil || cfg.ProxyAddr == "" {
		return "", false, false, false
	}
	return cfg.ProxyAddr, cfg.WarpAll, true, g.warpHealthy.Load()
}

// acquireToken 占用 token 的一个拨号名额；超限立即返回 false，不占全局槽位。token 为空不限制。
func (g *DialGuard) acquireToken(token string) bool {
	if g == nil || token == "" || g.perTok == nil {
		return true
	}
	g.tokMu.Lock()
	defer g.tokMu.Unlock()
	if g.perTok[token] >= g.perTokMax {
		return false
	}
	g.perTok[token]++
	return true
}

func (g *DialGuard) releaseToken(token string) {
	if g == nil || token == "" || g.perTok == nil {
		return
	}
	g.tokMu.Lock()
	defer g.tokMu.Unlock()
	if g.perTok[token] <= 1 {
		delete(g.perTok, token)
	} else {
		g.perTok[token]--
	}
}

// DialTimeoutFor dials with concurrency limiting (global and per token), SSRF protection, and WARP unblocking.
// token 非空时，该 token 并发拨号数超过上限立即返回 errDialTokenLimit。
func (g *DialGuard) DialTimeoutFor(token, network, address string, timeout time.Duration) (net.Conn, error) {
	if !g.acquireToken(token) {
		return nil, errDialTokenLimit
	}
	defer g.releaseToken(token)

	dialFn := safeDial
	if g != nil && g.AllowLocal {
		dialFn = net.DialTimeout
	}

	// 全局拨号信号量：WARP 通道与直连一样受并发上限约束，避免经 WARP 的拨号绕过上限耗尽资源。
	if g != nil && g.sem != nil {
		t := time.NewTimer(timeout)
		select {
		case g.sem <- struct{}{}:
			t.Stop()
			defer func() { <-g.sem }()
		case <-t.C:
			return nil, errDialQueueFull
		}
	}

	var warpCfg *WarpRouteConfig
	if g != nil {
		warpCfg = g.warpCfg.Load()
	}
	hasWarp := warpCfg != nil && warpCfg.ProxyAddr != ""

	// WARP 出站通道：当配置远端 VPS 运行了 Cloudflare WARP SOCKS5 代理时，
	// 若开启 warpAll 或目标属于 AI 域名，经由 WARP 出口转发，消灭数据中心 IP 标记。
	// 进入此分支的目标一律 fail-closed：WARP 不可用时拒绝，不回落直连。
	if g != nil && hasWarp && (warpCfg.WarpAll || isTargetAIDomain(address)) {
		if err := g.checkWarpTarget(address, timeout); err != nil {
			return nil, err
		}
		if g.warpHealthy.Load() {
			c, err := dialViaSOCKS5(warpCfg.ProxyAddr, address, timeout)
			if err == nil {
				return c, nil
			}
			g.warpHealthy.Store(false)
			select {
			case g.probeTrigger <- struct{}{}:
			default:
			}
			log.Printf("[WARP-CIRCUIT-OPEN] Upstream WARP dial failed for %s (%v). Circuit tripped.", address, err)
		}
		return nil, fmt.Errorf("%w: direct dial refused to prevent AI region leak (target: %s)", errWarpFailClosed, address)
	}

	return dialFn(network, address, timeout)
}

func (g *DialGuard) backgroundWarpHealthChecker() {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-g.stopCh:
			return
		case <-ticker.C:
		case <-g.probeTrigger:
		}

		if g == nil {
			continue
		}
		cfg := g.warpCfg.Load()
		if cfg == nil || cfg.ProxyAddr == "" {
			continue
		}

		probeConn, err := net.DialTimeout("tcp", cfg.ProxyAddr, 1500*time.Millisecond)
		if err == nil {
			_ = probeConn.Close()
			if !g.warpHealthy.Load() {
				log.Printf("[WARP-CIRCUIT-RESET] WARP proxy %s recovered. Normal routing restored.", cfg.ProxyAddr)
				g.warpHealthy.Store(true)
			}
		}
	}
}

var googleAICIDRs = parseAICIDRs([]string{
	"142.250.0.0/16",
	"172.217.0.0/16",
	"216.58.192.0/19",
	"108.177.0.0/17",
	"74.125.0.0/16",
	"173.194.0.0/16",
	"64.233.160.0/19",
	"66.249.64.0/19",
	"2607:f8b0::/32",
	"2001:4860::/32",
})

func parseAICIDRs(cidrs []string) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, ipNet, err := net.ParseCIDR(c)
		if err == nil && ipNet != nil {
			nets = append(nets, ipNet)
		}
	}
	return nets
}

func isTargetAIDomain(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	host = strings.Trim(strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), "."), "[]")
	if host == "" {
		return false
	}

	if ip := net.ParseIP(host); ip != nil {
		for _, ipNet := range googleAICIDRs {
			if ipNet.Contains(ip) {
				return true
			}
		}
		return false
	}

	aiSuffixes := []string{
		"google.com",
		"googleapis.com",
		"gstatic.com",
		"googleusercontent.com",
		"ggpht.com",
		"youtube.com",
		"ytimg.com",
		"openai.com",
		"chatgpt.com",
		"oaistatic.com",
		"oaiusercontent.com",
		"anthropic.com",
		"claude.ai",
		"ai.google.dev",
		"makersuite.google.com",
		"aistudio.google.com",
		"gemini.google.com",
		"clients6.google.com",
		"generativelanguage.googleapis.com",
		"deepmind.google",
		"deepmind.com",
		"bing.com",
		"copilot.microsoft.com",
		"perplexity.ai",
		"x.ai",
		"grok.com",
		"mistral.ai",
		"groq.com",
		"cohere.ai",
		"together.xyz",
		"replicate.com",
		"openrouter.ai",
		"fireworks.ai",
		"cursor.sh",
		"cursorapi.com",
	}

	for _, suffix := range aiSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func dialViaSOCKS5(proxyAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	tcpNet := "tcp4"
	proxyHost, _, _ := net.SplitHostPort(proxyAddr)
	if ip := net.ParseIP(proxyHost); ip != nil && ip.To4() == nil {
		tcpNet = "tcp"
	}
	conn, err := net.DialTimeout(tcpNet, proxyAddr, timeout)
	if err != nil {
		return nil, &socksUpstreamError{kind: socksFaultConnect, err: err}
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("invalid target address: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		_ = conn.Close()
		return nil, fmt.Errorf("invalid port in %s", targetAddr)
	}

	// 1. SOCKS5 握手: 客户端问候 [VER=5, NMETHODS=1, METHOD=0 (No Auth)]
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, &socksUpstreamError{kind: socksFaultHandshake, err: fmt.Errorf("socks5 greeting failed: %w", err)}
	}

	// 读取服务端选择
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		_ = conn.Close()
		return nil, &socksUpstreamError{kind: socksFaultHandshake, err: fmt.Errorf("socks5 auth resp failed: %w", err)}
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		_ = conn.Close()
		return nil, &socksUpstreamError{kind: socksFaultHandshake, err: fmt.Errorf("socks5 auth rejected: 0x%02x", resp[1])}
	}

	// 2. CONNECT 请求 [VER=5, CMD=1 (CONNECT), RSV=0, ATYP=..., DST.ADDR, DST.PORT]
	var req []byte
	ip := net.ParseIP(host)
	if ip4 := ip.To4(); ip4 != nil {
		req = make([]byte, 4+net.IPv4len+2)
		req[0] = 0x05
		req[1] = 0x01
		req[2] = 0x00
		req[3] = 0x01 // IPv4
		copy(req[4:4+net.IPv4len], ip4)
		binary.BigEndian.PutUint16(req[4+net.IPv4len:], uint16(port))
	} else if ip6 := ip.To16(); ip6 != nil {
		req = make([]byte, 4+net.IPv6len+2)
		req[0] = 0x05
		req[1] = 0x01
		req[2] = 0x00
		req[3] = 0x04 // IPv6
		copy(req[4:4+net.IPv6len], ip6)
		binary.BigEndian.PutUint16(req[4+net.IPv6len:], uint16(port))
	} else {
		// 域名 (FQDN)
		if len(host) > 255 {
			_ = conn.Close()
			return nil, fmt.Errorf("domain name too long: %s", host)
		}
		req = make([]byte, 4+1+len(host)+2)
		req[0] = 0x05
		req[1] = 0x01
		req[2] = 0x00
		req[3] = 0x03 // Domain name
		req[4] = byte(len(host))
		copy(req[5:5+len(host)], host)
		binary.BigEndian.PutUint16(req[5+len(host):], uint16(port))
	}

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect request failed: %w", err)
	}

	// 3. 读取连接响应 [VER, REP, RSV, ATYP, BND.ADDR, BND.PORT]
	connResp := make([]byte, 4)
	if _, err := io.ReadFull(conn, connResp); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect resp header failed: %w", err)
	}
	if connResp[1] != 0x00 {
		_ = conn.Close()
		return nil, &socksReplyError{code: connResp[1], what: "connect"}
	}

	// 消费剩余的绑定地址
	switch connResp[3] {
	case 0x01: // IPv4
		bnd := make([]byte, 4+2)
		_, _ = io.ReadFull(conn, bnd)
	case 0x04: // IPv6
		bnd := make([]byte, 16+2)
		_, _ = io.ReadFull(conn, bnd)
	case 0x03: // Domain
		lenBuf := make([]byte, 1)
		_, _ = io.ReadFull(conn, lenBuf)
		bnd := make([]byte, int(lenBuf[0])+2)
		_, _ = io.ReadFull(conn, bnd)
	}

	// 连接成功后清除滑动 deadline，恢复长连接全双工通信
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

var socks5UDPReadPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

var socks5UDPWritePool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

type socksTargetAddr struct {
	network string
	addr    string
}

func (a socksTargetAddr) Network() string { return a.network }
func (a socksTargetAddr) String() string  { return a.addr }

// socks5UDPConn wraps a UDP connection associate session with an upstream SOCKS5 proxy
type socks5UDPConn struct {
	tcpConn   net.Conn
	udpConn   *net.UDPConn
	relayAddr *net.UDPAddr
	targetHdr []byte
	raddr     net.Addr
	closeOnce sync.Once
	closed    atomic.Bool
}

func (c *socks5UDPConn) Read(p []byte) (int, error) {
	bufPtr := socks5UDPReadPool.Get().(*[]byte)
	defer socks5UDPReadPool.Put(bufPtr)
	rawBuf := *bufPtr

	for {
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		n, err := c.udpConn.Read(rawBuf)
		if err != nil {
			return 0, err
		}
		if n < 4 {
			continue
		}
		if rawBuf[0] != 0x00 || rawBuf[1] != 0x00 {
			continue
		}
		if rawBuf[2] != 0x00 {
			// RFC 1928: fragment dropped
			continue
		}
		var hdrLen int
		switch rawBuf[3] {
		case 0x01: // IPv4 (4 bytes IP + 2 bytes port)
			hdrLen = 10
		case 0x04: // IPv6 (16 bytes IP + 2 bytes port)
			hdrLen = 22
		case 0x03: // Domain (1 byte len + domain + 2 bytes port)
			if n < 5 {
				continue
			}
			dLen := int(rawBuf[4])
			hdrLen = 7 + dLen
		default:
			continue
		}
		if n < hdrLen {
			continue
		}
		payload := rawBuf[hdrLen:n]
		copied := copy(p, payload)
		return copied, nil
	}
}

func (c *socks5UDPConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	hdrLen := len(c.targetHdr)
	totalLen := hdrLen + len(p)
	if totalLen <= 65535 {
		bufPtr := socks5UDPWritePool.Get().(*[]byte)
		defer socks5UDPWritePool.Put(bufPtr)
		buf := *bufPtr
		copy(buf[:hdrLen], c.targetHdr)
		copy(buf[hdrLen:totalLen], p)
		_, err := c.udpConn.Write(buf[:totalLen])
		if err != nil {
			return 0, err
		}
		return len(p), nil
	}
	packet := make([]byte, totalLen)
	copy(packet[:hdrLen], c.targetHdr)
	copy(packet[hdrLen:], p)
	_, err := c.udpConn.Write(packet)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socks5UDPConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if c.udpConn != nil {
			_ = c.udpConn.Close()
		}
		if c.tcpConn != nil {
			_ = c.tcpConn.Close()
		}
	})
	return nil
}

func (c *socks5UDPConn) LocalAddr() net.Addr {
	if c.udpConn != nil {
		return c.udpConn.LocalAddr()
	}
	return nil
}

func (c *socks5UDPConn) RemoteAddr() net.Addr {
	return c.raddr
}

func (c *socks5UDPConn) SetDeadline(t time.Time) error {
	if c.udpConn != nil {
		return c.udpConn.SetDeadline(t)
	}
	return nil
}

func (c *socks5UDPConn) SetReadDeadline(t time.Time) error {
	if c.udpConn != nil {
		return c.udpConn.SetReadDeadline(t)
	}
	return nil
}

func (c *socks5UDPConn) SetWriteDeadline(t time.Time) error {
	if c.udpConn != nil {
		return c.udpConn.SetWriteDeadline(t)
	}
	return nil
}

func dialUDPViaSOCKS5(proxyAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	tcpNet := "tcp4"
	proxyHost, _, _ := net.SplitHostPort(proxyAddr)
	if ip := net.ParseIP(proxyHost); ip != nil && ip.To4() == nil {
		tcpNet = "tcp"
	}
	tcpConn, err := net.DialTimeout(tcpNet, proxyAddr, timeout)
	if err != nil {
		return nil, &socksUpstreamError{kind: socksFaultConnect, err: err}
	}
	_ = tcpConn.SetDeadline(time.Now().Add(timeout))
	if tc, ok := tcpConn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}

	// 1. SOCKS5 握手: 客户端问候 [VER=5, NMETHODS=1, METHOD=0 (No Auth)]
	if _, err := tcpConn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = tcpConn.Close()
		return nil, &socksUpstreamError{kind: socksFaultHandshake, err: fmt.Errorf("socks5 greeting failed: %w", err)}
	}

	authResp := make([]byte, 2)
	if _, err := io.ReadFull(tcpConn, authResp); err != nil {
		_ = tcpConn.Close()
		return nil, &socksUpstreamError{kind: socksFaultHandshake, err: fmt.Errorf("socks5 auth resp failed: %w", err)}
	}
	if authResp[0] != 0x05 || authResp[1] != 0x00 {
		_ = tcpConn.Close()
		return nil, &socksUpstreamError{kind: socksFaultHandshake, err: fmt.Errorf("socks5 auth rejected: 0x%02x", authResp[1])}
	}

	// 2. UDP ASSOCIATE 请求 [VER=5, CMD=3 (UDP ASSOCIATE), RSV=0, ATYP=1, 0.0.0.0:0]
	if _, err := tcpConn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = tcpConn.Close()
		return nil, fmt.Errorf("socks5 udp associate request failed: %w", err)
	}

	// 3. 读取连接响应头 [VER, REP, RSV, ATYP]
	respHdr := make([]byte, 4)
	if _, err := io.ReadFull(tcpConn, respHdr); err != nil {
		_ = tcpConn.Close()
		return nil, fmt.Errorf("socks5 udp associate resp header failed: %w", err)
	}
	if respHdr[0] != 0x05 {
		_ = tcpConn.Close()
		return nil, fmt.Errorf("socks5 udp associate invalid version: 0x%02x", respHdr[0])
	}
	if respHdr[1] != 0x00 {
		_ = tcpConn.Close()
		return nil, &socksReplyError{code: respHdr[1], what: "udp associate"}
	}

	var relayIP net.IP
	var relayPort uint16
	switch respHdr[3] {
	case 0x01: // IPv4
		b := make([]byte, 4+2)
		if _, err := io.ReadFull(tcpConn, b); err != nil {
			_ = tcpConn.Close()
			return nil, fmt.Errorf("socks5 read bnd.addr ipv4 failed: %w", err)
		}
		relayIP = net.IP(b[:4])
		relayPort = binary.BigEndian.Uint16(b[4:])
	case 0x04: // IPv6
		b := make([]byte, 16+2)
		if _, err := io.ReadFull(tcpConn, b); err != nil {
			_ = tcpConn.Close()
			return nil, fmt.Errorf("socks5 read bnd.addr ipv6 failed: %w", err)
		}
		relayIP = net.IP(b[:16])
		relayPort = binary.BigEndian.Uint16(b[16:])
	case 0x03: // Domain
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(tcpConn, lenBuf); err != nil {
			_ = tcpConn.Close()
			return nil, fmt.Errorf("socks5 read bnd.addr domain len failed: %w", err)
		}
		b := make([]byte, int(lenBuf[0])+2)
		if _, err := io.ReadFull(tcpConn, b); err != nil {
			_ = tcpConn.Close()
			return nil, fmt.Errorf("socks5 read bnd.addr domain failed: %w", err)
		}
		domain := string(b[:lenBuf[0]])
		relayPort = binary.BigEndian.Uint16(b[lenBuf[0]:])
		if domain == "" || domain == "localhost" {
			tcpHost, _, _ := net.SplitHostPort(proxyAddr)
			if ip := net.ParseIP(tcpHost); ip != nil {
				relayIP = ip
			} else {
				relayIP = net.IPv4(127, 0, 0, 1)
			}
		} else {
			// 解析 BND 域名必须有超时：上游 DNS 卡住时不能让拨号一直挂着
			rctx, rcancel := context.WithTimeout(context.Background(), 5*time.Second)
			addrs, err := net.DefaultResolver.LookupIPAddr(rctx, domain)
			rcancel()
			if err != nil || len(addrs) == 0 {
				_ = tcpConn.Close()
				return nil, fmt.Errorf("socks5 resolve bnd domain %s failed: %v", domain, err)
			}
			ips := make([]net.IP, 0, len(addrs))
			for _, a := range addrs {
				ips = append(ips, a.IP)
			}
			for _, ip := range ips {
				if ip4 := ip.To4(); ip4 != nil {
					relayIP = ip4
					break
				}
			}
			if relayIP == nil {
				relayIP = ips[0]
			}
		}
	default:
		_ = tcpConn.Close()
		return nil, fmt.Errorf("socks5 unknown bnd address type: 0x%02x", respHdr[3])
	}

	_ = tcpConn.SetDeadline(time.Time{})

	if relayIP == nil || relayIP.IsUnspecified() {
		tcpHost, _, _ := net.SplitHostPort(proxyAddr)
		if ip := net.ParseIP(tcpHost); ip != nil {
			relayIP = ip
		} else {
			relayIP = net.IPv4(127, 0, 0, 1)
		}
	}

	if relayPort == 0 {
		_ = tcpConn.Close()
		return nil, fmt.Errorf("socks5 udp associate returned invalid relay port 0")
	}

	relayUDPAddr := &net.UDPAddr{
		IP:   relayIP,
		Port: int(relayPort),
	}

	udpNet := "udp4"
	if relayIP.To4() == nil {
		udpNet = "udp"
	}
	udpConn, err := net.DialUDP(udpNet, nil, relayUDPAddr)
	if err != nil {
		_ = tcpConn.Close()
		return nil, fmt.Errorf("socks5 dial relay udp %s failed: %w", relayUDPAddr, err)
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		host = targetAddr
		portStr = "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		port = 443
	}
	host = strings.Trim(strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), "."), "[]")
	if host == "" {
		_ = udpConn.Close()
		_ = tcpConn.Close()
		return nil, fmt.Errorf("empty target host in %s", targetAddr)
	}

	var targetHdr []byte
	ip := net.ParseIP(host)
	if ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			targetHdr = make([]byte, 10)
			targetHdr[3] = 0x01
			copy(targetHdr[4:8], ip4)
			binary.BigEndian.PutUint16(targetHdr[8:10], uint16(port))
		} else {
			targetHdr = make([]byte, 22)
			targetHdr[3] = 0x04
			copy(targetHdr[4:20], ip.To16())
			binary.BigEndian.PutUint16(targetHdr[20:22], uint16(port))
		}
	} else {
		if len(host) > 255 {
			_ = udpConn.Close()
			_ = tcpConn.Close()
			return nil, fmt.Errorf("domain too long: %s", host)
		}
		targetHdr = make([]byte, 7+len(host))
		targetHdr[3] = 0x03
		targetHdr[4] = byte(len(host))
		copy(targetHdr[5:5+len(host)], host)
		binary.BigEndian.PutUint16(targetHdr[5+len(host):], uint16(port))
	}

	sc := &socks5UDPConn{
		tcpConn:   tcpConn,
		udpConn:   udpConn,
		relayAddr: relayUDPAddr,
		targetHdr: targetHdr,
		raddr:     socksTargetAddr{network: "udp", addr: targetAddr},
	}

	go func() {
		buf := make([]byte, 1)
		for {
			if _, err := tcpConn.Read(buf); err != nil {
				_ = sc.Close()
				return
			}
		}
	}()

	return sc, nil
}

// ShouldRouteUDP determines whether the target UDP traffic should be routed via Cloudflare WARP.
func (g *DialGuard) ShouldRouteUDP(target string, port int) bool {
	if g == nil {
		return false
	}
	cfg := g.warpCfg.Load()
	if cfg == nil || cfg.ProxyAddr == "" {
		return false
	}
	if cfg.WarpAll {
		return true
	}
	if port == 0 {
		_, portStr, err := net.SplitHostPort(target)
		if err == nil {
			if p, err := strconv.Atoi(portStr); err == nil {
				port = p
			}
		}
	}
	if port == 443 && isTargetAIDomain(target) {
		return true
	}
	return false
}

// DialUDPViaWARP dials targetAddr using SOCKS5 UDP Associate via upstream Cloudflare WARP.
func (g *DialGuard) DialUDPViaWARP(targetAddr string, timeout time.Duration) (net.Conn, error) {
	if g == nil {
		return nil, fmt.Errorf("dial guard not configured")
	}
	cfg := g.warpCfg.Load()
	if cfg == nil || cfg.ProxyAddr == "" {
		return nil, fmt.Errorf("warp proxy not configured")
	}
	if err := g.checkWarpTarget(targetAddr, timeout); err != nil {
		return nil, err
	}
	if !g.warpHealthy.Load() {
		return nil, fmt.Errorf("%w: WARP circuit open, direct dial refused (target: %s)", errWarpFailClosed, targetAddr)
	}
	conn, err := dialUDPViaSOCKS5(cfg.ProxyAddr, targetAddr, timeout)
	if err != nil {
		g.warpHealthy.Store(false)
		select {
		case g.probeTrigger <- struct{}{}:
		default:
		}
		log.Printf("[WARP-UDP-CIRCUIT-OPEN] Upstream WARP UDP Associate failed for %s (%v). Circuit tripped.", targetAddr, err)
		return nil, fmt.Errorf("%w: WARP UDP Associate failed to prevent AI region leak (target: %s): %v", errWarpFailClosed, targetAddr, err)
	}
	return conn, nil
}

// checkWarpTarget 在 WARP 拨号前校验目标 IP 或域名解析结果，拦截内网/回环/元数据地址（SSRF 防护）。
func (g *DialGuard) checkWarpTarget(address string, timeout time.Duration) error {
	if g == nil || g.AllowLocal {
		return nil
	}
	if h, _, err := net.SplitHostPort(address); err == nil {
		address = h
	}
	host := strings.Trim(strings.TrimRight(strings.ToLower(strings.TrimSpace(address)), "."), "[]")
	addrs := []net.IPAddr{{IP: net.ParseIP(host)}}
	if addrs[0].IP == nil {
		// 不是规范 IP 字面量：必须本地解析并逐个校验。解析失败、结果为空都拒绝（fail-closed）：
		// "127.1"、"0x7f000001" 这类非规范写法本地解析不了，却可能被 WARP 远端按 inet_aton 解释成回环。
		// 局限：本地与 WARP 远端的解析结果可能不一致（DNS rebinding），这一层只是尽力而为。
		if g.lookupIP == nil {
			return fmt.Errorf("%w: warp target %q cannot be resolved locally", errBlockedTarget, host)
		}
		wait := 2 * time.Second
		if timeout > 0 && timeout < wait {
			wait = timeout
		}
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		resolved, err := g.lookupIP(ctx, host)
		cancel()
		if err != nil {
			return fmt.Errorf("warp target %q lookup failed: %w", host, err)
		}
		if len(resolved) == 0 {
			return fmt.Errorf("warp target %q lookup: %w", host, &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true})
		}
		addrs = resolved
	}
	for _, a := range addrs {
		if blocked, why := IsBlockedIP(a.IP); a.IP != nil && blocked {
			return fmt.Errorf("%w %s (%s)", errBlockedTarget, a.IP, why)
		}
	}
	return nil
}

func safeDial(network, address string, timeout time.Duration) (net.Conn, error) {
	if network == "tcp" {
		host, _, _ := net.SplitHostPort(address)
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			// Explicit IPv6 literal
		} else {
			network = "tcp4"
		}
	} else if network == "udp" {
		host, _, _ := net.SplitHostPort(address)
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			// Explicit IPv6 literal
		} else {
			network = "udp4"
		}
	}
	d := &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err == nil {
				if ip := net.ParseIP(host); ip != nil {
					if blocked, why := IsBlockedIP(ip); blocked {
						return fmt.Errorf("%w %s (%s)", errBlockedTarget, ip, why)
					}
				}
			}
			return nil
		},
	}
	return d.Dial(network, address)
}

const defaultMaxRateBuckets = 65536 // 5 分钟清扫窗口内 RateLimiter 桶上限，防止源地址洪泛耗尽内存

type RateLimiter struct {
	mu            sync.Mutex
	buckets       map[string]*rateTokenBucket
	maxPerIP      float64
	maxBuckets    int
	lastFullSweep time.Time // 表满时上一次按“空闲 1 秒”清理的时间（持 mu）
	lastSweepUnix atomic.Int64
}

type rateTokenBucket struct {
	tokens   float64
	lastTime time.Time
	rate     float64
	max      float64
}

// NewRateLimiter creates a RateLimiter; maxConnsPerIPPerSec <= 0 defaults to 200
func NewRateLimiter(maxConnsPerIPPerSec int) *RateLimiter {
	if maxConnsPerIPPerSec <= 0 {
		maxConnsPerIPPerSec = 200
	}
	return &RateLimiter{buckets: make(map[string]*rateTokenBucket), maxPerIP: float64(maxConnsPerIPPerSec), maxBuckets: defaultMaxRateBuckets}
}

// ipBucketKey 把客户端地址归并成限速/封禁用的键：IPv4（含 v4-mapped）按单个地址，IPv6 按 /64。
// 一个 /64 有 2^64 个地址，按完整地址计数时攻击者换地址即可绕过封禁并把记录表填满。
// 解析失败（非 IP 字符串）原样返回。
func ipBucketKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.WithZone("").Unmap()
	if addr.Is4() {
		return addr.String()
	}
	p, err := addr.Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

// ClientIP extracts IP from HTTP request using physical RemoteAddr
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Allow returns true if IP is allowed to connect
func (l *RateLimiter) Allow(ip string) bool {
	ip = ipBucketKey(ip)
	nowUnix := time.Now().Unix()
	// 锁外无锁检查：若距上次清理不足 120 秒，绝不进锁全量清扫！ (NEW-04)
	if nowUnix-l.lastSweepUnix.Load() > 120 {
		if l.lastSweepUnix.CompareAndSwap(l.lastSweepUnix.Load(), nowUnix) {
			l.mu.Lock()
			l.sweepLocked()
			l.mu.Unlock()
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	b, ok := l.buckets[ip]
	if !ok {
		if l.maxBuckets > 0 && len(l.buckets) >= l.maxBuckets {
			l.evictLocked(now)
		}
		l.buckets[ip] = &rateTokenBucket{
			tokens:   l.maxPerIP - 1,
			lastTime: now,
			rate:     l.maxPerIP,
			max:      l.maxPerIP,
		}
		return true
	}
	elapsed := now.Sub(b.lastTime).Seconds()
	b.tokens += elapsed * b.rate
	if b.tokens > b.max {
		b.tokens = b.max
	}
	b.lastTime = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// evictLocked 在桶表已满时为新键腾位，**绝不拒绝新键**：Allow 在 QUIC 鉴权之前被调用，源地址可以伪造，
// “满了就拒新键”会让攻击者一秒填满表、把所有新的合法客户端挡在门外（拒绝服务）。
// 空闲超过 1 秒的桶令牌已回满（rate==max），删掉它与这个键从没出现过等价，不损失任何限速状态；
// 仍然满（攻击者持续刷新）就淘汰任意一个，最坏后果只是被淘汰的键多放行一次。封禁表是 AuthFailureJail，与此无关。
func (l *RateLimiter) evictLocked(now time.Time) {
	if now.Sub(l.lastFullSweep) >= time.Second {
		l.lastFullSweep = now
		idleBefore := now.Add(-time.Second)
		for k, b := range l.buckets {
			if b.lastTime.Before(idleBefore) {
				delete(l.buckets, k)
			}
		}
	}
	if len(l.buckets) >= l.maxBuckets {
		// 取舍：被伪造源地址刷满表时，这里可能删掉一个正被限速的真实键（约 1/maxBuckets 概率），它的令牌随之重置，
		// 最坏多放行一次；换来的是新的合法客户端永远不会被拒。每秒最多一次全表扫描，随机取首个键是均摊 O(1)。
		for k := range l.buckets {
			delete(l.buckets, k)
			break
		}
	}
}

func (l *RateLimiter) sweepLocked() {
	cutoff := time.Now().Add(-5 * time.Minute)
	for k, b := range l.buckets {
		if b.lastTime.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
}
