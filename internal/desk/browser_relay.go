// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// 浏览器代理中继（ADR-0020 决定 6）。
//
// Chrome 的 --proxy-server 不支持 SOCKS5 账密，也不会替 HTTP 代理保存凭据，所以每个环境启动一个本地中继：
// 浏览器只连 127.0.0.1 上的中继（SOCKS5、无认证、只支持 CONNECT），中继再经上游 http / https / socks5 代理拨出，
// 账密由中继带给上游。目标主机名原样交给上游解析，本机不做 DNS，避免泄漏。
//
// 中继里没有任何直连路径：上游不可达或认证失败时直接拒绝该连接（fail-closed），不会回落到宿主网络。
// 监听只绑回环，同机其他进程可以连上来（与调试端口同一风险，见 ADR-0020 决定 4）。

const (
	browserRelayDefaultMaxConns    = 256
	browserRelayDefaultDial        = 50 * time.Second // 含一次重试：每次尝试最多一半。住宅网关的 SOCKS5 端口实测 TCP 连接 5 秒 + 问候 7 秒才回应
	browserRelayUpstreamDials      = 32               // 同时向上游建隧道（握手中）的上限：握手慢的网关靠并行摊薄等待，又不至于一次压几百个
	browserRelayDefaultHandshake   = 10 * time.Second
	browserRelayHalfCloseGrace     = 30 * time.Second // 一个方向结束后，等另一个方向的最长时间
	browserRelayLogInterval        = 30 * time.Second // 同类失败日志的最小间隔
	browserRelaySocksVersion       = 5
	browserRelaySocksCmdConnect    = 1
	browserRelaySocksAtypIPv4      = 1
	browserRelaySocksAtypDomain    = 3
	browserRelaySocksAtypIPv6      = 4
	browserRelaySocksRepFailure    = 1
	browserRelaySocksRepCmdUnsupp  = 7
	browserRelaySocksRepAtypUnsupp = 8
)

// errBrowserRelayAuth 表示上游拒绝了账密（HTTP 407 或 SOCKS5 认证失败）。
var errBrowserRelayAuth = errors.New("上游代理认证失败")

// browserRelayUpstream 描述一个上游代理。
type browserRelayUpstream struct {
	Scheme   string // http | https | socks5
	Host     string
	Port     int
	Username string
	Password string
}

// String 只输出不含凭据的地址，避免日志与 %v 带出密码。
func (u browserRelayUpstream) String() string {
	return fmt.Sprintf("%s://%s", u.Scheme, net.JoinHostPort(u.Host, strconv.Itoa(u.Port)))
}

// GoString 同 String，%#v 也不输出凭据。
func (u browserRelayUpstream) GoString() string { return u.String() }

func (u browserRelayUpstream) addr() string {
	return net.JoinHostPort(u.Host, strconv.Itoa(u.Port))
}

func (u browserRelayUpstream) validate() error {
	switch u.Scheme {
	case "http", "https", "socks5":
	default:
		return fmt.Errorf("不支持的上游代理协议 %q", u.Scheme)
	}
	if err := browserRelayCheckHost(u.Host); err != nil {
		return fmt.Errorf("上游主机非法: %w", err)
	}
	if u.Port <= 0 || u.Port > 65535 {
		return fmt.Errorf("上游端口非法: %d", u.Port)
	}
	if u.Scheme == "socks5" && (len(u.Username) > 255 || len(u.Password) > 255) {
		return errors.New("SOCKS5 用户名或密码超过 255 字节")
	}
	return nil
}

// browserRelayCheckHost 拒绝空串、控制字符、空白与会破坏 CONNECT 请求行的字符。
func browserRelayCheckHost(h string) error {
	if h == "" {
		return errors.New("主机为空")
	}
	if len(h) > 253 {
		return errors.New("主机名过长")
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c <= 0x20 || c >= 0x7f || strings.IndexByte("/\\@?#", c) >= 0 {
			return fmt.Errorf("主机含非法字符 0x%02x", c)
		}
	}
	return nil
}

// browserRelayConfig 是启动中继的参数。零值字段取默认。
type browserRelayConfig struct {
	Upstream         browserRelayUpstream
	MaxConns         int           // 同时连接数上限（含握手中的）
	DialTimeout      time.Duration // 连上游并完成上游握手的总时限
	HandshakeTimeout time.Duration // 浏览器侧 SOCKS5 握手时限
	Logf             func(format string, args ...any)

	// 以下仅供测试注入。
	dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	tlsConfig *tls.Config
	onRelease func() // 一个浏览器连接处理完毕、名额已释放后调用，用于测试做事件驱动等待
}

// browserRelayStats 是中继的运行计数，供“注入健康”类展示使用。
type browserRelayStats struct {
	Active    int    // 当前连接数
	Accepted  uint64 // 已接受的浏览器连接数
	Failed    uint64 // 上游连接失败数
	LastError string // 最近一次上游失败原因（不含凭据与目标）

	HandshakeAvg     time.Duration // 完整上游握手（TCP+问候+认证+CONNECT）的指数平均
	HandshakeSlowest time.Duration
	PoolHits         uint64 // 浏览器连接直接用上待命连接的次数
	PoolIdle         int    // 当前待命连接数
}

// browserRelay 是一个运行中的本地中继。
type browserRelay struct {
	cfg     browserRelayConfig
	ln      net.Listener
	ctx     context.Context
	cancel  context.CancelFunc
	sem     chan struct{}
	dialSem chan struct{} // 上游握手并发上限
	pool    browserRelayPool
	wg      sync.WaitGroup

	closeOnce sync.Once

	mu       sync.Mutex
	closed   bool
	conns    map[net.Conn]struct{} // 浏览器侧与上游侧的连接都登记在这里，Close 时统一关闭
	active   int                   // 浏览器侧连接数（与 MaxConns 同口径）
	accepted uint64
	failed   uint64
	lastErr  string
	lastLog  time.Time
}

// startBrowserRelay 校验参数、监听 127.0.0.1 随机端口并开始接受连接。调用方负责 Close。
func startBrowserRelay(cfg browserRelayConfig) (*browserRelay, error) {
	if err := cfg.Upstream.validate(); err != nil {
		return nil, err
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = browserRelayDefaultMaxConns
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = browserRelayDefaultDial
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = browserRelayDefaultHandshake
	}
	if cfg.dial == nil {
		d := &net.Dialer{}
		cfg.dial = d.DialContext
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("监听中继端口失败: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &browserRelay{
		cfg:     cfg,
		ln:      ln,
		ctx:     ctx,
		cancel:  cancel,
		sem:     make(chan struct{}, cfg.MaxConns),
		dialSem: make(chan struct{}, browserRelayUpstreamDials),
		conns:   make(map[net.Conn]struct{}),
	}
	r.wg.Add(1)
	go r.acceptLoop()
	if cfg.Upstream.Scheme == "socks5" {
		r.wg.Add(1)
		go r.poolJanitor()
	}
	return r, nil
}

// String 只输出监听地址与上游（不含凭据）；cfg 里有密码，防止 %+v 打印整个结构时带出。
func (r *browserRelay) String() string {
	return fmt.Sprintf("browserRelay{listen=%s upstream=%s}", r.ln.Addr(), r.cfg.Upstream)
}

// GoString 同 String。
func (r *browserRelay) GoString() string { return r.String() }

// Addr 返回浏览器应使用的本地地址 host:port（SOCKS5）。
func (r *browserRelay) Addr() string { return r.ln.Addr().String() }

// Stats 返回当前计数快照。
func (r *browserRelay) Stats() browserRelayStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := browserRelayStats{Active: r.active, Accepted: r.accepted, Failed: r.failed, LastError: r.lastErr}
	st.HandshakeAvg, st.HandshakeSlowest, st.PoolHits, st.PoolIdle = r.poolStats() // 锁序：r.mu → pool.mu；池的代码从不在持有 pool.mu 时去拿 r.mu
	return st
}

// Close 停止监听、关闭所有连接并等待内部 goroutine 退出。可重复调用。
func (r *browserRelay) Close() error {
	r.closeOnce.Do(func() {
		r.cancel()
		r.closePool()
		_ = r.ln.Close() // 关闭失败无可补救，资源随进程回收
		r.mu.Lock()
		r.closed = true
		open := make([]net.Conn, 0, len(r.conns))
		for c := range r.conns {
			open = append(open, c)
		}
		r.mu.Unlock()
		// 解锁后再关：TLS 连接关闭可能要等一会儿，不能占着 mu 堵住 untrack 与 Stats。
		for _, c := range open {
			_ = c.Close() // 关闭失败无可补救，资源随进程回收
		}
	})
	r.wg.Wait()
	return nil
}

func (r *browserRelay) logf(format string, args ...any) {
	if r.cfg.Logf != nil {
		r.cfg.Logf(format, args...)
	}
}

// logLimited 写一行日志，两次之间至少间隔 browserRelayLogInterval，防止异常时刷屏。
func (r *browserRelay) logLimited(format string, args ...any) {
	r.mu.Lock()
	now := time.Now()
	ok := now.Sub(r.lastLog) >= browserRelayLogInterval
	if ok {
		r.lastLog = now
	}
	r.mu.Unlock()
	if ok {
		r.logf(format, args...)
	}
}

// track 登记一个连接；中继已关闭时立即关掉它并返回 false。
func (r *browserRelay) track(c net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		_ = c.Close() // 关闭失败无可补救，资源随进程回收
		return false
	}
	r.conns[c] = struct{}{}
	return true
}

func (r *browserRelay) untrack(c net.Conn) {
	r.mu.Lock()
	delete(r.conns, c)
	r.mu.Unlock()
	_ = c.Close() // 关闭失败无可补救，资源随进程回收
}

func (r *browserRelay) acceptLoop() {
	defer r.wg.Done()
	var backoff time.Duration
	for {
		c, err := r.ln.Accept()
		if err != nil {
			if r.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// 其余错误（如句柄耗尽）视为暂时的，退避后重试；Close 会通过 ctx 结束重试。
			backoff = min(max(backoff*2, 5*time.Millisecond), time.Second)
			r.logLimited("[BROWSER-RELAY] Accept 失败，%v 后重试: %v", backoff, err)
			select {
			case <-time.After(backoff):
				continue
			case <-r.ctx.Done():
				return
			}
		}
		backoff = 0
		select {
		case r.sem <- struct{}{}:
		default:
			// 超过上限：直接断开，不占握手资源。
			_ = c.Close() // 关闭失败无可补救，资源随进程回收
			continue
		}
		if !r.track(c) {
			<-r.sem
			continue
		}
		r.mu.Lock()
		r.accepted++
		r.active++
		r.mu.Unlock()
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer func() {
				<-r.sem
				if r.cfg.onRelease != nil {
					r.cfg.onRelease()
				}
			}()
			defer func() {
				r.mu.Lock()
				r.active--
				r.mu.Unlock()
			}()
			defer r.untrack(c)
			r.handle(c)
		}()
	}
}

// handle 处理一个浏览器连接：SOCKS5 握手 → 经上游拨目标 → 双向转发。
func (r *browserRelay) handle(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(r.cfg.HandshakeTimeout)) // 连接已坏时后续读写会直接报错
	host, port, err := browserRelaySocksAccept(c)
	if err != nil {
		browserRelayDrainClose(c) // 握手错误已在 browserRelaySocksAccept 里回复；不记录目标
		return
	}

	up, err := r.dialUpstreamRetry(host, port)
	// 拨号可能已用掉握手截止时间，回复前重设，保证回复能写出去。
	_ = c.SetDeadline(time.Now().Add(r.cfg.HandshakeTimeout)) // 连接已坏时下面的写会报错
	if err != nil {
		r.noteFailure(err)
		_ = browserRelaySocksReply(c, browserRelaySocksRepFailure) // 写失败说明浏览器已断开，随后即返回
		return
	}
	if !r.track(up) {
		return
	}
	defer r.untrack(up)

	if err := browserRelaySocksReply(c, 0); err != nil {
		return // 浏览器已断开，不进入转发
	}
	_ = c.SetDeadline(time.Time{}) // 清除失败也只会让后续读写更早报错
	r.pipe(c, up)
}

// browserRelayDrainClose 在握手被拒绝后体面地结束连接：先半关闭写端（拒绝回复随 FIN 发出），再在短时限内排空对端还没发完的数据。
// 直接带着未读数据关闭会让内核发 RST，Windows 上浏览器一侧会丢掉已收到的拒绝回复（读到“forcibly closed”），
// 表现为连接重置而不是明确的 SOCKS5 错误码。
func browserRelayDrainClose(c net.Conn) {
	if tc, ok := c.(interface{ CloseWrite() error }); ok {
		_ = tc.CloseWrite() // 失败说明连接已坏，随后的排空会立刻返回
	}
	_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond)) // 连接已坏时排空会直接返回
	_, _ = io.Copy(io.Discard, io.LimitReader(c, 64<<10))         // 超时、EOF 或上限都只是结束排空
}

// dialUpstreamRetry 经上游拨目标：受上游并发上限约束，失败且像是暂时性问题（超时、被重置、对端关闭）时再试一次。
// 总时限是 DialTimeout，每次尝试最多一半。认证失败、上游明确拒绝等确定性失败不重试。
func (r *browserRelay) dialUpstreamRetry(host string, port int) (net.Conn, error) {
	total, cancelTotal := context.WithTimeout(r.ctx, r.cfg.DialTimeout)
	defer cancelTotal()
	// 先试待命池：握手最慢的那一步已经做完，只需再发 CONNECT。待命连接已被对端关掉（含被静默丢弃而读不到回应）则改走新建。
	// 待命 CONNECT 单独限时（总时限的 1/4），给新建留足余量。
	if c := r.takeIdle(); c != nil {
		ictx, icancel := context.WithTimeout(total, r.cfg.DialTimeout/4)
		stale, err := r.requestOnIdle(ictx, c, host, port)
		icancel()
		switch {
		case err == nil:
			r.pool.mu.Lock()
			r.pool.hits++
			r.pool.mu.Unlock()
			r.kickWarm()
			return c, nil
		case !stale:
			return nil, err
		}
		if total.Err() != nil {
			return nil, fmt.Errorf("待命连接失效且总时限已到: %w", total.Err())
		}
	}
	select { // 排队也计入总时限：浏览器早已放弃的连接不再替它去拨上游
	case r.dialSem <- struct{}{}:
		defer func() { <-r.dialSem }()
	case <-total.Done():
		return nil, fmt.Errorf("等待上游拨号名额超时: %w", total.Err())
	}
	r.kickWarm() // 拿到名额之后再补待命：浏览器自己的连接优先
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		t1 := time.Now() // 按单次尝试计时：失败重试前的等待不算进网关的握手耗时
		ctx, cancel := context.WithTimeout(total, r.cfg.DialTimeout/2)
		var c net.Conn
		c, err = r.dialUpstream(ctx, host, port)
		cancel()
		if err == nil {
			r.noteHandshake(time.Since(t1))
			r.poolRecovered()
			r.kickWarm() // 刚得知握手偏慢：马上开始补待命连接
			return c, nil
		}
		if total.Err() != nil || r.ctx.Err() != nil || !browserRelayTransient(err) {
			break
		}
	}
	return nil, err
}

// browserRelayNoRetry 标记“凭据已经发给上游之后”的失败：上游可能已把它记作一次认证失败，
// 很多住宅代理商对连续认证失败按来源 IP 封禁，所以这类失败不重试。
type browserRelayNoRetry struct{ err error }

func (e *browserRelayNoRetry) Error() string { return e.err.Error() }
func (e *browserRelayNoRetry) Unwrap() error { return e.err }

// browserRelayTransient 判断一次上游失败是否像暂时性问题（值得立刻重试）。
func browserRelayTransient(err error) bool {
	var nr *browserRelayNoRetry
	if err == nil || errors.Is(err, errBrowserRelayAuth) || errors.As(err, &nr) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	// 对端关闭后本机再写：Linux 报 ECONNRESET/EPIPE，Windows 常报 WSAECONNABORTED（文案“established connection was aborted”）。
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	m := err.Error()
	return strings.Contains(m, "connection reset") || strings.Contains(m, "broken pipe") || strings.Contains(m, "forcibly closed") ||
		strings.Contains(m, "connection was aborted") || strings.Contains(m, "connection aborted")
}

// checkRoundTrip 经上游建隧道并发一个最小 HTTP 请求，确认有数据返回。
// 只验证“隧道已建立”不够：有的 SOCKS5 网关对任何目标都先回成功，之后并不真正转发，浏览器就是什么都打不开。
func (r *browserRelay) checkRoundTrip(ctx context.Context, host string, port int) error {
	c, err := r.dialUpstream(ctx, host, port)
	if err != nil {
		return err
	}
	defer c.Close() // 只做检查，关闭失败无影响
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl) // 连接已坏时后续读写会直接报错
	}
	if _, err := io.WriteString(c, "HEAD / HTTP/1.0\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"); err != nil {
		return fmt.Errorf("隧道已建立，但发送请求失败: %w", err)
	}
	var buf [5]byte
	if _, err := io.ReadFull(c, buf[:]); err != nil {
		return fmt.Errorf("隧道已建立（%s:%d），但发出请求后没有收到数据（%v）：上游代理可能并不真正转发该目标，或代理协议选错", host, port, err)
	}
	if string(buf[:]) != "HTTP/" {
		return fmt.Errorf("隧道已建立（%s:%d），但返回的不是 HTTP 响应：上游代理可能不是你选的协议", host, port)
	}
	return nil
}

// checkTLS 经上游建隧道并完成一次到 host:443 的 TLS 握手（含证书校验），验证 HTTPS 端到端可用。
func (r *browserRelay) checkTLS(ctx context.Context, host string) error {
	c, err := r.dialUpstream(ctx, host, 443)
	if err != nil {
		return err
	}
	defer c.Close() // 只做检查，关闭失败无影响
	tc := tls.Client(c, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("隧道已建立，但经它与 %s 的 TLS 握手失败: %w", host, err)
	}
	return nil
}

// noteFailure 记录一次上游失败；日志按时间间隔限频，且不含目标主机。
func (r *browserRelay) noteFailure(err error) {
	r.mu.Lock()
	r.failed++
	r.lastErr = err.Error()
	n := r.failed
	r.mu.Unlock()
	r.logLimited("[BROWSER-RELAY] 上游 %s 连接失败（累计 %d 次）: %v", r.cfg.Upstream, n, err)
}

// dialUpstream 连接上游并让它建立到 host:port 的隧道。失败时不会回落直连。
func (r *browserRelay) dialUpstream(ctx context.Context, host string, port int) (net.Conn, error) {
	return browserDialVia(ctx, r.cfg.dial, r.cfg.Upstream, r.cfg.tlsConfig, host, port)
}

// browserDialVia 经代理 u（http / https / socks5）建立到 host:port 的隧道；dial 用来连 u 本身。
// 中继的上游拨号与“链式”的上一跳共用这一份握手代码。
func browserDialVia(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), u browserRelayUpstream, tlsConfig *tls.Config, host string, port int) (net.Conn, error) {
	t0 := time.Now()
	raw, err := dial(ctx, "tcp", u.addr())
	if err != nil {
		return nil, fmt.Errorf("连接代理 %s 失败（TCP 连接等待了 %dms）: %w", u, time.Since(t0).Milliseconds(), err)
	}
	tConn := time.Since(t0)
	// ctx 结束（超时或中继关闭）时关闭连接，打断下面的握手读写。
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() }) // 关闭失败无可补救，资源随进程回收
	fail := func(err error) (net.Conn, error) {
		stop()
		_ = raw.Close() // 关闭失败无可补救，资源随进程回收
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl) // 连接已坏时后续读写会直接报错
	}

	var c net.Conn = raw
	if u.Scheme == "https" {
		tcfg := tlsConfig
		if tcfg == nil {
			tcfg = &tls.Config{}
		} else {
			tcfg = tcfg.Clone()
		}
		if tcfg.ServerName == "" {
			tcfg.ServerName = u.Host
		}
		if tcfg.MinVersion == 0 {
			tcfg.MinVersion = tls.VersionTLS12
		}
		tc := tls.Client(raw, tcfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return fail(fmt.Errorf("与代理 %s 的 TLS 握手失败: %w", u, err))
		}
		c = tc
	}

	switch u.Scheme {
	case "http", "https":
		c, err = browserRelayHTTPConnect(c, host, port, u.Username, u.Password)
	case "socks5":
		err = browserRelaySocksConnect(c, host, port, u.Username, u.Password)
	}
	if err != nil {
		// 把“TCP 连上用了多久、握手又等了多久”带进错误：区分“路由到不了网关”与“网关收了连接却不回应”。
		return fail(fmt.Errorf("%w（TCP 连接 %dms，之后握手等待 %dms）", err, tConn.Milliseconds(), (time.Since(t0) - tConn).Milliseconds()))
	}
	if !stop() { // ctx 已结束，连接可能已被关闭
		_ = raw.Close() // 关闭失败无可补救，资源随进程回收
		return nil, ctx.Err()
	}
	_ = raw.SetDeadline(time.Time{}) // 连接已坏时后续读写会直接报错
	return c, nil
}

// pipe 双向转发。一个方向结束后给另一个方向 browserRelayHalfCloseGrace 的收尾时间，随后强制关闭。
func (r *browserRelay) pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src) // 拷贝出错即该方向结束，由收尾逻辑处理
		browserRelayCloseWrite(dst)
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	t := time.NewTimer(browserRelayHalfCloseGrace)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		_ = a.Close() // 关闭失败无可补救，资源随进程回收
		_ = b.Close() // 关闭失败无可补救，资源随进程回收
		<-done
	}
}

func browserRelayCloseWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite() // 半关闭失败时对端会靠读超时或整条关闭收尾
		return
	}
	_ = c.Close() // 关闭失败无可补救，资源随进程回收
}

// browserRelayMaxHandshakeBytes 是读取上游 CONNECT 响应头的字节上限，防止异常上游灌入大量头部。
const browserRelayMaxHandshakeBytes = 64 << 10

// browserRelayLimitReader 在 n 耗尽后返回 EOF；握手完成后把 n 调大即解除限制（只在握手的同一 goroutine 里改）。
type browserRelayLimitReader struct {
	r io.Reader
	n int64
}

func (l *browserRelayLimitReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

// browserRelayBufConn 把握手时多读进缓冲的字节还给后续读取。
type browserRelayBufConn struct {
	net.Conn
	r io.Reader
}

func (b *browserRelayBufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func (b *browserRelayBufConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return b.Conn.Close()
}

// ---- 上游：HTTP CONNECT ----

func browserRelayHTTPConnect(c net.Conn, host string, port int, user, pass string) (net.Conn, error) {
	if err := browserRelayCheckHost(host); err != nil {
		return nil, fmt.Errorf("目标主机非法: %w", err)
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	var sb strings.Builder
	sb.WriteString("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n")
	if user != "" || pass != "" {
		sb.WriteString("Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)) + "\r\n")
	}
	sb.WriteString("\r\n")
	if _, err := io.WriteString(c, sb.String()); err != nil {
		return nil, fmt.Errorf("向上游发送 CONNECT 失败: %w", err)
	}
	lr := &browserRelayLimitReader{r: c, n: browserRelayMaxHandshakeBytes}
	br := bufio.NewReader(lr)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		rerr := fmt.Errorf("读取上游 CONNECT 响应失败: %w", err)
		if user != "" || pass != "" {
			return nil, &browserRelayNoRetry{rerr} // 凭据已发出，不重试
		}
		return nil, rerr
	}
	_ = resp.Body.Close() // CONNECT 响应无正文
	switch {
	case resp.StatusCode == http.StatusProxyAuthRequired:
		return nil, errBrowserRelayAuth
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("上游 CONNECT 返回 %d", resp.StatusCode)
	}
	lr.n = math.MaxInt64 // 响应头已读完，后面是隧道数据，不再限制
	if br.Buffered() > 0 {
		return &browserRelayBufConn{Conn: c, r: br}, nil
	}
	return c, nil
}

// ---- 上游：SOCKS5 客户端 ----

func browserRelaySocksConnect(c net.Conn, host string, port int, user, pass string) error {
	if err := browserRelaySocksNegotiate(c, user, pass); err != nil {
		return err
	}
	return browserRelaySocksRequest(c, host, port)
}

// browserRelaySocksNegotiate 完成 SOCKS5 的问候与认证（还没有发 CONNECT）。住宅网关的慢主要慢在这一步，
// 所以它可以提前做好放进待命池（见 browser_relay_pool.go）。
func browserRelaySocksNegotiate(c net.Conn, user, pass string) error {
	// 问候：有账密时同时提供“无认证”与“用户名密码”。
	greet := []byte{browserRelaySocksVersion, 1, 0x00}
	if user != "" || pass != "" {
		greet = []byte{browserRelaySocksVersion, 2, 0x00, 0x02}
	}
	if _, err := c.Write(greet); err != nil {
		return fmt.Errorf("SOCKS5 问候失败: %w", err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(c, sel[:]); err != nil {
		if browserRelayTransient(err) {
			return fmt.Errorf("读取 SOCKS5 方法选择失败（上游已接受连接但没有回应问候：网关繁忙或限流、本机 IP 未在代理商白名单、该端口并非 SOCKS5，或从内网访问自己的公网 IP 被路由器丢弃）: %w", err)
		}
		return fmt.Errorf("读取 SOCKS5 方法选择失败: %w", err)
	}
	if sel[0] != browserRelaySocksVersion {
		return fmt.Errorf("上游不是 SOCKS5（版本 %d）", sel[0])
	}
	switch sel[1] {
	case 0x00:
	case 0x02:
		if user == "" && pass == "" {
			return errBrowserRelayAuth
		}
		msg := make([]byte, 0, 3+len(user)+len(pass))
		msg = append(msg, 0x01, byte(len(user)))
		msg = append(msg, user...)
		msg = append(msg, byte(len(pass)))
		msg = append(msg, pass...)
		if _, err := c.Write(msg); err != nil {
			return fmt.Errorf("SOCKS5 认证发送失败: %w", err)
		}
		var st [2]byte
		if _, err := io.ReadFull(c, st[:]); err != nil {
			return &browserRelayNoRetry{fmt.Errorf("读取 SOCKS5 认证结果失败: %w", err)} // 凭据已发出，不重试
		}
		if st[1] != 0x00 {
			return errBrowserRelayAuth
		}
	default:
		return errBrowserRelayAuth // 0xFF：没有可接受的方法
	}
	return nil
}

// browserRelaySocksRequest 在已完成认证的连接上发 CONNECT 并读取回复。
func browserRelaySocksRequest(c net.Conn, host string, port int) error {
	req := []byte{browserRelaySocksVersion, browserRelaySocksCmdConnect, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, browserRelaySocksAtypIPv4)
			req = append(req, v4...)
		} else {
			req = append(req, browserRelaySocksAtypIPv6)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return errors.New("目标域名长度非法")
		}
		req = append(req, browserRelaySocksAtypDomain, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return fmt.Errorf("SOCKS5 请求发送失败: %w", err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return fmt.Errorf("读取 SOCKS5 响应失败: %w", err)
	}
	if hdr[0] != browserRelaySocksVersion {
		return fmt.Errorf("SOCKS5 响应版本异常 %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("上游 SOCKS5 拒绝连接（代码 %d）", hdr[1])
	}
	var skip int
	switch hdr[3] {
	case browserRelaySocksAtypIPv4:
		skip = 4 + 2
	case browserRelaySocksAtypIPv6:
		skip = 16 + 2
	case browserRelaySocksAtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return fmt.Errorf("读取 SOCKS5 响应失败: %w", err)
		}
		skip = int(l[0]) + 2
	default:
		return fmt.Errorf("SOCKS5 响应地址类型异常 %d", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, c, int64(skip)); err != nil {
		return fmt.Errorf("读取 SOCKS5 响应失败: %w", err)
	}
	return nil
}

// ---- 浏览器侧：SOCKS5 服务端（无认证，仅 CONNECT）----

// browserRelaySocksAccept 完成握手并返回目标；出错时已向浏览器回复相应的失败码。
func browserRelaySocksAccept(c net.Conn) (host string, port int, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(c, hdr[:]); err != nil {
		return "", 0, err
	}
	if hdr[0] != browserRelaySocksVersion {
		return "", 0, fmt.Errorf("不是 SOCKS5（版本 %d）", hdr[0])
	}
	methods := make([]byte, hdr[1])
	if _, err = io.ReadFull(c, methods); err != nil {
		return "", 0, err
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			hasNoAuth = true
		}
	}
	if !hasNoAuth {
		_, _ = c.Write([]byte{browserRelaySocksVersion, 0xFF}) // 写失败说明浏览器已断开，随后即返回
		return "", 0, errors.New("浏览器未提供无认证方法")
	}
	if _, err = c.Write([]byte{browserRelaySocksVersion, 0x00}); err != nil {
		return "", 0, err
	}

	var rq [4]byte
	if _, err = io.ReadFull(c, rq[:]); err != nil {
		return "", 0, err
	}
	if rq[0] != browserRelaySocksVersion {
		return "", 0, fmt.Errorf("SOCKS5 请求版本异常 %d", rq[0])
	}
	if rq[1] != browserRelaySocksCmdConnect {
		_ = browserRelaySocksReply(c, browserRelaySocksRepCmdUnsupp) // 写失败说明浏览器已断开，随后即返回
		return "", 0, fmt.Errorf("不支持的 SOCKS5 命令 %d", rq[1])
	}
	switch rq[3] {
	case browserRelaySocksAtypIPv4:
		var a [4]byte
		if _, err = io.ReadFull(c, a[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(a[:]).String()
	case browserRelaySocksAtypIPv6:
		var a [16]byte
		if _, err = io.ReadFull(c, a[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(a[:]).String()
	case browserRelaySocksAtypDomain:
		var l [1]byte
		if _, err = io.ReadFull(c, l[:]); err != nil {
			return "", 0, err
		}
		name := make([]byte, l[0])
		if _, err = io.ReadFull(c, name); err != nil {
			return "", 0, err
		}
		host = string(name)
		if err = browserRelayCheckHost(host); err != nil {
			_ = browserRelaySocksReply(c, browserRelaySocksRepFailure) // 同上
			return "", 0, err
		}
	default:
		_ = browserRelaySocksReply(c, browserRelaySocksRepAtypUnsupp) // 写失败说明浏览器已断开，随后即返回
		return "", 0, fmt.Errorf("不支持的 SOCKS5 地址类型 %d", rq[3])
	}
	var p [2]byte
	if _, err = io.ReadFull(c, p[:]); err != nil {
		return "", 0, err
	}
	port = int(p[0])<<8 | int(p[1])
	if port == 0 {
		_ = browserRelaySocksReply(c, browserRelaySocksRepFailure) // 同上
		return "", 0, errors.New("目标端口为 0")
	}
	return host, port, nil
}

// browserRelaySocksReply 回复一个 SOCKS5 结果（绑定地址固定为 0.0.0.0:0）。
func browserRelaySocksReply(c net.Conn, rep byte) error {
	_, err := c.Write([]byte{browserRelaySocksVersion, rep, 0x00, browserRelaySocksAtypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

// browserSplitHostPort 拆分 host:port；格式不对时返回空主机与端口 0（后续校验会拒绝）。
func browserSplitHostPort(addr string) (string, int) {
	h, ps, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0
	}
	p, err := strconv.Atoi(ps)
	if err != nil {
		return "", 0
	}
	return h, p
}

// browserProbeTCP 试连一次 TCP 地址（2 秒超时），用于启动前确认本地上游在监听。
func browserProbeTCP(addr string) error {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return err
	}
	_ = c.Close() // 仅探测，关闭失败无影响
	return nil
}

// browserChainDial 返回一个拨号函数：先连 Aero 常驻代理，再用 HTTP CONNECT 让它接通 addr（住宅代理的地址）。
func browserChainDial(aeroAddr string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	h, p := browserSplitHostPort(aeroAddr)
	return browserHopDial("Aero", browserRelayUpstream{Scheme: "http", Host: h, Port: p})
}

// browserHopDial 返回一个拨号函数：先连上一跳代理 hop（Aero 或系统代理），再让它接通 addr（住宅代理的地址），
// 之后调用方在这条隧道里照常与住宅代理握手。任何一步失败都返回错误，不回落直连。label 只用于错误信息。
func browserHopDial(label string, hop browserRelayUpstream) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, ps, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(ps)
		if err != nil {
			return nil, err
		}
		c, err := browserDialVia(ctx, (&net.Dialer{}).DialContext, hop, nil, host, port)
		if err != nil {
			return nil, fmt.Errorf("经%s连接住宅代理失败: %w", label, err)
		}
		return c, nil
	}
}
