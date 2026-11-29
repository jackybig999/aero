// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

// 浏览器模块对 desk 其余部分的唯一出口（ADR-0020“模块布局”）。
// desk 其余文件只能引用本文件声明的标识符；这里只用基本类型与标准库类型，不引用 desk 其他标识符。

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// BrowserPorts 是浏览器模块需要外部提供的依赖（见 browser_ports.go），由 desk 装配时填入。
type BrowserPorts = browserPorts

// 出站模式（ADR-0020 决定 6）。
const (
	BrowserEgressAero   = "aero"   // 经本机 Aero 客户端常驻代理
	BrowserEgressCustom = "custom" // 经用户录入的购买代理
	BrowserEgressDirect = "direct" // 不设代理，显式直连宿主网络
	BrowserEgressSystem = "system" // 不传代理参数，沿用宿主当前设置（含 VPN / 系统代理）
)

// BrowserNormalizeEgressMode 把界面传来的出站模式归一化；空串与未知模式返回错误，不静默当作直连。
// 界面历史取值 "vpn"、"sys" 等同于 system。
func BrowserNormalizeEgressMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case BrowserEgressAero:
		return BrowserEgressAero, nil
	case BrowserEgressCustom:
		return BrowserEgressCustom, nil
	case BrowserEgressDirect:
		return BrowserEgressDirect, nil
	case BrowserEgressSystem, "vpn", "sys":
		return BrowserEgressSystem, nil
	}
	return "", fmt.Errorf("DESK_EGRESS_MODE_UNKNOWN: 未知的出站模式 %q", mode)
}

// BrowserEgress 描述一个环境的出站配置。Mode 取 BrowserEgress* 常量；
// custom 模式需要 Protocol/Host/Port（http、https、socks5），账密可选。
type BrowserEgress struct {
	Mode     string
	Protocol string
	Host     string
	Port     int
	Username string
	Password string
	// Chain 仅 custom（住宅 IP）有效：空串表示中继直接连住宅代理；
	//   BrowserChainAero   先连本机 Aero 常驻代理，再经它连住宅代理（浏览器 → 中继 → Aero → 住宅代理 → 目标）；
	//   BrowserChainSystem 先连宿主系统代理（ChainHop），再经它连住宅代理。
	// 上一跳不可用时拒绝启动，不会退回直连住宅代理。
	Chain    string
	ChainHop BrowserHop
}

// 链式出站的上一跳（住宅 IP 专用）。
const (
	BrowserChainAero   = "aero"
	BrowserChainSystem = "system"
)

// BrowserHop 描述链式的上一跳代理（系统代理）。Scheme 取 http、https、socks5。
type BrowserHop struct {
	Scheme   string
	Host     string
	Port     int
	Username string
	Password string
}

// BrowserEgressHandle 是一次环境启动所持有的出站资源（本地中继）；环境退出后必须 Close。
type BrowserEgressHandle struct {
	relay *browserRelay
	flags []string
}

// LocalProxy 返回浏览器应连接的本地 SOCKS5 地址（host、port）；direct 与 system 模式没有本地代理，ok 为 false。
func (h *BrowserEgressHandle) LocalProxy() (host string, port int, ok bool) {
	if h == nil || h.relay == nil {
		return "", 0, false
	}
	hp, p := browserSplitHostPort(h.relay.Addr())
	return hp, p, true
}

// ExtraFlags 返回该出站模式需要附加给浏览器的命令行参数（direct 模式要显式禁用系统代理）。
func (h *BrowserEgressHandle) ExtraFlags() []string {
	if h == nil {
		return nil
	}
	return append([]string(nil), h.flags...)
}

// 检查目标：先试 IP 直连目标，被拒绝时再试域名目标（个别代理禁止 IP 直连或屏蔽某地址）。
const (
	browserCheckIP     = "1.1.1.1"
	browserCheckDomain = "www.cloudflare.com"
)

// Check 经完整出站链路（含链式上一跳、上游认证）向公网目标建隧道并确认有数据往返，用于启动前的快速失败。
// direct / system 模式没有中继，直接返回 nil。失败信息按阶段给出（连不上代理、TLS、认证、CONNECT 状态、隧道无数据……）。
func (h *BrowserEgressHandle) Check(ctx context.Context) error {
	if h == nil || h.relay == nil {
		return nil
	}
	err := h.relay.checkRoundTrip(ctx, browserCheckIP, 80)
	if err == nil || ctx.Err() != nil || errors.Is(err, errBrowserRelayAuth) || strings.Contains(err.Error(), "连接代理") || strings.Contains(err.Error(), "TLS 握手失败") {
		return err // 通过，或失败原因与目标无关（连不上、认证、TLS、超时），换目标没有意义
	}
	if err2 := h.relay.checkRoundTrip(ctx, browserCheckDomain, 80); err2 == nil {
		return nil
	}
	return err
}

// BrowserStage 是一次诊断里的一个阶段结果。
type BrowserStage struct {
	Name   string
	OK     bool
	Detail string // 失败原因（成功时为空）
}

// Diagnose 分阶段检查出站链路：IP 目标的数据往返、域名目标（由代理解析 DNS）、HTTPS（TLS 握手）。
// 用于界面“测试出站”：哪一步坏了一目了然。direct / system 模式没有中继，返回 nil。
func (h *BrowserEgressHandle) Diagnose(ctx context.Context) []BrowserStage {
	if h == nil || h.relay == nil {
		return nil
	}
	run := func(name string, f func() error) BrowserStage {
		if err := f(); err != nil {
			return BrowserStage{Name: name, Detail: err.Error()}
		}
		return BrowserStage{Name: name, OK: true}
	}
	return []BrowserStage{
		run("连接代理并建立隧道（IP 目标，数据往返）", func() error { return h.relay.checkRoundTrip(ctx, browserCheckIP, 80) }),
		run("域名目标（域名交给代理解析）", func() error { return h.relay.checkRoundTrip(ctx, browserCheckDomain, 80) }),
		run("HTTPS（TLS 握手与证书）", func() error { return h.relay.checkTLS(ctx, browserCheckDomain) }),
	}
}

// BrowserEgressStats 是出站中继的运行计数（不含凭据与目标），供起始页展示链路是否通畅。
type BrowserEgressStats struct {
	Via       string `json:"via"` // 上游地址（协议://主机:端口），没有中继时为空
	Active    int    `json:"active"`
	Accepted  uint64 `json:"accepted"`
	Failed    uint64 `json:"failed"`
	LastError string `json:"last_error,omitempty"`

	HandshakeAvgMs     int64  `json:"handshake_avg_ms"`     // 完整上游握手（TCP+问候+认证+CONNECT）的平均耗时
	HandshakeSlowestMs int64  `json:"handshake_slowest_ms"` // 最慢的一次
	PoolHits           uint64 `json:"pool_hits"`            // 直接用上待命连接（免去慢握手）的次数
	PoolIdle           int    `json:"pool_idle"`            // 当前待命连接数
}

// Stats 返回中继的当前计数；direct / system 模式没有中继，返回零值。
func (h *BrowserEgressHandle) Stats() BrowserEgressStats {
	if h == nil || h.relay == nil {
		return BrowserEgressStats{}
	}
	st := h.relay.Stats()
	return BrowserEgressStats{Via: h.relay.cfg.Upstream.String(), Active: st.Active, Accepted: st.Accepted, Failed: st.Failed, LastError: st.LastError,
		HandshakeAvgMs: st.HandshakeAvg.Milliseconds(), HandshakeSlowestMs: st.HandshakeSlowest.Milliseconds(), PoolHits: st.PoolHits, PoolIdle: st.PoolIdle}
}

// Close 关闭本地中继；可重复调用，nil 安全。
func (h *BrowserEgressHandle) Close() {
	if h == nil || h.relay == nil {
		return
	}
	_ = h.relay.Close() // 总是返回 nil
}

// OpenEgress 按出站配置准备出站资源。aero 与 custom 模式在上游不可用时返回错误（fail-closed），
// 调用方必须因此拒绝启动环境，而不是改走直连。
func (p *browserPorts) OpenEgress(e BrowserEgress) (*BrowserEgressHandle, error) {
	mode, err := BrowserNormalizeEgressMode(e.Mode)
	if err != nil {
		return nil, err
	}
	if e.Chain != "" && mode != BrowserEgressCustom {
		return nil, fmt.Errorf("DESK_EGRESS_CHAIN_INVALID: 只有住宅 IP（自备代理）可以链式出站，当前模式 %q 不能设置链式上一跳 %q", mode, e.Chain)
	}
	switch mode {
	case BrowserEgressDirect:
		return &BrowserEgressHandle{flags: []string{"--no-proxy-server"}}, nil
	case BrowserEgressSystem:
		return &BrowserEgressHandle{}, nil
	}

	var up browserRelayUpstream
	cfg := browserRelayConfig{Logf: p.logf}
	if mode == BrowserEgressAero {
		addr := p.aeroProxyAddr()
		if addr == "" {
			return nil, errors.New("DESK_AERO_PROXY_UNAVAILABLE: Aero 代理不可用（客户端未运行或未提供本地代理）；已拒绝启动，不会改走直连")
		}
		if err := browserProbeTCP(addr); err != nil {
			return nil, fmt.Errorf("DESK_AERO_PROXY_UNAVAILABLE: 无法连接 Aero 本地代理 %s；已拒绝启动，不会改走直连: %w", addr, err)
		}
		h, ps := browserSplitHostPort(addr)
		up = browserRelayUpstream{Scheme: "http", Host: h, Port: ps}
	} else {
		up = browserRelayUpstream{Scheme: strings.ToLower(e.Protocol), Host: e.Host, Port: e.Port, Username: e.Username, Password: e.Password}
		if up.Scheme == "" {
			up.Scheme = "http"
		}
		switch e.Chain {
		case "":
		case BrowserChainAero:
			addr := p.aeroProxyAddr()
			if addr == "" {
				return nil, errors.New("DESK_AERO_PROXY_UNAVAILABLE: 选择了经 Aero 链式出站，但 Aero 代理不可用；已拒绝启动，不会改为直连住宅代理")
			}
			if err := browserProbeTCP(addr); err != nil {
				return nil, fmt.Errorf("DESK_AERO_PROXY_UNAVAILABLE: 无法连接 Aero 本地代理 %s；已拒绝启动，不会改为直连住宅代理: %w", addr, err)
			}
			cfg.dial = browserChainDial(addr)
		case BrowserChainSystem:
			hop := browserRelayUpstream{Scheme: strings.ToLower(e.ChainHop.Scheme), Host: e.ChainHop.Host, Port: e.ChainHop.Port, Username: e.ChainHop.Username, Password: e.ChainHop.Password}
			if hop.Scheme == "" {
				hop.Scheme = "http"
			}
			if hop.Host == "" {
				return nil, errors.New("DESK_SYSTEM_PROXY_UNAVAILABLE: 选择了经系统代理链式出站，但没有检测到系统代理；已拒绝启动，不会改为直连住宅代理")
			}
			if err := hop.validate(); err != nil {
				return nil, fmt.Errorf("DESK_SYSTEM_PROXY_UNAVAILABLE: 系统代理地址无效: %w", err)
			}
			if err := browserProbeTCP(hop.addr()); err != nil {
				return nil, fmt.Errorf("DESK_SYSTEM_PROXY_UNAVAILABLE: 无法连接系统代理 %s；已拒绝启动，不会改为直连住宅代理: %w", hop, err)
			}
			cfg.dial = browserHopDial("系统代理", hop)
		default:
			return nil, fmt.Errorf("DESK_EGRESS_CHAIN_INVALID: 未知的链式上一跳 %q", e.Chain)
		}
	}
	cfg.Upstream = up
	r, err := startBrowserRelay(cfg)
	if err != nil {
		return nil, fmt.Errorf("DESK_EGRESS_RELAY_FAILED: 启动代理中继失败: %w", err)
	}
	return &BrowserEgressHandle{relay: r}, nil
}

// BrowserSealSecret 加密一个要落盘的凭据（代理密码）；keyDir 是存放密钥文件的数据目录。空串原样返回。
func BrowserSealSecret(keyDir, plain string) (string, error) { return browserSealSecret(keyDir, plain) }

// BrowserOpenSecret 解密 BrowserSealSecret 的结果；没有加密前缀的旧明文原样返回（兼容迁移前的数据）。
func BrowserOpenSecret(keyDir, stored string) (string, error) {
	return browserOpenSecret(keyDir, stored)
}

// BrowserMigrateProxySecrets 把 proxies 表里的明文密码加密，并去掉 raw_input 里的密码。
// 有数据要迁移时先把数据库备份到 dataDir/backups（含迁移前的明文，权限 0600，确认无误后可删除）。幂等。
func BrowserMigrateProxySecrets(db *sql.DB, dataDir string) error {
	return browserMigrateProxySecrets(db, dataDir)
}

// BrowserMaskedProxyAddr 生成入库用的代理展示地址 protocol://user@host:port（不含密码）。
func BrowserMaskedProxyAddr(proto, user, host string, port int) string {
	return browserMaskedRaw(proto, user, host, port)
}

// NewBrowserPorts 装配浏览器模块的外部依赖。aeroProxyAddr 返回本机 Aero 客户端代理的 host:port（空串表示不可用）；
// logf 为空时丢弃日志。
func NewBrowserPorts(aeroProxyAddr func() string, logf func(format string, args ...any)) *BrowserPorts {
	return &browserPorts{AeroProxyAddr: aeroProxyAddr, Logf: logf}
}

// BrowserInjection 是要对一个 Chrome 环境常驻注入的内容。
type BrowserInjection struct {
	Script         string // 页面与 iframe 的注入脚本
	WorkerScript   string // Worker 的注入脚本；空串则不处理 Worker 脚本
	Timezone       string // IANA 时区，如 Asia/Tokyo
	Locale         string // 如 ja-JP
	AcceptLanguage string // 如 ja-JP,ja;q=0.9
	UserAgent      string
	Platform       string // navigator.platform
	UAFullVersion  string // 实装内核完整版本（用于 Client Hints）；空串取 UA 里的
	UAArch         string // x86 | arm；空串按 x86
	StartURL       string // 首个空白页配置完成后导航到这里
}

// BrowserInjectionHealth 是注入健康度。
type BrowserInjectionHealth struct {
	Connected  bool
	Injected   int
	Failed     int
	Reconnects int
	LastError  string
}

// BrowserInjectionHandle 是常驻注入会话的句柄；浏览器进程退出后必须 Close。
type BrowserInjectionHandle struct{ cdp *browserCDP }

// StartBrowserInjection 连接 cdpPort 上刚启动的 Chrome，建立常驻会话并等待现有页面配置完成。
// 失败时调用方必须终止该浏览器进程，不能让它在没有指纹保护的状态下运行。
func StartBrowserInjection(cdpPort int, inj BrowserInjection, logf func(format string, args ...any)) (*BrowserInjectionHandle, error) {
	cfg := browserCDPConfig{
		WSURL:          func() (string, error) { return browserFetchWSURL(cdpPort) },
		Script:         inj.Script,
		WorkerScript:   inj.WorkerScript,
		Timezone:       inj.Timezone,
		Locale:         inj.Locale,
		AcceptLanguage: inj.AcceptLanguage,
		UserAgent:      inj.UserAgent,
		Platform:       inj.Platform,
		UAMeta:         browserUAMetadataFromUA(inj.UserAgent, inj.UAFullVersion, inj.UAArch),
		StartURL:       inj.StartURL,
		Logf:           logf,
	}
	c, err := startBrowserCDP(cfg)
	if err != nil {
		return nil, err
	}
	return &BrowserInjectionHandle{cdp: c}, nil
}

// Health 返回注入健康度；nil 句柄返回零值。
func (h *BrowserInjectionHandle) Health() BrowserInjectionHealth {
	if h == nil || h.cdp == nil {
		return BrowserInjectionHealth{}
	}
	return BrowserInjectionHealth(h.cdp.Health())
}

// Close 结束常驻会话；可重复调用，nil 安全。
func (h *BrowserInjectionHandle) Close() {
	if h != nil && h.cdp != nil {
		h.cdp.Close()
	}
}

// BrowserCDPFlags 返回启动 Chrome 时开放常驻会话所需的命令行参数（调试端口 cdpPort，仅回环）。
func BrowserCDPFlags(cdpPort int) []string {
	return []string{
		fmt.Sprintf("--remote-debugging-port=%d", cdpPort),
		"--remote-debugging-address=127.0.0.1",
		browserCDPAllowOriginFlag,
	}
}

// BrowserScriptParams 是生成注入脚本的输入；带 json 标签的字段整体序列化后嵌入脚本（见 browser_script.go）。
type BrowserScriptParams struct {
	Seed          string  `json:"seed"`
	Platform      string  `json:"platform"`
	Hardware      int     `json:"hc"`
	DeviceMemory  int     `json:"mem"`
	ScreenWidth   int     `json:"sw"`
	ScreenHeight  int     `json:"sh"`
	AvailHeight   int     `json:"ah"` // 0 表示等于 ScreenHeight
	ColorDepth    int     `json:"cd"`
	GLVendor      string  `json:"glVendor"`
	GLRenderer    string  `json:"glRenderer"`
	CanvasNoise   bool    `json:"canvas"`
	AudioNoise    float64 `json:"audio"` // 幅度；0 表示不加噪
	UserAgent     string  `json:"-"`     // 用于生成 userAgentData 兜底期望值，不嵌入
	UAFullVersion string  `json:"-"`
	UAArch        string  `json:"-"`

	UAD   *browserUAMetadata `json:"uad,omitempty"`
	Nonce string             `json:"nonce"` // 每次生成脚本时随机，由 BrowserBuildScript 填写；用于幂等探测，不要手填
}

// BrowserBuildScript 生成页面、iframe 与 Worker 共用的注入脚本。
func BrowserBuildScript(p BrowserScriptParams) string { return browserBuildScript(p) }

// BrowserExtensionFlag 为注入脚本生成内嵌扩展并返回 --load-extension 参数（仅 Chrome for Testing / Chromium 有效）。
func BrowserExtensionFlag(userDataDir, script string) (string, error) {
	dir, err := browserWriteInjectionExtension(userDataDir, script)
	if err != nil {
		return "", err
	}
	return "--load-extension=" + dir, nil
}

// BrowserBrand 是一个环境的 Aero 外观信息（环境名、强调色、出口与指纹摘要等），用法见 browser_brand.go。
type BrowserBrand struct {
	ProfileID int64
	Name      string
	Accent    int    // 色相 0~359，同一环境在头像、主题、窗口图标里用同一种颜色
	Egress    string // 展示用，如“住宅 IP · 经 Aero”
	Country   string
	Timezone  string
	Language  string
	Platform  string
	Hardware  string
	ExitIP    string // 启动时探测到的出口 IP / 位置 / 运营商（新标签页展示）；没探测则为空
	ExitWhere string
	ExitISP   string
	CheckURL  string // 本地指纹自检页地址（回环）；空则不显示入口
	Theme     string // 浏览器外观：light | dark | system（system 不加载 Aero 主题，新标签页跟随系统）；空按 light
}

// BrowserSetBrand 登记环境的外观信息；之后启动该环境的浏览器时会套上 Aero 主题、新标签页与窗口标识。
func BrowserSetBrand(b BrowserBrand) { browserSetBrand(b) }

// BrowserBrandFor 返回环境登记过的外观信息。
func BrowserBrandFor(profileID int64) (BrowserBrand, bool) { return browserBrandFor(profileID) }

// BrowserBrandWindows 在 done 关闭前给 rootPID 进程树里的浏览器窗口加标题前缀与图标（仅 Windows，其他平台空操作）。
func BrowserBrandWindows(rootPID int, b BrowserBrand, done <-chan struct{}) {
	browserBrandWindows(rootPID, b, done)
}

// BrowserFirefoxBrandPrefs 返回配合 Aero 样式的 Firefox 偏好片段（追加到 user.js）。
func BrowserFirefoxBrandPrefs(theme string) string { return browserFirefoxBrandPrefs(theme) }

// BrowserWriteFirefoxInject 为一个 Firefox 环境写指纹注入模块并保证内核 autoconfig 就绪；appDir 只能是本程序下载的内核目录。
func BrowserWriteFirefoxInject(appDir string, profileID int64, script string) error {
	return browserWriteFirefoxInject(appDir, profileID, script)
}

// BrowserWriteFirefoxBrand 写 Firefox 的 Aero 样式：profile 里的 userChrome，appDir 非空时再写内核目录里的 autoconfig。
func BrowserWriteFirefoxBrand(profileDir, appDir string, b BrowserBrand) error {
	return browserWriteFirefoxBrand(profileDir, appDir, b)
}

// BrowserAccentHue 返回环境的强调色色相；与界面里头像光环用同一公式，颜色处处一致。
func BrowserAccentHue(profileID int64) int { return int((profileID*47 + 150) % 360) }

// BrowserExtensionFlags 同 BrowserExtensionFlag；环境登记过外观信息时再加载 Aero 主题扩展，并让注入扩展提供 Aero 新标签页。
func BrowserExtensionFlags(userDataDir, script string, profileID int64) (string, error) {
	dir, err := browserWriteInjectionExtension(userDataDir, script)
	if err != nil {
		return "", err
	}
	flag := "--load-extension=" + dir
	if b, ok := browserBrandFor(profileID); ok {
		if err := browserWriteBrandIntoExtension(dir, b); err != nil {
			return "", fmt.Errorf("写 Aero 新标签页失败: %w", err)
		}
		if browserBrandTheme(b.Theme) != "system" { // system：不加载主题扩展，浏览器自己跟随系统明暗
			theme, err := browserWriteThemeExtension(userDataDir, b.Accent, b.Theme)
			if err != nil {
				return "", fmt.Errorf("写 Aero 主题失败: %w", err)
			}
			flag += "," + theme
		}
	}
	return flag, nil
}

// BrowserKernelVersion 返回 chromePath 对应内核的完整版本号；取不到返回空串。
func BrowserKernelVersion(chromePath string) string { return browserKernelVersion(chromePath) }

// BrowserAlignUA 把 UA 里的 Chrome 主版本对齐到实装内核（fullVersion 为空则原样返回）。
func BrowserAlignUA(ua, fullVersion string) string { return browserAlignUA(ua, fullVersion) }

// BrowserCheckExpect 是一个环境的期望值；零值字段不检查。
type BrowserCheckExpect struct {
	Timezone       string `json:"timezone,omitempty"`
	Language       string `json:"language,omitempty"`
	Platform       string `json:"platform,omitempty"`
	UAContains     string `json:"ua_contains,omitempty"` // UA 里应出现的片段，如 Windows NT 10.0
	UADPlatform    string `json:"uad_platform,omitempty"`
	Hardware       int    `json:"hardware,omitempty"`
	DeviceMemory   int    `json:"device_memory,omitempty"`
	ScreenWidth    int    `json:"screen_width,omitempty"`
	ScreenHeight   int    `json:"screen_height,omitempty"`
	GLRenderer     string `json:"gl_renderer,omitempty"`
	CheckCanvas    bool   `json:"check_canvas,omitempty"`
	CheckNativeSrc bool   `json:"check_native,omitempty"`

	// 以下供起始页展示“连接信息”，不参与指纹比对。
	Env    string           `json:"env,omitempty"`    // 环境名
	Kernel string           `json:"kernel,omitempty"` // 如 Chrome 158
	Egress string           `json:"egress,omitempty"` // 出站方式，如“住宅 IP 1.2.3.4:5678 · 经本地代理”
	Exit   *BrowserExitInfo `json:"exit,omitempty"`   // 启动时探测到的出口信息；没探测（不跟随出口）时为空
	Geo    string           `json:"geo,omitempty"`    // 时区/语言是否已按出口调整的说明
}

// BrowserExitInfo 是启动时经本环境出站探测到的出口信息。
type BrowserExitInfo struct {
	IP          string `json:"ip"`
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	City        string `json:"city,omitempty"`
	ISP         string `json:"isp,omitempty"`
	Timezone    string `json:"timezone,omitempty"`
	LatencyMs   int64  `json:"latency_ms,omitempty"`
}

// BrowserCheckService 是内嵌的本地检测页服务（回环、令牌隔离）。
type BrowserCheckService struct{ c *browserCheckServer }

// StartBrowserCheck 启动检测页服务；调用方负责 Close。
func StartBrowserCheck() (*BrowserCheckService, error) {
	c, err := startBrowserCheck()
	if err != nil {
		return nil, err
	}
	return &BrowserCheckService{c: c}, nil
}

// BrowserHasSession 判断环境的数据目录里是否已有可恢复的浏览器会话（有则启动时只恢复它，不再开起始页）。
func BrowserHasSession(dataDir string, profileID int64, kernelType string) bool {
	return browserHasSession(dataDir, profileID, kernelType)
}

// browserCheckPortFile 记着检测页服务上次用的端口。端口稳定，浏览器还原会话时恢复出来的起始页标签才连得上。
const browserCheckPortFile = "browser_check.port"

// StartBrowserCheckIn 同 StartBrowserCheck，但优先沿用 dataDir 里记录的上次端口（被占用时换一个并记下）。
func StartBrowserCheckIn(dataDir string) (*BrowserCheckService, error) {
	prefer := ""
	if b, err := os.ReadFile(filepath.Join(dataDir, browserCheckPortFile)); err == nil {
		prefer = strings.TrimSpace(string(b))
	}
	c, err := startBrowserCheckAt(prefer)
	if err != nil {
		return nil, err
	}
	if addr := c.ln.Addr().String(); addr != prefer {
		if werr := os.WriteFile(filepath.Join(dataDir, browserCheckPortFile), []byte(addr), 0o600); werr != nil {
			log.Printf("[BROWSER] 记录检测页端口失败（不影响使用，只是下次端口可能变化）: %v", werr)
		}
	}
	return &BrowserCheckService{c: c}, nil
}

// browserStableToken 派生某环境某用途的令牌：同一环境、同一端口下每次启动相同（浏览器恢复出来的旧标签仍然有效），
// 别的本机进程猜不到。令牌绑定监听端口：端口被别的进程占用而换了端口时令牌随之改变，
// 恢复会话时发往旧端口的旧令牌（可能落到占用者手里）在新服务上无效。
// 不直接用加密主密钥做 HMAC：先派生一把专用子密钥，两种用途的密钥互相独立。
func browserStableToken(dataDir string, profileID int64, purpose, addr string) (string, error) {
	key, err := browserLoadKey(dataDir)
	if err != nil {
		return "", err
	}
	sub := hmac.New(sha256.New, key)
	sub.Write([]byte("aero-check-token-subkey/v1"))
	m := hmac.New(sha256.New, sub.Sum(nil))
	fmt.Fprintf(m, "aero-%s/%d/%s", purpose, profileID, addr)
	return hex.EncodeToString(m.Sum(nil)[:16]), nil
}

// RegisterStable 登记环境的期望值，令牌固定（见 browserStableToken）；取不到密钥时退回随机令牌。
func (s *BrowserCheckService) RegisterStable(dataDir string, profileID int64, exp BrowserCheckExpect) string {
	tok, err := browserStableToken(dataDir, profileID, "check", s.c.ln.Addr().String())
	if err != nil {
		log.Printf("[BROWSER] 取检测页固定令牌失败，改用随机令牌: %v", err)
		url, _ := s.c.Register(exp)
		return url
	}
	return s.c.RegisterToken(tok, exp)
}

// SetStableStatus 给某环境的检测页挂一个状态来源（出站中继计数等）：页面轮询 /status/<令牌> 展示。fn 为 nil 表示撤掉。
func (s *BrowserCheckService) SetStableStatus(dataDir string, profileID int64, fn func() any) {
	tok, err := browserStableToken(dataDir, profileID, "check", s.c.ln.Addr().String())
	if err != nil {
		return // 取不到固定令牌时检测页用的是随机令牌，没法对上；状态展示只是辅助，忽略
	}
	s.c.SetStatus(tok, fn)
}

// Register 登记一个环境的期望值，返回该环境的检测页地址与令牌。
func (s *BrowserCheckService) Register(exp BrowserCheckExpect) (url, token string) {
	return s.c.Register(exp)
}

// Wait 等待页面回传报告（JSON），超时返回 false。
func (s *BrowserCheckService) Wait(token string, timeout time.Duration) (json.RawMessage, bool) {
	return s.c.Wait(token, timeout)
}

// Close 停止服务；可对 nil 调用。
func (s *BrowserCheckService) Close() {
	if s != nil && s.c != nil {
		s.c.Close()
	}
}
