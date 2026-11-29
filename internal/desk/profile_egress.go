// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"time"
)

// 环境的出站配置：把环境记录里的模式与代理行交给浏览器模块门面（browser_api.go）。
// 本文件属于 desk 的非浏览器部分，只能经 browser_api.go 的标识符调用浏览器模块。

// resolveRequestedEgressMode 把创建/编辑请求里的模式归一化。
// 请求没写模式时：带了代理串按 custom，否则 aero（与界面默认一致）；写了未知模式则报错。
func resolveRequestedEgressMode(mode, proxyRaw string) (string, error) {
	if strings.TrimSpace(mode) == "" {
		if strings.TrimSpace(proxyRaw) != "" {
			return BrowserEgressCustom, nil
		}
		return BrowserEgressAero, nil
	}
	return BrowserNormalizeEgressMode(mode)
}

// effectiveEgressMode 返回已存环境实际使用的出站模式。
// 旧环境没有存模式：有代理行按 custom；没有代理行时界面一直显示“Aero 代理”，所以按 aero 处理
// （上游不可用即拒绝启动，不再静默直连）。
func effectiveEgressMode(fp *FingerprintConfig, proxyID int64) (string, error) {
	if fp.ProxyMode == "" {
		if proxyID > 0 {
			return BrowserEgressCustom, nil
		}
		return BrowserEgressAero, nil
	}
	return BrowserNormalizeEgressMode(fp.ProxyMode)
}

// loadProxyConfig 读取代理行并解密密码。
func (s *AppService) loadProxyConfig(proxyID int64) (*ProxyConfig, error) {
	if proxyID <= 0 {
		return nil, nil
	}
	var proto, host, user, pass string
	var port int
	err := s.DB.QueryRow(`SELECT protocol, host, port, COALESCE(username,''), COALESCE(password,'') FROM proxies WHERE id = ?`, proxyID).Scan(
		&proto, &host, &port, &user, &pass)
	if err != nil {
		return nil, err
	}
	plain, err := BrowserOpenSecret(s.DataDir, pass)
	if err != nil {
		return nil, fmt.Errorf("DESK_PROXY_SECRET_UNREADABLE: 代理 #%d 的密码无法解密: %w", proxyID, err)
	}
	return &ProxyConfig{Enabled: true, Protocol: proto, Host: host, Port: port, Username: user, Password: plain}, nil
}

// saveCustomProxy 保存（或复用）一条自定义代理，密码加密入库，raw_input 不含密码。
func (s *AppService) saveCustomProxy(userID int64, raw string) (int64, error) {
	return s.saveCustomProxyProto(userID, raw, "")
}

// saveCustomProxyProto 同 saveCustomProxy；protocol 非空（http | https | socks5）时覆盖代理串里的协议，
// 用于界面上显式选择了协议的情况（商家给的 host:port:user:pass 不带协议，默认按 http 解析，socks5 代理必须显式选）。
func (s *AppService) saveCustomProxyProto(userID int64, raw, protocol string) (int64, error) {
	cfg, err := ParseProxyString(raw)
	if err != nil {
		return 0, err
	}
	if cfg, err = ApplyProxyProtocol(cfg, protocol); err != nil {
		return 0, err
	}
	return s.saveProxyConfig(userID, cfg)
}

// saveProxyConfig 保存（或复用）一条代理配置，密码加密入库。
func (s *AppService) saveProxyConfig(userID int64, cfg *ProxyConfig) (int64, error) {
	rows, err := s.DB.Query(`SELECT id, COALESCE(password,'') FROM proxies WHERE user_id = ? AND protocol = ? AND host = ? AND port = ? AND COALESCE(username,'') = ?`,
		userID, cfg.Protocol, cfg.Host, cfg.Port, cfg.Username)
	if err != nil {
		return 0, err
	}
	var reuse int64
	for rows.Next() {
		var id int64
		var stored string
		if err := rows.Scan(&id, &stored); err != nil {
			_ = rows.Close() // 已在报错路径
			return 0, err
		}
		if plain, err := BrowserOpenSecret(s.DataDir, stored); err == nil && plain == cfg.Password {
			reuse = id
			break
		}
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if reuse > 0 {
		return reuse, nil
	}
	sealed, err := BrowserSealSecret(s.DataDir, cfg.Password)
	if err != nil {
		return 0, fmt.Errorf("加密代理密码失败: %w", err)
	}
	res, err := s.DB.Exec(`INSERT INTO proxies (user_id, raw_input, protocol, host, port, username, password, status) VALUES (?, ?, ?, ?, ?, ?, ?, 'ready')`,
		userID, BrowserMaskedProxyAddr(cfg.Protocol, cfg.Username, cfg.Host, cfg.Port), cfg.Protocol, cfg.Host, cfg.Port, cfg.Username, sealed)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// egressSpec 把出站方式、链式上一跳与（住宅 IP 的）代理配置整理成浏览器模块的出站描述。
// 返回的 checkLink 表示是否需要在使用前做链路连通检查（只有住宅 IP 需要）。启动环境与界面“测速”共用这一份。
func (s *AppService) egressSpec(mode, chain, systemProxy string, custom *ProxyConfig) (e BrowserEgress, checkLink bool, err error) {
	e = BrowserEgress{Mode: mode}
	checkLink = mode == BrowserEgressCustom // 系统代理映射成的 custom 出站不在此列
	if mode == BrowserEgressCustom {
		if custom == nil {
			return e, false, errors.New("DESK_EGRESS_CUSTOM_MISSING: 出站方式为住宅 IP，但没有可用的代理记录；已拒绝启动，不会改走直连")
		}
		e.Protocol, e.Host, e.Port, e.Username, e.Password = custom.Protocol, custom.Host, custom.Port, custom.Username, custom.Password
		switch chain {
		case "":
		case BrowserChainAero:
			e.Chain = BrowserChainAero
		case BrowserChainSystem:
			sp := s.detectSystemProxy()
			if sp == nil {
				return e, false, errors.New("DESK_SYSTEM_PROXY_UNAVAILABLE: 住宅 IP 选择了经系统代理链式出站，但没有检测到系统代理（PAC 脚本、TUN 型 VPN 无法作为链式上一跳）；已拒绝启动，不会改为直连住宅代理")
			}
			e.Chain, e.ChainHop = BrowserChainSystem, BrowserHop{Scheme: sp.Protocol, Host: sp.Host, Port: sp.Port, Username: sp.Username, Password: sp.Password}
		default:
			if !strings.HasPrefix(chain, chainLocalPrefix) {
				return e, false, fmt.Errorf("DESK_EGRESS_CHAIN_INVALID: 未知的链式上一跳 %q", chain)
			}
			hop, perr := parseLocalProxyURL(strings.TrimPrefix(chain, chainLocalPrefix))
			if perr != nil {
				return e, false, fmt.Errorf("DESK_EGRESS_CHAIN_INVALID: %w", perr)
			}
			e.Chain, e.ChainHop = BrowserChainSystem, BrowserHop{Scheme: hop.Protocol, Host: hop.Host, Port: hop.Port}
		}
	}
	if mode == BrowserEgressSystem && systemProxy != "" {
		// 用户指定了本机代理工具的端口（Clash、v2rayN……）：只用它，连不上就拒绝启动，不会退回直连。
		sp, perr := parseLocalProxyURL(systemProxy)
		if perr != nil {
			return e, false, fmt.Errorf("DESK_SYSTEM_PROXY_UNAVAILABLE: %w", perr)
		}
		e = BrowserEgress{Mode: BrowserEgressCustom, Protocol: sp.Protocol, Host: sp.Host, Port: sp.Port}
		log.Printf("[BROWSER] 系统出站：使用指定的本机代理 %s://%s", sp.Protocol, sp.Address())
		return e, true, nil
	}
	if mode == BrowserEgressSystem {
		// 检测到宿主有静态系统代理时，明确使用它（经本地中继，失败即拒绝启动，出口 IP 也能用于时区/语言跟随）。
		// 没检测到（TUN VPN、PAC 脚本、确实没有）则不传代理参数，沿用宿主网络。
		if sp := s.detectSystemProxy(); sp != nil {
			e = BrowserEgress{Mode: BrowserEgressCustom, Protocol: sp.Protocol, Host: sp.Host, Port: sp.Port, Username: sp.Username, Password: sp.Password}
			log.Printf("[BROWSER] 系统出站：使用检测到的宿主系统代理 %s://%s", sp.Protocol, sp.Address())
			checkLink = true // 检测到的系统代理也先验证链路，不通就拒绝启动
		}
	}
	return e, checkLink, nil
}

// openEgress 按描述打开出站；checkLink 时先经完整链路（含链式上一跳与账密）建一次隧道。
// 不通就立刻报出失败阶段，而不是起一个什么网页都打不开的浏览器（此前还要白等出口探测超时）。
func (s *AppService) openEgress(e BrowserEgress, checkLink bool) (*BrowserEgressHandle, *ProxyConfig, []string, error) {
	t0 := time.Now()
	h, err := s.browserPorts().OpenEgress(e)
	if err != nil {
		return nil, nil, nil, err
	}
	if checkLink {
		ctx, cancel := context.WithTimeout(context.Background(), egressCheckTimeout)
		cerr := egressLinkCheck(ctx, h)
		cancel()
		if cerr != nil {
			h.Close()
			log.Printf("[BROWSER] 住宅 IP 出站链路检查失败（%dms）: %v", time.Since(t0).Milliseconds(), cerr)
			return nil, nil, nil, fmt.Errorf("DESK_EGRESS_PROBE_FAILED: 住宅 IP 出站链路不通：%w%s%s", cerr, proxyProtocolHint(e.Protocol), egressHairpinHint(e))
		}
		log.Printf("[BROWSER] 住宅 IP 出站链路已连通（%dms）", time.Since(t0).Milliseconds())
	}
	var local *ProxyConfig
	if host, port, ok := h.LocalProxy(); ok {
		local = &ProxyConfig{Enabled: true, Protocol: "socks5", Host: host, Port: port}
	}
	return h, local, h.ExtraFlags(), nil
}

// openProfileEgress 为一次启动准备出站：返回需要在环境退出后关闭的句柄、
// 交给内核启动函数的代理配置（本地中继的 SOCKS5 地址，或 nil）与附加命令行参数。
func (s *AppService) openProfileEgress(fp *FingerprintConfig, proxyID int64) (*BrowserEgressHandle, *ProxyConfig, []string, error) {
	mode, err := effectiveEgressMode(fp, proxyID)
	if err != nil {
		return nil, nil, nil, err
	}
	var custom *ProxyConfig
	if mode == BrowserEgressCustom {
		custom, err = s.loadProxyConfig(proxyID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) || proxyID <= 0 {
				return nil, nil, nil, errors.New("DESK_EGRESS_CUSTOM_MISSING: 出站方式为住宅 IP，但没有可用的代理记录；已拒绝启动，不会改走直连")
			}
			return nil, nil, nil, err
		}
	}
	e, checkLink, err := s.egressSpec(mode, fp.EffectiveChain(), fp.SystemProxy, custom)
	if err != nil {
		return nil, nil, nil, err
	}
	return s.openEgress(e, checkLink)
}

// browserPorts 返回浏览器模块依赖；测试里未装配时退回只含 Aero 代理地址的默认值。
func (s *AppService) browserPorts() *BrowserPorts {
	if s.browser != nil {
		return s.browser
	}
	return NewBrowserPorts(func() string { return MixedProxyAddr() }, nil)
}

// probeOutbound 探测出口信息；测试里替换。
var probeOutbound = TestOutbound

// followExitGeo 经本次启动的出站（本地中继，或 direct/system 时的宿主网络）探测出口 IP，
// 按其所在地更新本次启动用的国家、时区与语言（不写回数据库：换代理后下次启动自动跟随）。
// 返回探测到的出口信息（探测失败返回 nil），供起始页展示。
func (s *AppService) followExitGeo(fp *FingerprintConfig, via *ProxyConfig) *OutboundInfo {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // 住宅网关握手慢（5~12 秒），8 秒会让探测在慢网关上必然失败
	defer cancel()
	info, _ := probeOutbound(ctx, via, 15*time.Second)
	if fp.applyOutbound(info) {
		log.Printf("[BROWSER] 已按出口位置 %s 设置时区 %s、语言 %v（出口 %s）", fp.Country, fp.Timezone, fp.Languages, info.OutboundIP)
		return info
	}
	if info != nil && info.Status != "ok" {
		log.Printf("[BROWSER] 出口探测失败（%s）：%s；沿用已保存的时区与语言", info.Status, info.ErrorMsg)
	} else {
		log.Printf("[BROWSER] 出口探测未得到可用位置，沿用已保存的时区与语言")
	}
	return nil
}

// exitInfoFrom 把出口探测结果转成起始页展示用的结构；info 为 nil 或没有 IP 时返回 nil。
func exitInfoFrom(info *OutboundInfo) *BrowserExitInfo {
	if info == nil || info.OutboundIP == "" {
		return nil
	}
	return &BrowserExitInfo{IP: info.OutboundIP, Country: info.Country, CountryCode: info.CountryCode, City: info.City, ISP: info.ISP, Timezone: info.Timezone, LatencyMs: info.LatencyMs}
}

// checkService 返回本地页面服务（自检页与 Firefox 起始页），首次需要时启动；起不来时返回 nil。
// 端口与令牌都跨启动固定：浏览器恢复会话时还原出来的起始页标签仍然打得开。
func (s *AppService) checkService() *BrowserCheckService {
	s.checkMu.Lock()
	defer s.checkMu.Unlock()
	if s.checkSvc == nil {
		svc, err := StartBrowserCheckIn(s.DataDir)
		if err != nil {
			log.Printf("[BROWSER] 本地页面服务启动失败，改用外部检测站: %v", err)
			return nil
		}
		s.checkSvc = svc
	}
	return s.checkSvc
}

// localCheckURL 返回该环境的本地自检页（同时是起始页：连接信息 + 指纹自检）地址（回环，不依赖外部站点）；服务起不来时返回空串。
func (s *AppService) localCheckURL(profileID int64, exp BrowserCheckExpect) string {
	svc := s.checkService()
	if svc == nil {
		return ""
	}
	return svc.RegisterStable(s.DataDir, profileID, exp)
}

// logCheckReport 等起始页（本地自检页）回传报告，把结果写进日志：哪些项不一致一目了然（尤其是 Windows 上 Firefox 的时区）。
// 最多等 90 秒，页面没打开（用户立刻关了、会话恢复没开起始页）就不记。
func (s *AppService) logCheckReport(profileID int64, url string) {
	svc := s.checkService()
	if svc == nil || url == "" {
		return
	}
	token := url[strings.LastIndex(url, "/")+1:]
	raw, ok := svc.Wait(token, 90*time.Second)
	if !ok {
		return
	}
	var rep struct {
		Failed int `json:"failed"`
		Total  int `json:"total"`
		Rows   []struct {
			Name string `json:"name"`
			Got  string `json:"got"`
			Want string `json:"want"`
			Ok   bool   `json:"ok"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		log.Printf("[BROWSER] 环境 #%d 自检报告无法解析: %v", profileID, err)
		return
	}
	log.Printf("[BROWSER] 环境 #%d 指纹自检：%d/%d 项一致", profileID, rep.Total-rep.Failed, rep.Total)
	n := 0
	for _, r := range rep.Rows {
		if !r.Ok && n < 8 {
			n++
			log.Printf("[BROWSER] 环境 #%d 不一致：%s 实际=%q 期望=%q", profileID, r.Name, r.Got, r.Want)
		}
	}
}

// egressLinkCheck 是启动前的链路连通检查；测试里替换（离线环境到不了公网检查目标）。
var egressLinkCheck = func(ctx context.Context, h *BrowserEgressHandle) error { return h.Check(ctx) }

// egressCheckTimeout 是启动前出站连通检查的总时限。
const egressCheckTimeout = 50 * time.Second // 住宅网关 SOCKS5 握手实测要 5~12 秒；检查里每次尝试最多 25 秒并可重试

// infoIP 取探测结果里的出口 IP；info 为 nil 返回空串。
func infoIP(info *OutboundInfo) string {
	if info == nil {
		return ""
	}
	return info.OutboundIP
}

// egressHairpinHint 在“直连的上游代理，其地址正是本机当前的公网出口 IP”时给出说明。
// 从内网访问自己的公网 IP 需要路由器支持 NAT 回环（hairpin），多数家用路由器不支持：连接超时或被丢弃，表现为握手没有回应。
// 只在失败路径调用（要多做一次出口探测）；有链式上一跳时流量不是从本机直接发出，不适用。
func egressHairpinHint(e BrowserEgress) string {
	if e.Chain != "" {
		return ""
	}
	ip := net.ParseIP(e.Host)
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	info, _ := probeOutbound(ctx, nil, 4*time.Second)
	if out := net.ParseIP(infoIP(info)); info == nil || out == nil || !out.Equal(ip) { // 按 IP 比较，IPv6 的不同写法也认
		return ""
	}
	return fmt.Sprintf("。注意：代理地址 %s 就是本机当前的公网出口 IP。从内网访问自己的公网 IP 需要路由器支持“NAT 回环”，多数家用路由器不支持，所以连接超时。"+
		"请改用代理所在设备的内网地址（如 192.168.x.x，代理就在本机则用 127.0.0.1）；如果这是别处的住宅代理，请确认地址没有填成自己的 IP", e.Host)
}

// proxyProtocolHint 在代理协议是 http 时提示可能选错协议（socks5 代理按 http 握手必然失败）。
func proxyProtocolHint(protocol string) string {
	if strings.EqualFold(protocol, "http") || protocol == "" {
		return "。当前按 HTTP 代理握手；如果这是 SOCKS5 代理，请在环境的“代理”页把协议改成 SOCKS5"
	}
	return ""
}

// detectSystemProxy 返回检测到的宿主静态系统代理；没有（TUN 型 VPN、PAC 脚本、确实没有）返回 nil。
func (s *AppService) detectSystemProxy() *ProxyConfig {
	if det := s.SysProxyDetector; det != nil {
		if sp, _ := det.Detect(); sp != nil && sp.Enabled && sp.Host != "" {
			return sp
		}
	}
	return nil
}

// resolveRequestedChain 归一化请求里的链式上一跳：只有住宅 IP（custom）可以链式；
// Aero、系统代理、直连各自独立，不允许交叉（请求里带了链式则报错，而不是悄悄忽略）。
func resolveRequestedChain(mode string, req *CreateProfileRequest) (string, error) {
	chain := strings.ToLower(strings.TrimSpace(req.ProxyChain))
	if chain == "" && req.ProxyViaAero {
		chain = BrowserChainAero // 旧前端
	}
	switch chain {
	case "":
		return "", nil
	case BrowserChainAero, BrowserChainSystem:
		if mode != BrowserEgressCustom {
			return "", fmt.Errorf("DESK_EGRESS_CHAIN_INVALID: 只有住宅 IP（自备代理）可以链式出站，当前出站方式 %q 不能设置链式", mode)
		}
		return chain, nil
	}
	if strings.HasPrefix(chain, chainLocalPrefix) { // 保留原大小写的 URL，只规整前缀
		if mode != BrowserEgressCustom {
			return "", fmt.Errorf("DESK_EGRESS_CHAIN_INVALID: 只有住宅 IP（自备代理）可以链式出站，当前出站方式 %q 不能设置链式", mode)
		}
		raw := strings.TrimSpace(req.ProxyChain)[len(chainLocalPrefix):]
		if _, err := parseLocalProxyURL(raw); err != nil {
			return "", fmt.Errorf("DESK_EGRESS_CHAIN_INVALID: %w", err)
		}
		return chainLocalPrefix + raw, nil
	}
	return "", fmt.Errorf("DESK_EGRESS_CHAIN_INVALID: 未知的链式上一跳 %q", req.ProxyChain)
}

// chainLocalPrefix 是链式上一跳取“指定的本机代理”时的前缀：local:socks5://127.0.0.1:7890。
const chainLocalPrefix = "local:"

// resolveRequestedSystemProxy 归一化系统代理模式下指定的本机代理；其他模式带了它则报错（各方式互不交叉）。
func resolveRequestedSystemProxy(mode string, req *CreateProfileRequest) (string, error) {
	raw := strings.TrimSpace(req.SystemProxy)
	if raw == "" {
		return "", nil
	}
	if mode != BrowserEgressSystem {
		return "", fmt.Errorf("DESK_EGRESS_CHAIN_INVALID: 只有“系统代理”方式可以指定本机代理，当前出站方式 %q", mode)
	}
	if _, err := parseLocalProxyURL(raw); err != nil {
		return "", err
	}
	return raw, nil
}

// ProxyInfo 是环境已保存的住宅代理的展示信息（不含密码），供编辑弹窗回显。
type ProxyInfo struct {
	Has      bool   `json:"has"`
	Protocol string `json:"protocol,omitempty"`
	Address  string `json:"address,omitempty"` // protocol://user@host:port
}

// GetProfileProxyInfo 返回环境已保存的住宅代理信息；没有则 Has 为 false。
func (s *AppService) GetProfileProxyInfo(id int64) *ProxyInfo {
	var proxyID int64
	if err := s.DB.QueryRow(`SELECT proxy_id FROM profiles WHERE id = ?`, id).Scan(&proxyID); err != nil || proxyID <= 0 {
		return &ProxyInfo{}
	}
	var proto, host, user string
	var port int
	if err := s.DB.QueryRow(`SELECT protocol, host, port, COALESCE(username,'') FROM proxies WHERE id = ?`, proxyID).Scan(&proto, &host, &port, &user); err != nil {
		return &ProxyInfo{}
	}
	return &ProxyInfo{Has: true, Protocol: proto, Address: BrowserMaskedProxyAddr(proto, user, host, port)}
}

// describeEgressBrief 给新标签页等展示用的出口简述（不含账密）。
func (s *AppService) describeEgressBrief(fp *FingerprintConfig, proxyID int64) string {
	mode, err := effectiveEgressMode(fp, proxyID)
	if err != nil {
		return ""
	}
	switch mode {
	case BrowserEgressAero:
		return "Aero 代理"
	case BrowserEgressDirect:
		return "直连"
	case BrowserEgressSystem:
		if fp.SystemProxy != "" {
			return "本地代理 · " + fp.SystemProxy[strings.Index(fp.SystemProxy+"://", "://")+3:]
		}
		return "本地代理（系统设置）"
	}
	info := s.GetProfileProxyInfoByProxyID(proxyID)
	label := "住宅 IP"
	if info != nil && info.Address != "" {
		label += " " + info.Address[strings.Index(info.Address, "://")+3:]
	}
	switch chain := fp.EffectiveChain(); {
	case chain == BrowserChainAero:
		label += " · 经 Aero"
	case chain == BrowserChainSystem:
		label += " · 经本地代理"
	case strings.HasPrefix(chain, chainLocalPrefix):
		label += " · 经 " + strings.TrimPrefix(chain, chainLocalPrefix)
	}
	return label
}

// GetProfileProxyInfoByProxyID 按代理行 id 返回展示信息（不含密码）。
func (s *AppService) GetProfileProxyInfoByProxyID(proxyID int64) *ProxyInfo {
	if proxyID <= 0 {
		return &ProxyInfo{}
	}
	var proto, host, user string
	var port int
	if err := s.DB.QueryRow(`SELECT protocol, host, port, COALESCE(username,'') FROM proxies WHERE id = ?`, proxyID).Scan(&proto, &host, &port, &user); err != nil {
		return &ProxyInfo{}
	}
	return &ProxyInfo{Has: true, Protocol: proto, Address: BrowserMaskedProxyAddr(proto, user, host, port)}
}
