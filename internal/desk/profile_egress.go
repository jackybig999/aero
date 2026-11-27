// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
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
	cfg, err := ParseProxyString(raw)
	if err != nil {
		return 0, err
	}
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

// openProfileEgress 为一次启动准备出站：返回需要在环境退出后关闭的句柄、
// 交给内核启动函数的代理配置（本地中继的 SOCKS5 地址，或 nil）与附加命令行参数。
func (s *AppService) openProfileEgress(fp *FingerprintConfig, proxyID int64) (*BrowserEgressHandle, *ProxyConfig, []string, error) {
	mode, err := effectiveEgressMode(fp, proxyID)
	if err != nil {
		return nil, nil, nil, err
	}
	e := BrowserEgress{Mode: mode}
	if mode == BrowserEgressCustom {
		pc, err := s.loadProxyConfig(proxyID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) || proxyID <= 0 {
				return nil, nil, nil, errors.New("DESK_EGRESS_CUSTOM_MISSING: 出站模式为购买代理，但没有可用的代理记录；已拒绝启动，不会改走直连")
			}
			return nil, nil, nil, err
		}
		e.Protocol, e.Host, e.Port, e.Username, e.Password = pc.Protocol, pc.Host, pc.Port, pc.Username, pc.Password
		e.ChainAero = fp.ProxyViaAero
	}
	if mode == BrowserEgressSystem {
		// 检测到宿主有静态系统代理时，明确使用它（经本地中继，失败即拒绝启动，出口 IP 也能用于时区/语言跟随）。
		// 没检测到（TUN VPN、PAC 脚本、确实没有）则不传代理参数，沿用宿主网络。
		if det := s.SysProxyDetector; det != nil {
			if sp, _ := det.Detect(); sp != nil && sp.Enabled && sp.Host != "" {
				e = BrowserEgress{Mode: BrowserEgressCustom, Protocol: sp.Protocol, Host: sp.Host, Port: sp.Port, Username: sp.Username, Password: sp.Password}
				log.Printf("[BROWSER] 系统出站：使用检测到的宿主系统代理 %s://%s", sp.Protocol, sp.Address())
			}
		}
	}
	h, err := s.browserPorts().OpenEgress(e)
	if err != nil {
		return nil, nil, nil, err
	}
	var local *ProxyConfig
	if host, port, ok := h.LocalProxy(); ok {
		local = &ProxyConfig{Enabled: true, Protocol: "socks5", Host: host, Port: port}
	}
	return h, local, h.ExtraFlags(), nil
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
func (s *AppService) followExitGeo(fp *FingerprintConfig, via *ProxyConfig) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	info, _ := probeOutbound(ctx, via, 8*time.Second)
	if fp.applyOutbound(info) {
		log.Printf("[BROWSER] 已按出口位置 %s 设置时区 %s、语言 %v", fp.Country, fp.Timezone, fp.Languages)
		return
	}
	log.Printf("[BROWSER] 出口探测未得到可用位置，沿用已保存的时区与语言")
}

// localCheckURL 返回该环境的本地自检页地址（回环，不依赖外部站点）；服务起不来时返回空串。
func (s *AppService) localCheckURL(fp *FingerprintConfig) string {
	s.checkMu.Lock()
	defer s.checkMu.Unlock()
	if s.checkSvc == nil {
		svc, err := StartBrowserCheck()
		if err != nil {
			log.Printf("[BROWSER] 本地自检页启动失败，改用外部检测站: %v", err)
			return ""
		}
		s.checkSvc = svc
	}
	url, _ := s.checkSvc.Register(fp.checkExpect())
	return url
}
