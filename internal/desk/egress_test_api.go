// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// EgressTestResult 是界面“测速 / 检测出口”的结果：走与真实启动完全相同的出站链路（含链式上一跳、账密）。
type EgressTestResult struct {
	Status           string `json:"status"`                      // ok | warn（链路通但出口探测站不可达）| failed
	Message          string `json:"message"`                     // 给用户看的结论，失败时包含失败阶段
	Source           string `json:"source,omitempty"`            // 系统出口的来源说明（系统代理 / VPN / 宿主直连）
	DetectedProtocol string `json:"detected_protocol,omitempty"` // 协议选“自动”时实际握手成功的协议
	OutboundIP       string `json:"outbound_ip,omitempty"`
	Country          string `json:"country,omitempty"`
	CountryCode      string `json:"country_code,omitempty"`
	City             string `json:"city,omitempty"`
	ISP              string `json:"isp,omitempty"`
	Timezone         string `json:"timezone,omitempty"`
	LatencyMs        int64  `json:"latency_ms,omitempty"`
}

// TestEgress 按请求里的出站设置（proxy_mode、proxy_raw、proxy_protocol、proxy_chain）真实走一遍出站并探测出口。
// 不写数据库、不启动浏览器。
func (s *AppService) TestEgress(req *CreateProfileRequest) *EgressTestResult {
	res := &EgressTestResult{Status: "failed"}
	fail := func(err error) *EgressTestResult {
		res.Message = err.Error()
		return res
	}
	mode, err := resolveRequestedEgressMode(req.ProxyMode, req.ProxyRaw)
	if err != nil {
		return fail(err)
	}
	chain, err := resolveRequestedChain(mode, req)
	if err != nil {
		return fail(err)
	}
	if mode == BrowserEgressSystem {
		res.Source = s.describeSystemEgress()
	}

	attempt := func(custom *ProxyConfig) (*OutboundInfo, error) {
		e, checkLink, err := s.egressSpec(mode, chain, custom)
		if err != nil {
			return nil, err
		}
		h, local, _, err := s.openEgress(e, checkLink)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		info, _ := TestOutbound(ctx, local, 6*time.Second) // local 为 nil 时由宿主网络直连探测
		return info, nil
	}

	var info *OutboundInfo
	if mode == BrowserEgressCustom {
		raw := strings.TrimSpace(req.ProxyRaw)
		if raw == "" {
			return fail(fmt.Errorf("请先填写住宅代理地址"))
		}
		cfg, err := ParseProxyString(raw)
		if err != nil {
			return fail(err)
		}
		auto := strings.TrimSpace(req.ProxyProtocol) == "" || strings.EqualFold(req.ProxyProtocol, "auto")
		hasScheme := strings.Contains(raw, "://")
		if cfg, err = ApplyProxyProtocol(cfg, req.ProxyProtocol); err != nil {
			return fail(err)
		}
		info, err = attempt(cfg)
		if err != nil && auto && !hasScheme && cfg.Protocol == "http" {
			// 协议选“自动”且代理串没带协议：HTTP 握手失败时再试 SOCKS5，成功就告诉界面改用它。
			alt := *cfg
			alt.Protocol = "socks5"
			if info2, err2 := attempt(&alt); err2 == nil {
				info, err = info2, nil
				res.DetectedProtocol = "socks5"
			}
		}
		if err != nil {
			return fail(err)
		}
	} else {
		info, err = attempt(nil)
		if err != nil {
			return fail(err)
		}
	}

	if info != nil {
		res.OutboundIP, res.Country, res.CountryCode, res.City, res.ISP, res.Timezone, res.LatencyMs =
			info.OutboundIP, info.Country, info.CountryCode, info.City, info.ISP, info.Timezone, info.LatencyMs
	}
	switch {
	case info != nil && info.Status == "ok":
		res.Status, res.Message = "ok", "出站链路正常"
	case info != nil:
		res.Status, res.Message = "warn", "出站链路已连通，但出口 IP 探测站不可达："+info.ErrorMsg
	default:
		res.Message = "出口探测没有返回结果"
	}
	if res.DetectedProtocol != "" {
		res.Message += "（按 " + strings.ToUpper(res.DetectedProtocol) + " 握手成功，已建议改用该协议）"
	}
	return res
}

// describeSystemEgress 说明“系统出口”此刻实际是什么：静态系统代理、TUN 型 VPN，或宿主直连。
func (s *AppService) describeSystemEgress() string {
	if sp := s.detectSystemProxy(); sp != nil {
		return fmt.Sprintf("系统代理 %s://%s", sp.Protocol, sp.Address())
	}
	src := "没有检测到系统代理或 VPN，沿用宿主网络（直连）"
	if vpn, _ := DetectSystemVPN(); vpn != nil && vpn.Detected {
		src = "VPN: " + vpn.Name
	}
	if DetectAeroTUN() {
		src += "；注意：Aero 虚拟网卡已开启，宿主网络的流量会被 Aero 按分流规则接管，系统出口不独立于 Aero"
	}
	return src
}
