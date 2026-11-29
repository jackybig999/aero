// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// EgressStage 是诊断里的一个阶段。
type EgressStage struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// EgressTestResult 是界面“测试出站 / 检测出口”的结果：走与真实启动完全相同的出站链路（含链式上一跳、账密）。
type EgressTestResult struct {
	Status           string        `json:"status"`                      // ok | warn（链路通但出口探测站不可达）| failed
	Message          string        `json:"message"`                     // 给用户看的结论，失败时包含失败阶段
	Stages           []EgressStage `json:"stages,omitempty"`            // 分阶段诊断（有中继的出站才有）
	Source           string        `json:"source,omitempty"`            // 系统出口的来源说明
	DetectedProtocol string        `json:"detected_protocol,omitempty"` // 协议选“自动”时实际握手成功的协议
	OutboundIP       string        `json:"outbound_ip,omitempty"`
	Country          string        `json:"country,omitempty"`
	CountryCode      string        `json:"country_code,omitempty"`
	City             string        `json:"city,omitempty"`
	ISP              string        `json:"isp,omitempty"`
	Timezone         string        `json:"timezone,omitempty"`
	LatencyMs        int64         `json:"latency_ms,omitempty"`
}

// TestEgress 按请求里的出站设置（proxy_mode、proxy_raw、proxy_protocol、proxy_chain、system_proxy）真实走一遍出站并探测出口。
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
	systemProxy, err := resolveRequestedSystemProxy(mode, req)
	if err != nil {
		return fail(err)
	}
	if mode == BrowserEgressSystem {
		res.Source = s.describeSystemEgress(systemProxy)
	}

	// attempt 打开出站，对有中继的出站做分阶段诊断，再经本地中继（或宿主网络）探测出口 IP。
	attempt := func(custom *ProxyConfig) (*OutboundInfo, error) {
		e, _, err := s.egressSpec(mode, chain, systemProxy, custom)
		if err != nil {
			return nil, err
		}
		h, err := s.browserPorts().OpenEgress(e)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		res.Stages = res.Stages[:0]
		for _, st := range h.Diagnose(ctx) {
			res.Stages = append(res.Stages, EgressStage{Name: st.Name, OK: st.OK, Detail: st.Detail})
		}
		if len(res.Stages) > 0 && !res.Stages[0].OK { // 隧道都建不起来，没必要再探测出口
			return nil, fmt.Errorf("DESK_EGRESS_PROBE_FAILED: 出站链路不通：%s%s%s", res.Stages[0].Detail, proxyProtocolHint(e.Protocol), egressHairpinHint(e))
		}
		var local *ProxyConfig
		if host, port, ok := h.LocalProxy(); ok {
			local = &ProxyConfig{Enabled: true, Protocol: "socks5", Host: host, Port: port}
		}
		pctx, pcancel := context.WithTimeout(ctx, 12*time.Second)
		defer pcancel()
		info, _ := TestOutbound(pctx, local, 6*time.Second) // local 为 nil 时由宿主网络直连探测
		return info, nil
	}

	var info *OutboundInfo
	if mode == BrowserEgressCustom {
		raw := strings.TrimSpace(req.ProxyRaw)
		var cfg *ProxyConfig
		hasScheme := strings.Contains(raw, "://")
		switch {
		case raw != "":
			if cfg, err = ParseProxyString(raw); err != nil {
				return fail(err)
			}
		case s.proxyExists(req.ProxyID): // 常用出口 / 已保存的代理：不必重填账密
			if cfg, err = s.loadProxyConfig(req.ProxyID); err != nil {
				return fail(err)
			}
			hasScheme = true // 协议已确定，不做自动识别
		default:
			return fail(fmt.Errorf("请先填写住宅代理地址，或选择一个常用出口"))
		}
		auto := strings.TrimSpace(req.ProxyProtocol) == "" || strings.EqualFold(req.ProxyProtocol, "auto")
		if cfg, err = ApplyProxyProtocol(cfg, req.ProxyProtocol); err != nil {
			return fail(err)
		}
		info, err = attempt(cfg)
		if err != nil && auto && !hasScheme && cfg.Protocol == "http" {
			// 协议选“自动”且代理串没带协议：HTTP 握手失败时再试 SOCKS5，成功就告诉界面改用它。
			alt := *cfg
			alt.Protocol = "socks5"
			first := res.Stages
			res.Stages = nil
			if info2, err2 := attempt(&alt); err2 == nil {
				info, err = info2, nil
				res.DetectedProtocol = "socks5"
			} else {
				res.Stages = first // 两种协议都不通：展示 HTTP 那次的阶段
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
	allStagesOK := true
	for _, st := range res.Stages {
		allStagesOK = allStagesOK && st.OK
	}
	switch {
	case info != nil && info.Status == "ok" && allStagesOK:
		res.Status, res.Message = "ok", "出站链路正常"
	case info != nil && info.Status == "ok":
		res.Status, res.Message = "warn", "已能取到出口 IP，但部分检查阶段未通过（见下方阶段）"
	case info != nil:
		res.Status, res.Message = "warn", "隧道已建立，但出口 IP 探测没有成功："+info.ErrorMsg
	default:
		res.Message = "出口探测没有返回结果"
	}
	if res.DetectedProtocol != "" {
		res.Message += "（按 " + strings.ToUpper(res.DetectedProtocol) + " 握手成功，已建议改用该协议）"
	}
	return res
}

// describeSystemEgress 说明“系统出口”此刻实际是什么：静态系统代理、TUN 型 VPN，或宿主直连。
func (s *AppService) describeSystemEgress(chosen string) string {
	if chosen != "" {
		return "指定的本机代理 " + chosen
	}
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
