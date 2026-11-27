// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LocalProxyPort 描述本机回环地址上发现的一个代理端口。
type LocalProxyPort struct {
	Port  int    `json:"port"`
	Kind  string `json:"kind"`  // socks5 / http / mixed / unknown
	Label string `json:"label"` // 常见软件提示，如 "Clash/Mihomo"
	Aero  bool   `json:"aero"`  // 是否为 Aero 自己的常驻端口
}

// 常见本地代理软件默认端口（只用于探测提示，不会自动采用）。
var commonProxyPorts = map[int]string{
	1080: "SOCKS 通用", 1081: "SOCKS 通用", 2080: "sing-box", 2081: "sing-box",
	7890: "Clash/Mihomo", 7891: "Clash/Mihomo", 7897: "Clash Verge", 7898: "Clash Verge",
	8118: "Privoxy", 8888: "Fiddler/Charles", 9090: "Clash 控制面板",
	10808: "v2rayN", 10809: "v2rayN", 20170: "v2rayA", 20171: "v2rayA", 20172: "v2rayA",
}

// probeLocalPort 连接 127.0.0.1:port，并用 SOCKS5 问候 / HTTP 请求区分协议；连不上返回 ok=false。
func probeLocalPort(ctx context.Context, port int) (kind string, ok bool) {
	d := net.Dialer{Timeout: 400 * time.Millisecond}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return "", false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(700 * time.Millisecond))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err == nil {
		buf := make([]byte, 2)
		if n, _ := c.Read(buf); n >= 1 && buf[0] == 0x05 {
			return "socks5", true
		}
	}
	// 不是 SOCKS5：另开连接发 HTTP 请求（上一连接可能已被对端关闭）
	c2, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return "unknown", true
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(700 * time.Millisecond))
	if _, err := c2.Write([]byte("GET http://127.0.0.1/ HTTP/1.0\r\n\r\n")); err == nil {
		buf := make([]byte, 5)
		if n, _ := c2.Read(buf); n == 5 && string(buf) == "HTTP/" {
			return "http", true
		}
	}
	return "unknown", true
}

// ScanLocalProxyPorts 并发探测 Aero 常驻端口与常见代理端口，返回正在监听的（Aero 端口排最前）。
func ScanLocalProxyPorts(ctx context.Context) []LocalProxyPort {
	aeroPort := 0
	if _, ps, err := net.SplitHostPort(MixedProxyAddr()); err == nil {
		aeroPort, _ = strconv.Atoi(ps)
	}
	cands := map[int]string{}
	for p, l := range commonProxyPorts {
		cands[p] = l
	}
	if aeroPort > 0 {
		cands[aeroPort] = "Aero 常驻端口"
	}
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out []LocalProxyPort
	)
	for p, l := range cands {
		wg.Add(1)
		go func(p int, l string) {
			defer wg.Done()
			if kind, ok := probeLocalPort(ctx, p); ok {
				mu.Lock()
				out = append(out, LocalProxyPort{Port: p, Kind: kind, Label: l, Aero: p == aeroPort})
				mu.Unlock()
			}
		}(p, l)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Aero != out[j].Aero {
			return out[i].Aero
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// CheckSystemNetwork 汇总 VPN 网卡、系统代理、本机代理端口三项（只读探测）。
// status：vpn_ready / proxy_ready / direct。
func CheckSystemNetwork(ctx context.Context, det SysProxyDetector) map[string]interface{} {
	var parts []string
	status := "direct"

	vpn, _ := DetectSystemVPN()
	if vpn != nil && (vpn.Detected || vpn.IsActive) {
		status = "vpn_ready"
		parts = append(parts, fmt.Sprintf("VPN 虚拟网卡 %s", vpn.Name))
	}

	var sys *ProxyConfig
	if det != nil {
		sys, _ = det.Detect()
	}
	if sys != nil && sys.Enabled {
		if status == "direct" {
			status = "proxy_ready"
		}
		parts = append(parts, fmt.Sprintf("系统代理 %s (%s)", sys.Address(), strings.ToUpper(sys.Protocol)))
	}

	ports := ScanLocalProxyPorts(ctx)
	var other []string
	aeroListening := false
	for _, p := range ports {
		if p.Aero {
			aeroListening = true
			continue
		}
		other = append(other, fmt.Sprintf("%d(%s)", p.Port, p.Label))
	}
	if len(other) > 0 {
		if status == "direct" {
			status = "proxy_ready"
		}
		parts = append(parts, "本机代理端口 "+strings.Join(other, "、"))
	}
	if aeroListening {
		parts = append(parts, "Aero 常驻端口 "+MixedProxyAddr()+" 在监听")
	}

	msg := "未检测到系统代理、VPN 或本机代理端口"
	if len(parts) > 0 {
		msg = strings.Join(parts, "；")
	} else if sys == nil || !sys.Enabled {
		msg += "（系统代理未启用；如使用 PAC 脚本则无法解析）"
	}
	res := map[string]interface{}{"status": status, "message": msg, "ports": ports}
	if sys != nil && sys.Enabled {
		res["system_proxy"] = sys.Address()
	}
	return res
}

// CheckAeroProxy 检测 Aero 常驻端口：先看端口是否在监听，再经它真实出网一次。
func CheckAeroProxy(ctx context.Context) map[string]interface{} {
	addr := MixedProxyAddr()
	host, ps, err := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(ps)
	if err != nil || port <= 0 {
		return map[string]interface{}{"status": "error", "message": "Aero 本地代理地址无效: " + addr}
	}
	if _, ok := probeLocalPort(ctx, port); !ok {
		return map[string]interface{}{"status": "warning",
			"message": fmt.Sprintf("Aero 常驻端口 %s 未监听（客户端未运行或端口被占用）", addr)}
	}
	cfg := &ProxyConfig{Enabled: true, Protocol: "http", Host: host, Port: port}
	info, _ := TestOutbound(ctx, cfg, 6*time.Second)
	if info == nil || info.Status != "ok" {
		reason := ""
		if info != nil {
			reason = info.ErrorMsg
		}
		if len(reason) > 80 {
			reason = reason[:80] + "…"
		}
		return map[string]interface{}{"status": "warning",
			"message": fmt.Sprintf("端口 %s 已监听，但经它无法出网（节点尚未连接？）%s", addr, reason)}
	}
	return map[string]interface{}{"status": "ok", "latency": info.LatencyMs, "ip": info.OutboundIP,
		"message": fmt.Sprintf("Aero 专线就绪：出口 %s %s，延迟 %dms", info.OutboundIP, info.Country, info.LatencyMs)}
}
