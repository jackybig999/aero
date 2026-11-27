// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// 本机代理工具（Clash、v2rayN、sing-box……）的常驻端口发现。
// 两条线：①枚举本机回环上正在监听的端口，按“监听进程名”认出常见代理工具（端口可以是用户改过的）；
// ②探测常见默认端口。再用协议握手区分 SOCKS5 / HTTP。Aero 自己的常驻端口不在此列（Aero 与系统代理互相独立）。

// proxyToolNames 把进程名片段映射成显示名；按顺序匹配，前面的优先。
var proxyToolNames = []struct{ frag, label string }{
	{"clash-verge", "Clash Verge"}, {"verge-mihomo", "Clash Verge"}, {"clash verge", "Clash Verge"}, {"flclash", "FlClash"},
	{"clashx", "ClashX"}, {"clash for windows", "Clash for Windows"}, {"cfw", "Clash for Windows"},
	{"mihomo", "Mihomo"}, {"clash", "Clash"},
	{"v2rayn", "v2rayN"}, {"v2rayu", "V2RayU"}, {"qv2ray", "Qv2ray"}, {"v2raya", "v2rayA"}, {"v2ray", "V2Ray"}, {"xray", "Xray"},
	{"sing-box", "sing-box"}, {"singbox", "sing-box"}, {"nekoray", "NekoRay"}, {"nekobox", "NekoBox"}, {"hiddify", "Hiddify"},
	{"shadowsocks", "Shadowsocks"}, {"sslocal", "Shadowsocks"}, {"ss-local", "Shadowsocks"}, {"ssr", "ShadowsocksR"},
	{"trojan", "Trojan"}, {"naive", "NaïveProxy"}, {"hysteria", "Hysteria"}, {"tuic", "TUIC"},
	{"privoxy", "Privoxy"}, {"psiphon", "Psiphon"}, {"lantern", "Lantern"}, {"outline", "Outline"},
	{"surge", "Surge"}, {"fiddler", "Fiddler"}, {"charles", "Charles"}, {"mitmproxy", "mitmproxy"}, {"mitmdump", "mitmproxy"},
	{"tor.exe", "Tor"}, {"tor", "Tor"},
}

// proxyToolLabel 返回进程名对应的代理工具名；不是已知代理工具返回空串。
func proxyToolLabel(process string) string {
	p := strings.ToLower(strings.TrimSuffix(strings.ToLower(process), ".exe"))
	for _, t := range proxyToolNames {
		frag := strings.TrimSuffix(t.frag, ".exe")
		if frag == "tor" { // 太短，只接受整名，避免匹配 monitor、editor 等
			if p == "tor" {
				return t.label
			}
			continue
		}
		if strings.Contains(p, frag) {
			return t.label
		}
	}
	return ""
}

// loopbackListener 是本机上一个监听中的 TCP 端口及其进程。
type loopbackListener struct {
	Port    int
	Process string
}

// listLoopbackListeners 枚举监听在回环或任意地址上的 TCP 端口（平台实现见 localproxy_*.go）；失败返回空。
var listLoopbackListeners = platformListListeners

// LocalProxyEndpoint 是一个可选用的本机代理。
type LocalProxyEndpoint struct {
	URL     string `json:"url"`    // socks5://127.0.0.1:7890
	Label   string `json:"label"`  // 显示名：Clash Verge :7890
	Scheme  string `json:"scheme"` // socks5 | http
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Source  string `json:"source"` // system（系统代理设置）| process（按监听进程认出）| port（按常见默认端口）
	Process string `json:"process,omitempty"`
}

// ScanLocalProxyEndpoints 发现本机可用的代理：系统代理设置（静态）、按进程名认出的代理工具端口、常见默认端口。
// 只返回协议握手确认为 SOCKS5 / HTTP 的端口；Aero 自己的常驻端口被排除。
func ScanLocalProxyEndpoints(ctx context.Context, det SysProxyDetector) []LocalProxyEndpoint {
	aeroPort := 0
	if _, ps, err := net.SplitHostPort(MixedProxyAddr()); err == nil {
		aeroPort, _ = strconv.Atoi(ps)
	}
	var out []LocalProxyEndpoint
	seen := map[int]bool{}
	if det != nil {
		if sp, _ := det.Detect(); sp != nil && sp.Enabled && sp.Host != "" {
			scheme := strings.ToLower(sp.Protocol)
			if scheme == "" {
				scheme = "http"
			}
			out = append(out, LocalProxyEndpoint{URL: fmt.Sprintf("%s://%s", scheme, sp.Address()), Label: "系统代理设置 " + sp.Address(), Scheme: scheme, Host: sp.Host, Port: sp.Port, Source: "system"})
			if sp.Host == "127.0.0.1" || sp.Host == "localhost" {
				seen[sp.Port] = true
			}
		}
	}

	type cand struct{ label, process, source string }
	cands := map[int]cand{}
	for _, l := range listLoopbackListeners(ctx) {
		if l.Port == aeroPort || l.Port <= 0 {
			continue
		}
		if tool := proxyToolLabel(l.Process); tool != "" {
			cands[l.Port] = cand{label: tool, process: l.Process, source: "process"}
		}
	}
	for p, l := range commonProxyPorts {
		if p == aeroPort || p == 9090 { // 9090 是 Clash 控制面板，不是代理端口
			continue
		}
		if _, ok := cands[p]; !ok {
			cands[p] = cand{label: l, source: "port"}
		}
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	var found []LocalProxyEndpoint
	for p, c := range cands {
		if seen[p] {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			kind, ok := probeLocalPort(ctx, p)
			if !ok || (kind != "socks5" && kind != "http") {
				return
			}
			mu.Lock()
			found = append(found, LocalProxyEndpoint{
				URL: fmt.Sprintf("%s://127.0.0.1:%d", kind, p), Label: fmt.Sprintf("%s :%d", c.label, p), Scheme: kind,
				Host: "127.0.0.1", Port: p, Source: c.source, Process: c.process,
			})
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(found, func(i, j int) bool {
		if (found[i].Source == "process") != (found[j].Source == "process") {
			return found[i].Source == "process"
		}
		return found[i].Port < found[j].Port
	})
	return append(out, found...)
}

// parseLocalProxyURL 解析界面传来的本机代理地址（scheme://host:port，scheme 取 http / https / socks5）。
func parseLocalProxyURL(raw string) (*ProxyConfig, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.Hostname() == "" || u.Port() == "" {
		return nil, fmt.Errorf("本机代理地址无效: %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" && scheme != "socks5" {
		return nil, fmt.Errorf("本机代理协议不支持: %q", u.Scheme)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("本机代理端口无效: %q", raw)
	}
	return &ProxyConfig{Enabled: true, Protocol: scheme, Host: u.Hostname(), Port: port}, nil
}
