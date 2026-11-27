// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"bufio"
	"context"
	"net"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// HostSysProxyDetector 只读探测宿主系统代理（绝不写入/修改系统设置）。
//   - Windows：读 HKCU\...\Internet Settings（ProxyEnable / ProxyServer / AutoConfigURL）
//   - macOS：scutil --proxy
//   - Linux：环境变量 + gsettings（GNOME）
type HostSysProxyDetector struct{}

// Detect 返回宿主当前系统代理；探测失败按“未启用”处理，不向界面抛错。
func (d *HostSysProxyDetector) Detect() (*ProxyConfig, error) {
	var (
		cfg *ProxyConfig
		err error
	)
	switch runtime.GOOS {
	case "windows":
		cfg, err = detectSysProxyWindows()
	case "darwin":
		cfg, err = detectSysProxyDarwin()
	default:
		cfg, err = detectSysProxyLinux()
	}
	if cfg == nil {
		cfg = &ProxyConfig{}
	}
	return cfg, err
}

// runReadOnly 以 3 秒超时执行只读查询命令。
func runReadOnly(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.Output()
	return string(out), err
}

// parseWinProxyServer 解析 Windows ProxyServer 值：
// "host:port" 或 "http=h:p;https=h:p;ftp=h:p;socks=h:p"，也可能带 scheme 前缀。
func parseWinProxyServer(s string) *ProxyConfig {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	pick := func(entries map[string]string) *ProxyConfig {
		for _, k := range []string{"https", "http", "socks", "socks5"} {
			if v, ok := entries[k]; ok {
				proto := "http"
				if strings.HasPrefix(k, "socks") {
					proto = "socks5"
				}
				if c := hostPortToProxy(v, proto); c != nil {
					return c
				}
			}
		}
		return nil
	}
	if !strings.Contains(s, "=") {
		return parseProxyURL(s, "http")
	}
	entries := map[string]string{}
	for _, part := range strings.Split(s, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 {
			entries[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.TrimSpace(kv[1])
		}
	}
	return pick(entries)
}

// parseProxyURL 解析 "host:port" 或 "scheme://host:port"；defProto 为缺省协议。
func parseProxyURL(raw, defProto string) *ProxyConfig {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	proto := defProto
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return nil
		}
		switch strings.ToLower(u.Scheme) {
		case "socks", "socks5", "socks5h", "socks4", "socks4a":
			proto = "socks5"
		default:
			proto = "http"
		}
		raw = u.Host
	}
	return hostPortToProxy(raw, proto)
}

func hostPortToProxy(hostPort, proto string) *ProxyConfig {
	hostPort = strings.TrimSpace(hostPort)
	if strings.Contains(hostPort, "://") {
		return parseProxyURL(hostPort, proto)
	}
	h, p, err := net.SplitHostPort(hostPort)
	if err != nil || h == "" {
		return nil
	}
	port, err := strconv.Atoi(p)
	if err != nil || port <= 0 || port > 65535 {
		return nil
	}
	return &ProxyConfig{Enabled: true, Protocol: proto, Host: h, Port: port}
}

// parseScutilProxy 解析 `scutil --proxy` 输出（HTTPS > HTTP > SOCKS）。
func parseScutilProxy(out string) *ProxyConfig {
	kv := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, " : "); i > 0 {
			kv[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+3:])
		}
	}
	try := func(prefix, proto string) *ProxyConfig {
		if kv[prefix+"Enable"] != "1" {
			return nil
		}
		port, err := strconv.Atoi(kv[prefix+"Port"])
		host := kv[prefix+"Proxy"]
		if err != nil || host == "" || port <= 0 || port > 65535 {
			return nil
		}
		return &ProxyConfig{Enabled: true, Protocol: proto, Host: host, Port: port}
	}
	for _, c := range []struct{ p, proto string }{{"HTTPS", "http"}, {"HTTP", "http"}, {"SOCKS", "socks5"}} {
		if r := try(c.p, c.proto); r != nil {
			return r
		}
	}
	return nil
}

func detectSysProxyDarwin() (*ProxyConfig, error) {
	out, err := runReadOnly("/usr/sbin/scutil", "--proxy")
	if err != nil {
		return nil, err
	}
	return parseScutilProxy(out), nil
}

// parseGsettingsStr 去掉 gsettings 输出的单引号与类型前缀（如 "'host'" 或 "uint32 8080"）。
func parseGsettingsStr(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "uint32 ")
	return strings.Trim(s, "'")
}

func detectSysProxyLinux() (*ProxyConfig, error) {
	// 1. 环境变量（命令行/多数代理客户端的“系统代理”导出方式）
	for _, k := range []string{"https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			if c := parseProxyURL(v, "http"); c != nil {
				return c, nil
			}
		}
	}
	// 2. GNOME 桌面代理设置（gsettings 不存在则静默跳过）
	if _, err := exec.LookPath("gsettings"); err != nil {
		return nil, nil
	}
	mode, err := runReadOnly("gsettings", "get", "org.gnome.system.proxy", "mode")
	if err != nil || parseGsettingsStr(mode) != "manual" {
		return nil, nil
	}
	for _, c := range []struct{ schema, proto string }{
		{"org.gnome.system.proxy.https", "http"},
		{"org.gnome.system.proxy.http", "http"},
		{"org.gnome.system.proxy.socks", "socks5"},
	} {
		host, e1 := runReadOnly("gsettings", "get", c.schema, "host")
		port, e2 := runReadOnly("gsettings", "get", c.schema, "port")
		if e1 != nil || e2 != nil {
			continue
		}
		p, err := strconv.Atoi(parseGsettingsStr(port))
		h := parseGsettingsStr(host)
		if err == nil && h != "" && p > 0 && p <= 65535 {
			return &ProxyConfig{Enabled: true, Protocol: c.proto, Host: h, Port: p}, nil
		}
	}
	return nil, nil
}
