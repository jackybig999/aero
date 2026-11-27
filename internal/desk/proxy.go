// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// SysProxyDetector 定义平台系统代理探测接口（依赖注入）
type SysProxyDetector interface {
	Detect() (*ProxyConfig, error)
}

// NoopSysProxyDetector 零污染无操作代理探测器 (宿主机零污染，绝不篡改系统代理)
type NoopSysProxyDetector struct{}

// Detect 返回禁用状态代理，杜绝宿主机系统代理污染
func (d *NoopSysProxyDetector) Detect() (*ProxyConfig, error) {
	return &ProxyConfig{Enabled: false}, nil
}

// ProxyConfig 统一代理配置结构
type ProxyConfig struct {
	Enabled  bool   `json:"enabled"`
	Protocol string `json:"protocol"` // "http" 或 "socks5"
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// Address 返回 host:port 格式
func (p *ProxyConfig) Address() string {
	if p == nil || p.Host == "" {
		return ""
	}
	return fmt.Sprintf("%s:%d", p.Host, p.Port)
}

// URLString 返回包含协议与账密的标准 URL
func (p *ProxyConfig) URLString() string {
	if p == nil || p.Host == "" {
		return ""
	}
	proto := strings.ToLower(p.Protocol)
	if proto == "" {
		proto = "http"
	}
	if p.Username != "" {
		userInfo := url.UserPassword(p.Username, p.Password)
		return fmt.Sprintf("%s://%s@%s:%d", proto, userInfo.String(), p.Host, p.Port)
	}
	return fmt.Sprintf("%s://%s:%d", proto, p.Host, p.Port)
}

// ChromeProxyArg 生成 Chrome 命令行所用的 --proxy-server 参数
func (p *ProxyConfig) ChromeProxyArg() string {
	if p == nil || !p.Enabled || p.Host == "" {
		return ""
	}
	proto := strings.ToLower(p.Protocol)
	if proto == "socks5" {
		return fmt.Sprintf("--proxy-server=socks5://%s:%d", p.Host, p.Port)
	}
	return fmt.Sprintf("--proxy-server=http://%s:%d", p.Host, p.Port)
}

// OutboundInfo 出站探测结果
type OutboundInfo struct {
	ProxyID     int64     `json:"proxy_id"`
	RawInput    string    `json:"raw_input"`
	Protocol    string    `json:"protocol"`
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	OutboundIP  string    `json:"outbound_ip"`
	Country     string    `json:"country"`
	CountryCode string    `json:"country_code"`
	City        string    `json:"city"`
	ISP         string    `json:"isp"`
	Timezone    string    `json:"timezone"`
	LatencyMs   int64     `json:"latency_ms"`
	Status      string    `json:"status"` // "ok", "timeout", "auth_error", "failed"
	ErrorMsg    string    `json:"error_msg,omitempty"`
	CheckedAt   time.Time `json:"checked_at"`
}

// ParseProxyString 解析主流商用购买 IP 格式
func ParseProxyString(raw string) (*ProxyConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("代理字符串不能为空")
	}

	cfg := &ProxyConfig{
		Enabled:  true,
		Protocol: "http",
	}

	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, errors.New("解析代理 URI 失败（格式不正确）")
		}
		cfg.Protocol = strings.ToLower(u.Scheme)
		switch cfg.Protocol {
		case "socks5h", "socks", "socks5":
			cfg.Protocol = "socks5" // socks5h：域名交给代理解析，中继本来就这样做
		case "http", "https":
		default:
			return nil, fmt.Errorf("不支持的代理协议 %q（支持 http、https、socks5）", u.Scheme)
		}
		cfg.Host = u.Hostname()
		portStr := u.Port()
		if portStr != "" {
			cfg.Port, _ = strconv.Atoi(portStr)
		} else {
			if cfg.Protocol == "socks5" {
				cfg.Port = 1080
			} else {
				cfg.Port = 8080
			}
		}
		if u.User != nil {
			cfg.Username = u.User.Username()
			cfg.Password, _ = u.User.Password()
		}
	} else if strings.Contains(raw, "@") {
		parts := strings.SplitN(raw, "@", 2)
		userPart := parts[0]
		hostPart := parts[1]

		if strings.Contains(userPart, ":") {
			up := strings.SplitN(userPart, ":", 2)
			cfg.Username = up[0]
			cfg.Password = up[1]
		} else {
			cfg.Username = userPart
		}

		host, portStr, err := net.SplitHostPort(hostPart)
		if err != nil {
			return nil, errors.New("解析代理主机端口失败（格式不正确）")
		}
		cfg.Host = host
		cfg.Port, _ = strconv.Atoi(portStr)
	} else {
		parts := strings.Split(raw, ":")
		if len(parts) == 4 {
			// 商家常见两种顺序：host:port:user:pass 与 user:pass:host:port，按“哪一段是端口号”区分
			if _, err := strconv.Atoi(parts[1]); err == nil {
				cfg.Host = parts[0]
				cfg.Port, _ = strconv.Atoi(parts[1])
				cfg.Username = parts[2]
				cfg.Password = parts[3]
			} else if _, err := strconv.Atoi(parts[3]); err == nil {
				cfg.Username = parts[0]
				cfg.Password = parts[1]
				cfg.Host = parts[2]
				cfg.Port, _ = strconv.Atoi(parts[3])
			} else {
				return nil, errors.New("无法识别的代理格式（四段中找不到端口号）")
			}
		} else if len(parts) == 2 {
			cfg.Host = parts[0]
			cfg.Port, _ = strconv.Atoi(parts[1])
		} else {
			return nil, errors.New("无法识别的代理格式")
		}
	}

	if cfg.Host == "" {
		return nil, errors.New("代理主机不能为空")
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return nil, fmt.Errorf("非法代理端口号: %d", cfg.Port)
	}
	return cfg, nil
}

// ApplyProxyProtocol 用界面显式选择的协议（http | https | socks5）覆盖解析结果；空串表示不覆盖（自动，按代理串里的协议，没有则 http）。
func ApplyProxyProtocol(cfg *ProxyConfig, protocol string) (*ProxyConfig, error) {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "", "auto":
		return cfg, nil
	case "http", "https", "socks5":
		cfg.Protocol = strings.ToLower(strings.TrimSpace(protocol))
		return cfg, nil
	}
	return nil, fmt.Errorf("不支持的代理协议 %q（支持 http、https、socks5）", protocol)
}

// BuildHTTPClient 根据 ProxyConfig 创建带超时的测试客户端
func BuildHTTPClient(cfg *ProxyConfig, timeout time.Duration) (*http.Client, error) {
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 0,
		}).DialContext,
	}

	if cfg != nil && cfg.Enabled && cfg.Host != "" {
		proxyURLStr := cfg.URLString()
		proxyURL, err := url.Parse(proxyURLStr)
		if err != nil {
			return nil, fmt.Errorf("构造代理 URL 失败: %w", err)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}, nil
}

// 出站探测地址：主用 ip-api（仅 HTTP），失败时回退到 HTTPS 的 api.ip.sb（两者字段不同，见 parseProbeBody）。
// 作为变量是为了测试时指向本地服务。
var outboundProbeURLs = []string{
	"http://ip-api.com/json/?fields=status,message,country,countryCode,city,isp,query,timezone",
	"https://api.ip.sb/geoip",
}

// parseProbeBody 解析两类探测服务的 JSON；解析不出 IP 时返回 false。
func parseProbeBody(body []byte, info *OutboundInfo) bool {
	var res struct {
		Status      string `json:"status"`
		Query       string `json:"query"` // ip-api
		IP          string `json:"ip"`    // ip.sb
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		CountryCd2  string `json:"country_code"`
		City        string `json:"city"`
		ISP         string `json:"isp"`
		Timezone    string `json:"timezone"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return false
	}
	ip := res.Query
	if ip == "" {
		ip = res.IP
	}
	if ip == "" || (res.Status != "" && res.Status != "success") {
		return false
	}
	info.OutboundIP = ip
	info.Country = res.Country
	info.CountryCode = res.CountryCode
	if info.CountryCode == "" {
		info.CountryCode = res.CountryCd2
	}
	info.City = res.City
	info.ISP = res.ISP
	info.Timezone = res.Timezone
	return true
}

// TestOutbound 发起真实公网出站探测（经 cfg 指定的代理；cfg 为 nil 时直连）。
// 代理本身不可用（认证失败 / 连接失败）时不回退探测地址，避免把“探测站不可达”误报成“代理可用”。
func TestOutbound(ctx context.Context, cfg *ProxyConfig, timeout time.Duration) (*OutboundInfo, error) {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}

	rawInput := ""
	proto := "direct"
	host := ""
	port := 0
	if cfg != nil {
		rawInput = cfg.URLString()
		proto = cfg.Protocol
		host = cfg.Host
		port = cfg.Port
	}

	info := &OutboundInfo{
		RawInput:  rawInput,
		Protocol:  proto,
		Host:      host,
		Port:      port,
		Status:    "ok",
		CheckedAt: time.Now(),
	}

	client, err := BuildHTTPClient(cfg, timeout)
	if err != nil {
		info.Status = "failed"
		info.ErrorMsg = err.Error()
		return info, err
	}

	start := time.Now()
	for i, probeURL := range outboundProbeURLs {
		req, err := http.NewRequestWithContext(ctx, "GET", probeURL, nil)
		if err != nil {
			info.Status = "failed"
			info.ErrorMsg = err.Error()
			return info, err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

		resp, err := client.Do(req)
		info.LatencyMs = time.Since(start).Milliseconds()
		if err != nil {
			msg := err.Error()
			switch {
			case strings.Contains(msg, "407") || strings.Contains(msg, "Proxy Authentication Required") ||
				strings.Contains(msg, "username/password authentication failed") || strings.Contains(msg, "authentication failed"):
				info.Status = "auth_error"
				info.ErrorMsg = "代理账密认证失败: " + msg
				return info, nil // 认证失败换探测站没有意义
			case strings.Contains(msg, "context deadline exceeded") || strings.Contains(msg, "timeout"):
				info.Status = "timeout"
			default:
				info.Status = "failed"
			}
			info.ErrorMsg = msg
			if ctx.Err() != nil {
				return info, nil
			}
			continue // 换下一个探测地址再试
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if resp.StatusCode == 407 {
			info.Status = "auth_error"
			info.ErrorMsg = "代理账密认证失败 (HTTP 407)"
			return info, nil
		}
		if rerr != nil {
			info.Status = "failed"
			info.ErrorMsg = fmt.Sprintf("读取响应失败: %v", rerr)
			continue
		}
		if parseProbeBody(body, info) {
			info.Status = "ok"
			info.ErrorMsg = ""
			return info, nil
		}
		// 能通但内容不是预期 JSON：若是最后一个探测地址，退化为用纯文本当 IP；否则换下一个
		if i == len(outboundProbeURLs)-1 {
			if t := strings.TrimSpace(string(body)); t != "" && len(t) < 64 && net.ParseIP(t) != nil {
				info.Status = "ok"
				info.ErrorMsg = ""
				info.OutboundIP = t
				return info, nil
			}
		}
		info.Status = "failed"
		info.ErrorMsg = fmt.Sprintf("探测服务返回无法识别的内容 (HTTP %d)", resp.StatusCode)
	}
	return info, nil
}

// FormatOutboundTable 生成整齐的状态展示表格
func FormatOutboundTable(list []*OutboundInfo) string {
	var sb strings.Builder
	sb.WriteString("================================ 当前可用代理与出站IP列表 ================================\n")
	sb.WriteString(fmt.Sprintf("%-4s  %-7s  %-20s  %-16s  %-20s  %-6s  %-6s\n", "序号", "协议", "输入地址", "实际出站IP", "归属地/运营商", "延迟", "状态"))
	sb.WriteString(strings.Repeat("-", 90) + "\n")

	for i, item := range list {
		loc := item.Country
		if item.City != "" {
			loc += " " + item.City
		}
		if item.ISP != "" {
			loc += " / " + item.ISP
		}
		if len(loc) > 20 {
			loc = loc[:18] + ".."
		}

		outIP := item.OutboundIP
		if outIP == "" {
			outIP = "--"
		}

		lat := fmt.Sprintf("%dms", item.LatencyMs)
		if item.Status == "timeout" {
			lat = "超时"
		}

		statusTag := "[可用]"
		if item.Status != "ok" {
			statusTag = fmt.Sprintf("[%s]", item.Status)
		}

		addr := fmt.Sprintf("%s:%d", item.Host, item.Port)
		sb.WriteString(fmt.Sprintf("[%d]   %-7s  %-20s  %-16s  %-20s  %-6s  %-6s\n", i+1, strings.ToUpper(item.Protocol), addr, outIP, loc, lat, statusTag))
	}
	sb.WriteString("==========================================================================================\n")
	return sb.String()
}
