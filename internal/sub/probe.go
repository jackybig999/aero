// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
)

// ============================================================================
// SSH Utilities & Host Purity Probe (from vps_probe.go)
// ============================================================================

// SSHCredentials encapsulates parameters to dial a target machine.
type SSHCredentials struct {
	Host     string
	Port     int
	User     string
	Password string
}

func dialSSH(c SSHCredentials, timeout time.Duration) (*ssh.Client, error) {
	if c.Port <= 0 {
		c.Port = 22
	}
	if c.User == "" {
		c.User = "root"
	}
	if c.Password == "" {
		return nil, fmt.Errorf("SSH password empty")
	}
	pass := c.Password
	auth := []ssh.AuthMethod{
		ssh.Password(pass),
		ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
			ans := make([]string, len(questions))
			for i := range questions {
				ans[i] = pass
			}
			return ans, nil
		}),
	}
	cfg := &ssh.ClientConfig{
		User:            c.User,
		Auth:            auth,
		HostKeyCallback: sshHostKeys.callback(), // 首次记录、之后严格校验（见 ssh_hostkey.go）
		Timeout:         timeout,
	}
	return ssh.Dial("tcp", net.JoinHostPort(c.Host, strconv.Itoa(c.Port)), cfg)
}

func runSSH(client *ssh.Client, cmd string, timeout time.Duration) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()

	ch := make(chan struct {
		out []byte
		err error
	}, 1)

	go func() {
		b, err := sess.CombinedOutput(cmd)
		ch <- struct {
			out []byte
			err error
		}{b, err}
	}()

	select {
	case res := <-ch:
		return string(res.out), res.err
	case <-time.After(timeout):
		_ = sess.Signal(ssh.SIGKILL)
		return "", fmt.Errorf("ssh command timeout after %v", timeout)
	}
}

// edgePurityReport 对应 edge PurityReport（C13 Purity.results）。
type edgePurityReport struct {
	Score              int    `json:"score"`
	IPCountry          string `json:"ip_country"`
	YouTubeLoc         string `json:"youtube_loc"`
	GoogleClean        bool   `json:"google_clean"`
	CFClean            bool   `json:"cf_clean"`
	NativeGeminiOK     bool   `json:"native_gemini_ok"`
	GeminiOK           bool   `json:"gemini_ok"`
	WARPInstalled      bool   `json:"warp_installed"`
	WARPRunning        bool   `json:"warp_running"`
	WARPGeminiOK       bool   `json:"warp_gemini_ok"`
	IsCNMarked         bool   `json:"is_cn_marked"`
	IsRegionMismatched bool   `json:"is_region_mismatched"`
	AIBlocked          bool   `json:"ai_blocked"`
	IsWARPEgress       bool   `json:"is_warp_egress"`
	ProbeError         string `json:"probe_error"`
}

// ProbePurity 读取节点出口纯净度（C13 /admin/v1/purity，edge 自行探测；中台不登录节点）。
func (s *VPSService) ProbePurity(ctx context.Context, id uint64) (*PurityResult, error) {
	ep, err := s.endpointFor(id)
	if err != nil {
		return nil, err
	}
	var p struct {
		CheckedAt int64            `json:"checked_at"`
		Results   edgePurityReport `json:"results"`
	}
	res := PurityResult{VPSID: id, ProbeAt: time.Now()}
	if err := edgeAPI(ctx, ep, http.MethodGet, "/admin/v1/purity?refresh=true", nil, &p); err != nil {
		res.ProbeError = err.Error()
		_ = s.store.UpdatePurity(id, &res)
		return &res, err
	}
	r := p.Results
	res = PurityResult{
		VPSID: id, IPCountry: r.IPCountry, PurityScore: r.Score, AIBlocked: r.AIBlocked, GoogleClean: r.GoogleClean,
		CFClean: r.CFClean, IsWARPEgress: r.IsWARPEgress, YouTubeLoc: r.YouTubeLoc, GeminiOK: r.GeminiOK,
		NativeGeminiOK: r.NativeGeminiOK, IsCNMarked: r.IsCNMarked, IsRegionMismatched: r.IsRegionMismatched,
		WARPInstalled: r.WARPInstalled, WARPRunning: r.WARPRunning, WARPGeminiOK: r.WARPGeminiOK,
		ProbeAt: time.Unix(p.CheckedAt, 0), ProbeError: r.ProbeError,
	}
	_ = s.store.UpdatePurity(id, &res)
	return &res, nil
}

func (s *VPSService) ProbeAllPurity(ctx context.Context) map[uint64]*PurityResult {
	hosts, err := s.store.List()
	if err != nil {
		return nil
	}
	results := make(map[uint64]*PurityResult)
	var mu sync.Mutex
	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup

	for _, h := range hosts {
		h := h
		if h.IP == "" || h.Status == "error" {
			continue
		}
		wg.Add(1)
		go func(id uint64) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
				if res, err := s.ProbePurity(ctx, id); err == nil && res != nil {
					mu.Lock()
					results[id] = res
					mu.Unlock()
				}
			case <-ctx.Done():
				return
			}
		}(h.ID)
	}
	wg.Wait()
	return results
}

func (s *VPSService) StartPurityTicker(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 4 * time.Hour
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				log.Printf("[VPS-PURITY] starting scheduled 4h purity probe cycle...")
				_ = s.ProbeAllPurity(ctx)
			}
		}
	}()
}

// ============================================================================
// VPS Diagnostics, DNS & TLS Probing (from vps_diag.go)
// ============================================================================

func parseKV(out string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.Index(line, "="); i > 0 {
			k := strings.TrimSpace(line[:i])
			v := strings.TrimSpace(line[i+1:])
			m[k] = v
		}
	}
	return m
}

func (s *VPSService) CFReady() bool {
	tok := strings.TrimSpace(os.Getenv("CF_API_TOKEN"))
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("CLOUDFLARE_API_TOKEN"))
	}
	return tok != ""
}

// Probe 经 C13 状态接口采集节点指标并保存（中台不登录节点）。未安装 edge 的主机没有指标。
func (s *VPSService) Probe(ctx context.Context, id uint64) (*HostMetrics, error) {
	ep, err := s.endpointFor(id)
	if err != nil {
		_ = s.store.UpdateMetrics(id, nil, false, err.Error(), 0)
		return nil, err
	}
	start := time.Now()
	var st edgeRemoteStatus
	err = edgeAPI(ctx, ep, http.MethodGet, "/admin/v1/status", nil, &st)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		_ = s.store.UpdateMetrics(id, nil, false, err.Error(), latency)
		return nil, err
	}
	met := hostMetricsFromStatus(&st, latency)
	_ = s.store.UpdateMetrics(id, met, true, "", latency)
	return met, nil
}

// hostMetricsFromStatus 把 C13 状态换算为中台指标（UptimeSec 为 edge 运行时长）。
func hostMetricsFromStatus(st *edgeRemoteStatus, latency int64) *HostMetrics {
	const mib, gib = 1 << 20, 1 << 30
	h := st.Host
	m := &HostMetrics{
		CPUPercent: h.CPUPercent, Load1: h.Load1,
		MemTotalMB: float64(h.MemTotal) / mib, MemUsedMB: float64(h.MemUsed) / mib,
		DiskTotalGB: float64(h.DiskTotal) / gib, DiskUsedGB: float64(h.DiskUsed) / gib,
		UptimeSec: st.UptimeSec, CollectedAt: time.Now(), Source: "edge-api", ProbeOK: true, LatencyMS: latency,
		Cert: certMapFromEdge(st.Cert),
	}
	if h.MemTotal > 0 {
		m.MemPercent = float64(h.MemUsed) / float64(h.MemTotal) * 100
	}
	if h.DiskTotal > 0 {
		m.DiskPercent = float64(h.DiskUsed) / float64(h.DiskTotal) * 100
	}
	return m
}

// certMapFromEdge 把 C13 CertInfo 换算为管理端使用的证书描述。
func certMapFromEdge(c edgeCertInfo) map[string]any {
	ok := c.NotAfter > 0 && c.DaysLeft >= 0
	detail := "未读取到证书"
	if c.NotAfter > 0 {
		detail = fmt.Sprintf("有效 (剩余 %d 天 · %s)", c.DaysLeft, c.Issuer)
		if !ok {
			detail = "已过期：请在节点上用 acme.sh/certbot 续期后重新加载"
		}
	}
	return map[string]any{
		"mode": "acme-system", "ok": ok, "domain": c.Domain, "issuer": c.Issuer,
		"not_after": time.Unix(c.NotAfter, 0).Format("2006-01-02 15:04:05"), "days_left": c.DaysLeft,
		"file_count": 1, "dir": "节点系统 ACME（acme.sh / certbot 默认位置）", "detail": detail,
	}
}

var (
	cfCIDROnce   sync.Once
	cfCIDRBlocks []*net.IPNet
)

func initCloudflareCIDRs() {
	cfCIDROnce.Do(func() {
		cidrs := []string{
			"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
			"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
			"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
			"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		}
		for _, c := range cidrs {
			if _, block, err := net.ParseCIDR(c); err == nil {
				cfCIDRBlocks = append(cfCIDRBlocks, block)
			}
		}
	})
}

func isCloudflareIP(ipStr string) bool {
	initCloudflareCIDRs()
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	for _, block := range cfCIDRBlocks {
		if block.Contains(ip) {
			return true
		}
	}
	return false
}

// resolveDomainAuthoritative resolves a domain name using authoritative public DoH
// and direct public DNS (223.5.5.5) to prevent pollution from local Clash/VPN Fake-IPs (198.18.0.0/15).
func resolveDomainAuthoritative(ctx context.Context, domain string) ([]string, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return nil, fmt.Errorf("domain required")
	}

	client := &http.Client{Timeout: 3 * time.Second}

	// 1. Primary: AliDNS DoH JSON API
	uAli := "https://dns.alidns.com/resolve?name=" + url.QueryEscape(domain) + "&type=A"
	if req, err := http.NewRequestWithContext(ctx, "GET", uAli, nil); err == nil {
		req.Header.Set("Accept", "application/json")
		if resp, err := client.Do(req); err == nil {
			defer resp.Body.Close()
			var aliResp struct {
				Status int `json:"Status"`
				Answer []struct {
					Type int    `json:"type"`
					Data string `json:"data"`
				} `json:"Answer"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&aliResp); err == nil && len(aliResp.Answer) > 0 {
				var ips []string
				for _, ans := range aliResp.Answer {
					if ans.Type == 1 { // A record
						ip := strings.TrimSpace(ans.Data)
						if !strings.HasPrefix(ip, "198.18.") && !strings.HasPrefix(ip, "198.19.") {
							ips = append(ips, ip)
						}
					}
				}
				if len(ips) > 0 {
					return ips, nil
				}
			}
		}
	}

	// 2. Direct Public DNS Resolver (223.5.5.5:53) to bypass local Windows/Clash Fake-IP intercept
	directResolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "udp", "223.5.5.5:53")
		},
	}
	if ips, err := directResolver.LookupHost(ctx, domain); err == nil && len(ips) > 0 {
		var clean []string
		for _, ip := range ips {
			ipStr := strings.TrimSpace(ip)
			if !strings.HasPrefix(ipStr, "198.18.") && !strings.HasPrefix(ipStr, "198.19.") {
				clean = append(clean, ipStr)
			}
		}
		if len(clean) > 0 {
			return clean, nil
		}
	}

	// 3. Cloudflare DoH JSON API
	uCF := "https://1.1.1.1/dns-query?name=" + url.QueryEscape(domain) + "&type=A"
	if req, err := http.NewRequestWithContext(ctx, "GET", uCF, nil); err == nil {
		req.Header.Set("Accept", "application/dns-json")
		if resp, err := client.Do(req); err == nil {
			defer resp.Body.Close()
			var cfResp struct {
				Status int `json:"Status"`
				Answer []struct {
					Type int    `json:"type"`
					Data string `json:"data"`
				} `json:"Answer"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&cfResp); err == nil && len(cfResp.Answer) > 0 {
				var ips []string
				for _, ans := range cfResp.Answer {
					if ans.Type == 1 {
						ip := strings.TrimSpace(ans.Data)
						if !strings.HasPrefix(ip, "198.18.") && !strings.HasPrefix(ip, "198.19.") {
							ips = append(ips, ip)
						}
					}
				}
				if len(ips) > 0 {
					return ips, nil
				}
			}
		}
	}

	// 4. Fallback: OS resolver, explicitly filtering out 198.18.0.0/15 fake IPs
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", domain)
	if err != nil {
		return nil, err
	}
	var cleanIPs []string
	for _, ip := range ips {
		ipStr := ip.String()
		if !strings.HasPrefix(ipStr, "198.18.") && !strings.HasPrefix(ipStr, "198.19.") {
			cleanIPs = append(cleanIPs, ipStr)
		}
	}
	if len(cleanIPs) == 0 {
		return nil, fmt.Errorf("未找到有效公网 IP (已过滤虚拟/Fake-IP)")
	}
	return cleanIPs, nil
}

// VerifyDomain checks if VPS domain resolves to its registered IP.
func (s *VPSService) VerifyDomain(ctx context.Context, id uint64) (map[string]any, error) {
	vps, err := s.store.Get(id)
	if err != nil {
		return nil, err
	}
	domain := strings.TrimSpace(vps.Domain)
	if domain == "" {
		return map[string]any{
			"vps_id": id, "matched": false, "domain": "", "vps_ip": vps.IP,
			"resolved_ips": []string{}, "status_text": "未配置绑定域名",
		}, fmt.Errorf("vps %d has no domain", id)
	}

	var resolvedIPs []string
	ips, err := resolveDomainAuthoritative(ctx, domain)
	matched := false
	isCF := false
	if err == nil {
		for _, ipStr := range ips {
			resolvedIPs = append(resolvedIPs, ipStr)
			if ipStr == vps.IP {
				matched = true
			}
			if isCloudflareIP(ipStr) {
				isCF = true
			}
		}
	}

	statusText := "公网 DNS 已与 VPS IP 匹配 (灰云直连)"
	if !matched {
		if isCF {
			statusText = "域名已开启 Cloudflare 橙云代理 (需切换为灰云直连)"
		} else if len(resolvedIPs) == 0 {
			statusText = "域名尚未解析到任何公网 IP"
		} else {
			statusText = fmt.Sprintf("域名当前解析至 %v，与本机 %s 不符", resolvedIPs, vps.IP)
		}
	}

	dnsInfo := &DNSStatusInfo{
		Matched:     matched,
		IsCFProxy:   isCF,
		Domain:      domain,
		VPSIP:       vps.IP,
		ResolvedIPs: resolvedIPs,
		StatusText:  statusText,
		CheckedAt:   time.Now(),
	}
	_ = s.store.UpdateDNSStatus(id, dnsInfo)

	return map[string]any{
		"vps_id":       id,
		"matched":      matched,
		"is_cf_proxy":  isCF,
		"domain":       domain,
		"vps_ip":       vps.IP,
		"resolved_ips": resolvedIPs,
		"cf_ready":     s.CFReady(),
		"status_text":  statusText,
	}, nil
}

// ProbeTLSCertificate performs real TLS handshake to extract certificate validity.
// Candidate ports (e.g. 8443, 443) are probed sequentially.
func ProbeTLSCertificate(domain, ip string, candidatePorts ...int) (map[string]any, bool) {
	domain = strings.TrimSpace(domain)
	ip = strings.TrimSpace(ip)
	if domain == "" {
		return map[string]any{
			"mode":       "autocert",
			"ok":         false,
			"days_left":  0,
			"detail":     "未配置域名",
			"domain":     "",
			"not_after":  "",
			"file_count": 0,
			"dir":        "",
		}, false
	}

	ports := candidatePorts
	if len(ports) == 0 {
		ports = []int{443}
	}

	dialer := &net.Dialer{Timeout: 2 * time.Second}

	var targets []string
	for _, p := range ports {
		if p <= 0 {
			p = 443
		}
		pStr := fmt.Sprint(p)
		if ip != "" {
			targets = append(targets, net.JoinHostPort(ip, pStr))
		}
		if domain != "" && domain != ip {
			targets = append(targets, net.JoinHostPort(domain, pStr))
		}
	}

	var lastErr error
	var bestMismatch map[string]any
	for _, tgt := range targets {
		conn, err := tls.DialWithDialer(dialer, "tcp", tgt, &tls.Config{
			ServerName:         domain,
			InsecureSkipVerify: true,
		})
		if err != nil {
			lastErr = err
			continue
		}

		state := conn.ConnectionState()
		if len(state.PeerCertificates) > 0 {
			cert := state.PeerCertificates[0]
			now := time.Now()
			daysLeft := int(cert.NotAfter.Sub(now).Hours() / 24)

			issuer := cert.Issuer.CommonName
			if issuer == "" && len(cert.Issuer.Organization) > 0 {
				issuer = cert.Issuer.Organization[0]
			}
			if issuer == "" {
				issuer = "ACME CA"
			}

			isTimeValid := now.After(cert.NotBefore) && now.Before(cert.NotAfter) && daysLeft >= 0
			isHostValid := cert.VerifyHostname(domain) == nil

			ok := isTimeValid && isHostValid
			var detail string
			if !isTimeValid {
				if daysLeft < 0 {
					detail = fmt.Sprintf("证书已过期 %d 天 (过期于 %s)", -daysLeft, cert.NotAfter.Format("2006-01-02"))
				} else {
					detail = fmt.Sprintf("证书尚未生效 (生效于 %s)", cert.NotBefore.Format("2006-01-02"))
				}
			} else if !isHostValid {
				detail = fmt.Sprintf("证书域名不匹配 (绑定: %s · 证书主题: %s)", domain, cert.Subject.CommonName)
			} else {
				detail = fmt.Sprintf("有效 (剩余 %d 天 · %s 签发)", daysLeft, issuer)
			}

			res := map[string]any{
				"mode":       "tls-online",
				"ok":         ok,
				"domain":     domain,
				"issuer":     issuer,
				"not_before": cert.NotBefore.Format("2006-01-02 15:04:05"),
				"not_after":  cert.NotAfter.Format("2006-01-02 15:04:05"),
				"days_left":  daysLeft,
				"file_count": 1,
				"dir":        "在线握手",
				"detail":     detail,
			}
			_ = conn.Close()

			if ok {
				return res, true
			}
			if bestMismatch == nil {
				bestMismatch = res
			}
		} else {
			_ = conn.Close()
		}
	}

	if bestMismatch != nil {
		return bestMismatch, false
	}

	errMsg := "候选端口未监听或 TLS 握手超时"
	if lastErr != nil {
		errMsg = fmt.Sprintf("TLS 探测超时/受限: %v", lastErr)
	}

	return map[string]any{
		"mode":       "autocert",
		"ok":         false,
		"domain":     domain,
		"days_left":  0,
		"file_count": 0,
		"dir":        "",
		"detail":     errMsg,
	}, false
}

func cloneDiagMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	c := make(map[string]any, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

type diagCacheEntry struct {
	diag      map[string]any
	createdAt time.Time
}

var (
	diagCacheMu sync.RWMutex
	diagCache   = make(map[uint64]diagCacheEntry)
)

// InvalidateDiagCache 显式失效特定节点的诊断缓存
func InvalidateDiagCache(id uint64) {
	diagCacheMu.Lock()
	delete(diagCache, id)
	diagCacheMu.Unlock()
}

// Diagnose inspects the target VPS via fast TLS probe and lightweight SSH.
func (s *VPSService) Diagnose(ctx context.Context, id uint64) (map[string]any, error) {
	vps, err := s.store.Get(id)
	if err != nil {
		return nil, err
	}

	purityMap := map[string]any{
		"ip_country":           vps.IPCountry,
		"score":                vps.PurityScore,
		"ai_blocked":           vps.AIBlocked,
		"google_clean":         vps.GoogleClean,
		"cf_clean":             vps.CFClean,
		"is_warp_egress":       vps.IsWARPEgress,
		"youtube_loc":          vps.YouTubeLoc,
		"gemini_ok":            vps.GeminiOK,
		"native_gemini_ok":     vps.NativeGeminiOK,
		"is_cn_marked":         vps.IsCNMarked,
		"is_region_mismatched": vps.IsRegionMismatched,
		"warp_installed":       vps.WARPInstalled,
		"warp_running":         vps.WARPRunning,
		"warp_gemini_ok":       vps.WARPGeminiOK,
		"last_probe_at":        vps.LastPurityProbeAt,
	}

	// 0. 中台安装状态前置门禁：若该节点尚未安装或已被卸载，直接返回未安装状态，杜绝外部其他进程端口误报
	isInstalled := false
	adminKeySet := false // 中台是否登记了该节点的管理密钥（ADR-0021：admin_key 只供机器调用 C13）
	targetPort := 443
	if s.eps != nil {
		if ep, ok := s.eps.Get(id); ok {
			isInstalled = ep.Installed
			adminKeySet = ep.AdminKey != ""
			if ep.Port > 0 {
				targetPort = ep.Port
			}
		}
	}

	// 严格遵循规则 P3：中台登记状态 (ep.Installed) 为第一权威门禁
	// 若中台尚未安装或已注销/卸载，严禁判定为健康在线，坚决杜绝第三方进程端口或未清理进程误报
	if !isInstalled {
		if s.nodeSvc != nil {
			_, _ = s.nodeSvc.DeleteMatching(id, vps.IP)
		}
		return map[string]any{
			"vps_id": id, "domain": vps.Domain, "ip": vps.IP, "via": "mid-platform-registry",
			"ok":        false,
			"installed": false,
			"service":   map[string]any{"status": "uninstalled", "active": false, "main_pid": "0"},
			"ports":     []map[string]any{},
			"cert": map[string]any{
				"mode":       "pending",
				"ok":         false,
				"domain":     vps.Domain,
				"days_left":  0,
				"file_count": 0,
				"dir":        "",
				"detail":     "待安装：尚未部署 AERO Edge 组件，请点击上方【安装/升级】",
			},
			"subscription": map[string]any{"admin_key_set": adminKeySet, "local_ok": false, "public_ok": false},
			"nodes": []map[string]any{
				{
					"name":   "AERO HTTP/3 QUIC",
					"kind":   "aero",
					"online": false,
					"target": fmt.Sprintf("https://%s:%d", vps.Domain, targetPort),
					"detail": "AERO Edge 服务未安装或已卸载",
				},
			},
			"purity":   purityMap,
			"log_tail": "【节点状态】AERO Edge 服务未安装或已被彻底卸载/注销。\n中台控制面已同步注销该节点。如需重新部署，请点击上方【安装/升级】执行官方源部署流水线。",
		}, nil
	}

	// 1. 诊断缓存：15 秒内复用
	diagCacheMu.RLock()
	if cached, ok := diagCache[id]; ok && time.Since(cached.createdAt) < 15*time.Second {
		res := cloneDiagMap(cached.diag)
		diagCacheMu.RUnlock()
		res["purity"] = purityMap
		return res, nil
	}
	diagCacheMu.RUnlock()

	target := fmt.Sprintf("https://%s:%d", vps.Domain, targetPort)
	node := func(online bool, detail string) []map[string]any {
		return []map[string]any{{"name": "AERO HTTP/3 QUIC", "kind": "aero", "online": online, "target": target, "detail": detail}}
	}
	var res map[string]any

	// 2. 节点状态只经 C13 读取（ADR-0016：中台不登录节点）
	ep, _ := s.endpointFor(id)
	var st edgeRemoteStatus
	if apiErr := edgeAPI(ctx, ep, http.MethodGet, "/admin/v1/status", nil, &st); apiErr == nil {
		s.markNodeOnline(id, vps, targetPort)
		ports := make([]map[string]any, 0, len(st.ListenPorts))
		for _, p := range st.ListenPorts {
			ports = append(ports, map[string]any{"port": p, "proto": "tcp/udp", "role": "https/quic/aero", "listen": true})
		}
		res = map[string]any{
			"via": "edge-remote-api", "ok": st.Ready, "version": st.Version,
			"service":      map[string]any{"status": map[bool]string{true: "active", false: "draining"}[st.Ready], "active": st.Ready, "version": st.Version},
			"ports":        ports,
			"cert":         certMapFromEdge(st.Cert),
			"subscription": map[string]any{"admin_key_set": adminKeySet, "local_ok": st.Ready, "public_ok": st.Ready},
			"nodes":        node(st.Ready, "HTTP/3 QUIC (原生单栈)"),
			"warp":         st.Warp,
			"egress":       st.Egress,
			"log_tail": fmt.Sprintf("[Edge 诊断] %s · 运行 %d 秒 · 在线连接 %d · 活动隧道 %d · 监听端口 %v · 计量接口 %v · WARP接管 %v%s",
				st.Version, st.UptimeSec, st.Sessions.Active, st.Sessions.Tunnels, st.ListenPorts, st.UsageAPI, st.Warp.Enabled, egressDegradedNote(st.Egress)),
		}
	} else {
		// 3. 管理接口不可用：只做公开的 TLS 证书探测（不发送任何密钥），如实报告
		certMap, certOK := ProbeTLSCertificate(vps.Domain, vps.IP, portsFrom(targetPort)...)
		if certMap == nil {
			certMap = map[string]any{"mode": "acme-system", "ok": false, "domain": vps.Domain, "days_left": 0, "dir": "", "detail": "TLS 探测未通过"}
		}
		res = map[string]any{
			"via": "tls-probe", "ok": false,
			"service":      map[string]any{"status": "unknown", "active": certOK},
			"ports":        []map[string]any{{"port": targetPort, "proto": "tcp/udp", "role": "https/quic/aero", "listen": certOK}},
			"cert":         certMap,
			"subscription": map[string]any{"admin_key_set": adminKeySet, "local_ok": false, "public_ok": certOK},
			"nodes":        node(certOK, "管理接口不可用"),
			"log_tail":     "[Edge 诊断] 管理接口不可用：" + apiErr.Error(),
		}
	}
	res["vps_id"], res["domain"], res["ip"], res["installed"] = id, vps.Domain, vps.IP, true
	res["purity"] = purityMap
	diagCacheMu.Lock()
	diagCache[id] = diagCacheEntry{diag: cloneDiagMap(res), createdAt: time.Now()}
	diagCacheMu.Unlock()
	return res, nil
}

// markNodeOnline 节点在线时同步中台节点库（不存在则登记）。
func (s *VPSService) markNodeOnline(id uint64, vps *VPSHost, port int) {
	if s.nodeSvc == nil {
		return
	}
	geo := ResolveIPRegion(vps.IP)
	s.nodeSvc.mu.Lock()
	found := false
	for _, n := range s.nodeSvc.nodes {
		if n.VPSID == id || (vps.IP != "" && n.IP == vps.IP) {
			n.Status, n.Region, n.UpdatedAt = true, geo, time.Now()
			found = true
			break
		}
	}
	s.nodeSvc.mu.Unlock()
	if !found {
		host := vps.Domain
		if host == "" {
			host = vps.IP
		}
		_, _ = s.nodeSvc.CreateNode(vps.Name, geo, host, "aero-quic", int32(port), 500, false, 100, id)
	}
}

// RenewCert 让节点重新加载证书（C13 /admin/v1/cert/reload）。证书由节点系统的 acme.sh/certbot 签发与续期，
// 中台不删除证书、不登录节点；force 已无意义（保留参数以兼容管理端请求）。
func (s *VPSService) RenewCert(ctx context.Context, id uint64, force bool) (map[string]any, error) {
	ep, err := s.endpointFor(id)
	if err != nil {
		return nil, err
	}
	var ci edgeCertInfo
	if err := edgeAPI(ctx, ep, http.MethodPost, "/admin/v1/cert/reload", nil, &ci); err != nil {
		return nil, err
	}
	InvalidateDiagCache(id)
	return map[string]any{
		"ok":      true,
		"cert":    ci,
		"message": fmt.Sprintf("节点已重新加载证书：%s，%s 签发，剩余 %d 天（签发与续期由节点上的 acme.sh/certbot 完成）", ci.Domain, ci.Issuer, ci.DaysLeft),
	}, nil
}

// RestartEdge 请求节点优雅重启（C13 /admin/v1/restart）：edge 排空后退出，由服务单元拉起。
func (s *VPSService) RestartEdge(ctx context.Context, id uint64) (map[string]any, error) {
	ep, err := s.endpointFor(id)
	if err != nil {
		return nil, err
	}
	if err := edgeAPI(ctx, ep, http.MethodPost, "/admin/v1/restart", nil, nil); err != nil {
		return nil, err
	}
	InvalidateDiagCache(id)
	return map[string]any{"ok": true, "message": "已请求优雅重启：节点排空连接后由 systemd 重新拉起"}, nil
}

// ============================================================================
// Harvest & VPS Edge Installation (from vps_install.go)
// ============================================================================

// ============================================================================
// GeoIP Resolution & Cache (from geoip.go)
// ============================================================================

var (
	geoCache  sync.Map
	geoClient = &http.Client{Timeout: 3 * time.Second}
)

var countryCN = map[string]string{
	"US": "美国",
	"JP": "日本",
	"HK": "中国香港",
	"TW": "中国台湾",
	"SG": "新加坡",
	"KR": "韩国",
	"GB": "英国",
	"DE": "德国",
	"FR": "法国",
	"CA": "加拿大",
	"AU": "澳大利亚",
	"RU": "俄罗斯",
	"NL": "荷兰",
	"IN": "印度",
}

var geoCountryCache sync.Map

// ResolveIPRegion resolves an IP address to a human-readable Region string e.g. "美国 · 洛杉矶".
// Results are cached in-memory to prevent redundant external queries.
func ResolveIPRegion(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" || ip == "127.0.0.1" || strings.HasPrefix(ip, "192.168.") || strings.HasPrefix(ip, "10.") {
		return "本地测试节点"
	}
	if val, ok := geoCache.Load(ip); ok {
		if s, ok := val.(string); ok && s != "" {
			return s
		}
	}

	type ipAPIResp struct {
		Status      string `json:"status"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		City        string `json:"city"`
		AS          string `json:"as"`
	}

	url := fmt.Sprintf("%s%s?fields=status,country,city,countryCode,as", geoAPIBase, ip)
	resp, err := geoClient.Get(url)
	if err == nil && resp.StatusCode == http.StatusOK {
		var data ipAPIResp
		if jsonErr := json.NewDecoder(resp.Body).Decode(&data); jsonErr == nil && data.Status == "success" {
			_ = resp.Body.Close()
			// ip-api 免费接口只有明文 HTTP：返回内容不可信，只保留字母、数字与常见标点，防止被中间人注入标记进管理端/用户端页面。
			data.Country, data.City, data.AS = sanitizeGeoText(data.Country), sanitizeGeoText(data.City), sanitizeGeoText(data.AS)
			cCode := strings.ToUpper(sanitizeGeoText(data.CountryCode))
			geoCountryCache.Store(ip, cCode)
			cName := countryCN[cCode]
			if cName == "" {
				cName = data.Country
			}
			result := cName
			if data.City != "" {
				result = fmt.Sprintf("%s · %s", cName, data.City)
			}
			if data.AS != "" {
				result = fmt.Sprintf("%s (%s)", result, data.AS)
			}
			geoCache.Store(ip, result)
			return result
		}
		_ = resp.Body.Close()
	}

	fallback := "全球骨干接入点 (AS-Direct)"
	geoCache.Store(ip, fallback)
	return fallback
}

// ============================================================================
// Asynchronous Tasks & Deployment Engine (from aero_task.go)
// ============================================================================

type DeployStep struct {
	Key       string `json:"key"`
	Title     string `json:"title"`
	Status    string `json:"status"` // pending | running | success | failed | skipped
	Detail    string `json:"detail,omitempty"`
	StartedAt string `json:"started_at,omitempty"`
	EndedAt   string `json:"ended_at,omitempty"`
}

type DeployTask struct {
	ID          uint64       `json:"id"`
	Kind        string       `json:"kind"` // install | uninstall | restart
	VPSID       uint64       `json:"vps_id"`
	VPSName     string       `json:"vps_name,omitempty"`
	Status      string       `json:"status"` // pending | running | success | failed
	Stage       string       `json:"stage,omitempty"`
	Progress    int          `json:"progress"`
	AeroVersion string       `json:"aero_version,omitempty"`
	Steps       []DeployStep `json:"steps"`
	Logs        []string     `json:"logs"`
	Error       string       `json:"error,omitempty"`
	CreatedAt   string       `json:"created_at"`
	FinishedAt  string       `json:"finished_at,omitempty"`
}

type SourceStatus struct {
	HasSource   bool   `json:"has_source"`
	SourceType  string `json:"source_type"` // "github" | "none"
	Repo        string `json:"repo"`
	ReleaseTag  string `json:"release_tag,omitempty"`
	DownloadURL string `json:"download_url,omitempty"`
	Prompt      string `json:"prompt"`
}

var (
	cachedSourceMu     sync.RWMutex
	cachedSourceStatus SourceStatus
	cachedSourceTime   time.Time
)

func DetectAeroSource() SourceStatus {
	cachedSourceMu.RLock()
	if time.Since(cachedSourceTime) < 30*time.Second && cachedSourceStatus.Repo != "" {
		res := cachedSourceStatus
		cachedSourceMu.RUnlock()
		return res
	}
	cachedSourceMu.RUnlock()

	repo := "jackybig999/aero"
	status := queryGitHubRelease(repo)
	if !status.HasSource {
		repoStatus := queryGitHubRepo(repo)
		if repoStatus.HasSource {
			status = repoStatus
		}
	}

	cachedSourceMu.Lock()
	cachedSourceStatus = status
	cachedSourceTime = time.Now()
	cachedSourceMu.Unlock()

	return status
}

func queryGitHubRepo(repo string) SourceStatus {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s", repo)
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest("GET", apiURL, nil)
	if err != nil {
		return SourceStatus{HasSource: false, SourceType: "none", Repo: repo, Prompt: fmt.Sprintf("构建 GitHub 官方源请求失败: %v", err)}
	}
	req.Header.Set("User-Agent", "AERO-MidPlatform/1.0")
	req.Header.Set("Accept", "application/vnd.github.v3+json")

	token := os.Getenv("AERO_GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GITHUB_TOKEN")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return SourceStatus{HasSource: false, SourceType: "none", Repo: repo, Prompt: fmt.Sprintf("官方源连接超时: %v", err)}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		return SourceStatus{
			HasSource:   true,
			SourceType:  "github-repo",
			Repo:        repo,
			ReleaseTag:  "main",
			DownloadURL: fmt.Sprintf("https://raw.githubusercontent.com/%s/main/deploy/edge-install.sh", repo),
			Prompt:      fmt.Sprintf("GitHub 官方公开源已就绪（%s:main 官方流水线）", repo),
		}
	}

	return SourceStatus{
		HasSource:  false,
		SourceType: "none",
		Repo:       repo,
		Prompt:     fmt.Sprintf("官方源（GitHub: %s）未公开或返回状态码 %d", repo, resp.StatusCode),
	}
}

func queryGitHubRelease(repo string) SourceStatus {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest("GET", apiURL, nil)
	if err != nil {
		return SourceStatus{
			HasSource:  false,
			SourceType: "none",
			Repo:       repo,
			Prompt:     fmt.Sprintf("构建 GitHub 官方源请求失败: %v", err),
		}
	}
	req.Header.Set("User-Agent", "AERO-MidPlatform/1.0")
	req.Header.Set("Accept", "application/vnd.github.v3+json")

	token := os.Getenv("AERO_GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GITHUB_TOKEN")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return SourceStatus{
			HasSource:  false,
			SourceType: "none",
			Repo:       repo,
			Prompt:     fmt.Sprintf("官方源（GitHub: %s）连接超时或未发布。请先向 GitHub 推送 Release，严禁本地私拷分发。", repo),
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return SourceStatus{
			HasSource:  false,
			SourceType: "none",
			Repo:       repo,
			Prompt:     fmt.Sprintf("官方源（GitHub: %s）尚未发布任何可用 Release 资产。若仓库为私有，需在环境变量或 .env 中配置 GITHUB_TOKEN，或将 GitHub 仓库设为公开（Public）。", repo),
		}
	}

	if resp.StatusCode != http.StatusOK {
		return SourceStatus{
			HasSource:  false,
			SourceType: "none",
			Repo:       repo,
			Prompt:     fmt.Sprintf("官方源（GitHub: %s）返回状态码 %d，暂无可用 Release。", repo, resp.StatusCode),
		}
	}

	var gh struct {
		TagName string `json:"tag_name"`
		Assets  []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&gh); err != nil {
		return SourceStatus{
			HasSource:  false,
			SourceType: "none",
			Repo:       repo,
			Prompt:     "解析 GitHub Release 数据异常",
		}
	}

	var dlURL string
	for _, a := range gh.Assets {
		lower := strings.ToLower(a.Name)
		if (strings.Contains(lower, "server") || strings.Contains(lower, "edge")) && strings.Contains(lower, "linux") && strings.Contains(lower, "amd64") {
			dlURL = a.BrowserDownloadURL
			break
		}
	}
	if dlURL == "" {
		for _, a := range gh.Assets {
			lower := strings.ToLower(a.Name)
			if lower == "aero-edge" || lower == "aeroprot-edge" || lower == "aerosys-server" {
				dlURL = a.BrowserDownloadURL
				break
			}
		}
	}

	if dlURL == "" {
		return SourceStatus{
			HasSource:  false,
			SourceType: "none",
			Repo:       repo,
			ReleaseTag: gh.TagName,
			Prompt:     fmt.Sprintf("GitHub 官方源（%s）最新版本 %s 缺少 Linux aero-edge 发布包！", repo, gh.TagName),
		}
	}

	return SourceStatus{
		HasSource:   true,
		SourceType:  "github",
		Repo:        repo,
		ReleaseTag:  gh.TagName,
		DownloadURL: dlURL,
		Prompt:      fmt.Sprintf("GitHub 官方源已就绪（版本：%s）：%s", gh.TagName, dlURL),
	}
}

type TaskManager struct {
	mu     sync.RWMutex
	tasks  []*DeployTask
	nextID uint64
}

var globalTaskManager = NewTaskManager()

func NewTaskManager() *TaskManager {
	return &TaskManager{
		tasks:  make([]*DeployTask, 0),
		nextID: 101,
	}
}

func (m *TaskManager) CreateTask(kind string, vpsID uint64, vpsName string, steps []DeployStep) *DeployTask {
	m.mu.Lock()
	defer m.mu.Unlock()

	task := &DeployTask{
		ID:        m.nextID,
		Kind:      kind,
		VPSID:     vpsID,
		VPSName:   vpsName,
		Status:    "pending",
		Stage:     "排队中",
		Progress:  0,
		Steps:     steps,
		Logs:      make([]string, 0),
		CreatedAt: time.Now().Format("2006-01-02 15:04:05"),
	}
	m.nextID++
	m.tasks = append([]*DeployTask{task}, m.tasks...)
	if len(m.tasks) > 60 {
		m.tasks = m.tasks[:60]
	}
	return task
}

func (m *TaskManager) List() []*DeployTask {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]*DeployTask, len(m.tasks))
	for i, t := range m.tasks {
		cpy := *t
		res[i] = &cpy
	}
	return res
}

func (m *TaskManager) Get(id uint64) (*DeployTask, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, t := range m.tasks {
		if t.ID == id {
			cpy := *t
			return &cpy, true
		}
	}
	return nil, false
}

func (m *TaskManager) Delete(id uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, t := range m.tasks {
		if t.ID == id {
			m.tasks = append(m.tasks[:i], m.tasks[i+1:]...)
			return true
		}
	}
	return false
}

func (m *TaskManager) ClearFailed() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	cnt := 0
	filtered := make([]*DeployTask, 0, len(m.tasks))
	for _, t := range m.tasks {
		if t.Status == "failed" {
			cnt++
		} else {
			filtered = append(filtered, t)
		}
	}
	m.tasks = filtered
	return cnt
}

func (m *TaskManager) AppendLog(id uint64, line string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tasks {
		if t.ID == id {
			t.Logs = append(t.Logs, fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), line))
			break
		}
	}
}

func (m *TaskManager) SetStep(id uint64, stepKey string, status string, detail string, progress int, stage string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tasks {
		if t.ID == id {
			t.Status = "running"
			if stage != "" {
				t.Stage = stage
			}
			if progress > 0 {
				t.Progress = progress
			}
			now := time.Now().Format("15:04:05")
			for i := range t.Steps {
				if t.Steps[i].Key == stepKey {
					t.Steps[i].Status = status
					if detail != "" {
						t.Steps[i].Detail = detail
					}
					if status == "running" && t.Steps[i].StartedAt == "" {
						t.Steps[i].StartedAt = now
					}
					if status == "success" || status == "failed" || status == "skipped" {
						t.Steps[i].EndedAt = now
					}
					break
				}
			}
			break
		}
	}
}

func (m *TaskManager) Finish(id uint64, status string, errMsg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().Format("2006-01-02 15:04:05")
	for _, t := range m.tasks {
		if t.ID == id {
			t.Status = status
			t.FinishedAt = now
			if status == "success" {
				t.Progress = 100
				t.Stage = "执行完成"
			} else {
				t.Error = errMsg
				t.Stage = "执行失败"
			}
			break
		}
	}
}

func DefaultInstallSteps() []DeployStep {
	return []DeployStep{
		{Key: "source_check", Title: "安装源前置检测", Status: "pending"},
		{Key: "ssh_connect", Title: "SSH 连通与环境检测", Status: "pending"},
		{Key: "binary_deploy", Title: "安装服务端（edge-install.sh，SHA256 校验）", Status: "pending"},
		{Key: "service_config", Title: "节点配置（域名、管理密钥）", Status: "pending"},
		{Key: "verify_health", Title: "检查通过后启动", Status: "pending"},
	}
}

func DefaultUninstallSteps() []DeployStep {
	return []DeployStep{
		{Key: "ssh_connect", Title: "SSH 连通目标节点", Status: "pending"},
		{Key: "stop_service", Title: "停止并禁用服务", Status: "pending"},
		{Key: "clean_files", Title: "清理二进制与配置", Status: "pending"},
		{Key: "verify_clean", Title: "卸载验收", Status: "pending"},
	}
}

func RunInstallTask(taskID uint64, vpsID uint64, customPort int, svc *VPSService) {
	globalTaskManager.AppendLog(taskID, "===> 开始 AERO Edge 安装/部署流水线 <===")

	// 步骤 1：官方源前置检测
	globalTaskManager.SetStep(taskID, "source_check", "running", "检测官方发布源...", 10, "官方源检测")
	globalTaskManager.AppendLog(taskID, "[源检测] 正在连接检测官方发布源 (jackybig999/aero)...")

	src := DetectAeroSource()
	if !src.HasSource {
		errMsg := "官方源检测未通过: 未找到可用发布源或官方核心组件"
		globalTaskManager.AppendLog(taskID, "[源检测 提示] "+src.Prompt)
		globalTaskManager.SetStep(taskID, "source_check", "failed", "官方源异常", 0, "源检测失败")
		globalTaskManager.Finish(taskID, "failed", errMsg)
		return
	}

	globalTaskManager.AppendLog(taskID, fmt.Sprintf("[源检测 通过] %s", src.Prompt))
	globalTaskManager.SetStep(taskID, "source_check", "success", "官方源已就绪", 20, "SSH 连接")

	// 步骤 2：SSH 连通与环境检测
	globalTaskManager.SetStep(taskID, "ssh_connect", "running", "建立安全连接...", 25, "SSH 连接")
	cred, err := svc.store.GetCredentials(vpsID)
	if err != nil {
		errMsg := fmt.Sprintf("获取 VPS 凭证失败: %v", err)
		globalTaskManager.AppendLog(taskID, "[SSH 错误] "+errMsg)
		globalTaskManager.SetStep(taskID, "ssh_connect", "failed", errMsg, 20, "凭据异常")
		globalTaskManager.Finish(taskID, "failed", errMsg)
		return
	}

	globalTaskManager.AppendLog(taskID, fmt.Sprintf("[SSH] 正在连通目标主机 %s (%s:%d)...", cred.Name, cred.IP, cred.SSHPort))
	client, err := dialSSH(SSHCredentials{
		Host: cred.IP, Port: cred.SSHPort, User: cred.SSHUsername, Password: cred.SSHPassword,
	}, 15*time.Second)
	if err != nil {
		errMsg := fmt.Sprintf("SSH 握手失败: %v", err)
		globalTaskManager.AppendLog(taskID, "[SSH 错误] "+errMsg)
		globalTaskManager.SetStep(taskID, "ssh_connect", "failed", errMsg, 20, "SSH 连接失败")
		globalTaskManager.Finish(taskID, "failed", errMsg)
		return
	}
	defer client.Close()

	globalTaskManager.AppendLog(taskID, "[SSH 连通] 安全终端连接建立成功，目标系统环境正常。")
	globalTaskManager.SetStep(taskID, "ssh_connect", "success", "已连通", 40, "拉取官方源")

	// 步骤 3 起（ADR-0016）：安装只安装服务端——在节点上运行同一版本 Release 中的 edge-install.sh
	// （按 SHA256SUMS 校验后安装程序、运维命令 aero 与服务单元，不安装其他软件、不改系统）。
	// 证书、WARP 等由运维在节点上用 `aero setup` 完成；检查通过才启动服务。
	globalTaskManager.SetStep(taskID, "binary_deploy", "running", "安装服务端...", 45, "安装服务端")
	if src.SourceType != "github" || strings.TrimSpace(src.ReleaseTag) == "" || src.ReleaseTag == "main" {
		errMsg := "未找到可用的 GitHub Release（只安装经校验的发布产物）"
		globalTaskManager.SetStep(taskID, "binary_deploy", "failed", errMsg, 40, "官方源不可用")
		globalTaskManager.Finish(taskID, "failed", errMsg)
		return
	}
	tag := strings.TrimSpace(src.ReleaseTag)
	domain := strings.TrimSpace(cred.Domain)
	if !nodeDomainPattern.MatchString(domain) {
		errMsg := "节点未配置域名：证书与中台管理都按域名进行（只有 IP 的节点无法校验身份）。请先为该 VPS 填写域名并解析到节点（Cloudflare 灰云）。"
		globalTaskManager.SetStep(taskID, "binary_deploy", "failed", errMsg, 40, "缺少域名")
		globalTaskManager.Finish(taskID, "failed", errMsg)
		return
	}
	if out, err := runEdgeInstaller(client, src.Repo, tag); err != nil {
		globalTaskManager.AppendLog(taskID, "[安装 错误] "+out)
		globalTaskManager.SetStep(taskID, "binary_deploy", "failed", err.Error(), 40, "安装失败")
		globalTaskManager.Finish(taskID, "failed", err.Error())
		return
	} else {
		globalTaskManager.AppendLog(taskID, "[安装] "+strings.TrimSpace(out))
	}
	globalTaskManager.SetStep(taskID, "binary_deploy", "success", "已安装 "+tag, 65, "节点配置")

	// 步骤 4：经 aero-edge config 写入域名、中台管理密钥（标准输入传递）与签发公钥；配置由 edge 校验并原子写入。
	globalTaskManager.SetStep(taskID, "service_config", "running", "写入节点配置...", 70, "节点配置")
	adminKey := ""
	if svc.eps != nil {
		if ep, ok := svc.eps.Get(vpsID); ok && len(ep.AdminKey) >= 32 {
			adminKey = ep.AdminKey // 升级：沿用中台已登记的密钥
		}
	}
	if adminKey == "" {
		k, err := randomHex(32)
		if err != nil {
			globalTaskManager.Finish(taskID, "failed", err.Error())
			return
		}
		adminKey = k
	}
	// C4：每次安装生成新的 feed_key（中台只存哈希）；未配置 -feed-url 时节点不开启 C4
	feedKey := ""
	if svc.feedURL != "" {
		k, err := randomHex(32)
		if err != nil {
			globalTaskManager.Finish(taskID, "failed", err.Error())
			return
		}
		feedKey = k
	}
	if err := configureEdge(client, domain, adminKey, customPort, svc.issuer, svc.feedURL, feedKey); err != nil {
		errMsg := fmt.Sprintf("写入节点配置失败: %v", err)
		globalTaskManager.SetStep(taskID, "service_config", "failed", errMsg, 65, "配置失败")
		globalTaskManager.Finish(taskID, "failed", errMsg)
		return
	}
	globalTaskManager.AppendLog(taskID, "[配置] 已经 aero-edge config 写入域名、管理密钥与签发公钥（密钥未出现在命令行）。")
	globalTaskManager.SetStep(taskID, "service_config", "success", "配置就绪", 80, "检查与启动")

	port := customPort
	if port <= 0 {
		port = 443
	}
	ep := EndpointInfo{VPSID: vpsID, Name: cred.Name, Host: domain, IP: cred.IP, Port: port, AdminKey: adminKey,
		HasAdmin: true, Installed: true, Version: strings.TrimPrefix(tag, "v"), UpdatedAt: time.Now()}
	if feedKey != "" {
		ep.FeedKeyHash = sha256Hex(feedKey)
	}
	if svc.eps != nil {
		if err := svc.eps.Upsert(ep); err != nil {
			globalTaskManager.AppendLog(taskID, "[资产 警告] 记录节点信息失败: "+err.Error())
		}
	}

	// 步骤 5：节点检查（aero-edge check）全部通过才启动；未通过（通常是证书）则等待运维在节点上执行 aero setup。
	globalTaskManager.SetStep(taskID, "verify_health", "running", "检查节点...", 85, "检查与启动")
	checkOut, started, err := checkAndStartEdge(client)
	globalTaskManager.AppendLog(taskID, "[检查]\n"+strings.TrimSpace(checkOut))
	if err != nil {
		globalTaskManager.SetStep(taskID, "verify_health", "failed", err.Error(), 85, "启动失败")
		globalTaskManager.Finish(taskID, "failed", err.Error())
		return
	}
	if !started {
		msg := "服务端已安装，检查未全部通过，服务未启动。请在节点上执行 aero setup（证书、可选 WARP 等），完成后在中台点击“刷新节点”。"
		globalTaskManager.AppendLog(taskID, "[待配置] "+msg)
		globalTaskManager.SetStep(taskID, "verify_health", "success", "待节点配置", 100, "已安装")
		globalTaskManager.Finish(taskID, "success", "")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if got, err := svc.RefreshEndpoint(ctx, vpsID); err == nil {
		ep = *got
		globalTaskManager.AppendLog(taskID, fmt.Sprintf("[验收] 管理接口可达：v%s，端口 %d。", got.Version, got.Port))
		// 纳管即开启计量（ADR-0022 决定 9）：跨节点用量与单节点硬限的 used_elsewhere 依赖各节点 C6
		if on, err := svc.SetUsageAPI(ctx, vpsID, true); err != nil || !on {
			globalTaskManager.AppendLog(taskID, fmt.Sprintf("[计量 警告] 开启 usage_api 失败（该节点流量暂不计入跨节点合计）: %v", err))
		} else {
			globalTaskManager.AppendLog(taskID, "[计量] 已开启 usage_api。")
		}
	} else {
		globalTaskManager.AppendLog(taskID, "[验收 警告] 服务已启动，但管理接口暂不可达（检查防火墙与 DNS）: "+err.Error())
	}
	svc.markNodeOnline(vpsID, &VPSHost{ID: vpsID, Name: cred.Name, IP: cred.IP, Domain: domain}, ep.Port)

	// 过渡期：用户凭证仍经 /admin/subs 同步；C3 签名 token 上线后删除（ADR-0010/0011）。
	if svc.userStore != nil {
		if err := svc.SyncAllUsersToVPS(vpsID, svc.userStore); err == nil {
			globalTaskManager.AppendLog(taskID, "[凭证同步] 已同步活跃用户凭证至节点。")
		} else {
			globalTaskManager.AppendLog(taskID, "[凭证同步 警告] "+err.Error())
		}
	}
	InvalidateDiagCache(vpsID)
	globalTaskManager.AppendLog(taskID, "===> AERO Edge 部署完成 <===")
	globalTaskManager.SetStep(taskID, "verify_health", "success", "服务运行正常", 100, "安装完成")
	globalTaskManager.Finish(taskID, "success", "")
}

// nodeDomainPattern 限定节点域名（证书与中台管理都按域名；也用于安全地拼入远程命令）。
var nodeDomainPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)+[A-Za-z]{2,63}$`)

// runEdgeInstaller 在节点上下载同一 Release 的 edge-install.sh 与 SHA256SUMS，校验安装脚本后执行。
func runEdgeInstaller(client *ssh.Client, repo, tag string) (string, error) {
	ver := strings.TrimPrefix(tag, "v")
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(ver) || !regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`).MatchString(repo) {
		return "", fmt.Errorf("invalid release %s@%s", repo, tag)
	}
	script := fmt.Sprintf(`set -e
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
B=https://github.com/%s/releases/download/v%s
curl -fsSL --retry 3 -o "$T/edge-install.sh" "$B/edge-install.sh"
curl -fsSL --retry 3 -o "$T/SHA256SUMS" "$B/SHA256SUMS"
( cd "$T" && awk '$2=="edge-install.sh"' SHA256SUMS | sha256sum -c --quiet - )
AERO_VERSION=%s bash "$T/edge-install.sh"
`, repo, ver, ver)
	out, err := runSSH(client, script, 240*time.Second)
	if err != nil {
		return out, fmt.Errorf("edge-install.sh 失败: %w", err)
	}
	return out, nil
}

// configureEdge 经 aero-edge config 设置域名、管理密钥（标准输入）、签发公钥、可选主端口与 C4 拉取地址/密钥。
func configureEdge(client *ssh.Client, domain, adminKey string, customPort int, issuer *TokenIssuer, feedURL, feedKey string) error {
	set := func(key, value string) error {
		_, err := runSSHInput(client, "/usr/local/bin/aero-edge config set "+key+" -", value, 15*time.Second)
		return err
	}
	if err := set("domain", domain); err != nil {
		return err
	}
	if err := set("admin_key", adminKey); err != nil {
		return err
	}
	if customPort > 0 {
		if err := set("listen", strconv.Itoa(customPort)); err != nil {
			return err
		}
	}
	if feedURL != "" && feedKey != "" {
		if err := set("feed_url", feedURL); err != nil {
			return err
		}
		if err := set("feed_key", feedKey); err != nil {
			return err
		}
	}
	if issuer != nil {
		return set("token_issuer", issuer.Kid()+":"+issuer.PublicKeyBase64())
	}
	return nil
}

// checkAndStartEdge 运行 aero-edge check；全部通过才启用并（重新）启动服务。返回检查输出与是否已启动。
func checkAndStartEdge(client *ssh.Client) (string, bool, error) {
	out, err := runSSH(client, "/usr/local/bin/aero-edge check -config /etc/aero/edge.json", 30*time.Second)
	if err != nil {
		if _, isExit := err.(*ssh.ExitError); isExit {
			return out, false, nil // 有 FAIL 项
		}
		return out, false, err
	}
	start := `systemctl enable aero-edge >/dev/null 2>&1; systemctl restart aero-edge
for i in $(seq 1 20); do systemctl is-active --quiet aero-edge && journalctl -u aero-edge --since "-30s" --no-pager | grep -q "Server started" && { echo STARTED; exit 0; }; sleep 1; done
journalctl -u aero-edge -n 20 --no-pager; exit 1`
	sout, err := runSSH(client, start, 40*time.Second)
	if err != nil {
		return out + "\n" + sout, false, fmt.Errorf("服务未能启动")
	}
	return out, true, nil
}

// runSSHInput 执行 cmd，并把 input 写入其标准输入（用于传递密钥，避免出现在命令行）。
func runSSHInput(client *ssh.Client, cmd, input string, timeout time.Duration) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	sess.Stdin = strings.NewReader(input)
	ch := make(chan error, 1)
	var buf bytes.Buffer
	sess.Stdout, sess.Stderr = &buf, &buf
	go func() { ch <- sess.Run(cmd) }()
	select {
	case err := <-ch:
		if err != nil {
			return buf.String(), fmt.Errorf("%s: %w (%s)", cmd, err, strings.TrimSpace(buf.String()))
		}
		return buf.String(), nil
	case <-time.After(timeout):
		_ = sess.Signal(ssh.SIGKILL)
		return buf.String(), fmt.Errorf("ssh command timeout after %v", timeout)
	}
}

func RunUninstallTask(taskID uint64, vpsID uint64, svc *VPSService) {
	globalTaskManager.AppendLog(taskID, "===> 开始 AERO Edge 卸载流水线 <===")

	// 步骤 1：SSH 连接
	globalTaskManager.SetStep(taskID, "ssh_connect", "running", "连接目标主机...", 20, "SSH 连接")
	cred, err := svc.store.GetCredentials(vpsID)
	if err != nil {
		globalTaskManager.Finish(taskID, "failed", err.Error())
		return
	}

	client, err := dialSSH(SSHCredentials{
		Host: cred.IP, Port: cred.SSHPort, User: cred.SSHUsername, Password: cred.SSHPassword,
	}, 15*time.Second)
	if err != nil {
		globalTaskManager.Finish(taskID, "failed", "SSH 连接失败: "+err.Error())
		return
	}
	defer client.Close()
	globalTaskManager.SetStep(taskID, "ssh_connect", "success", "已连通", 30, "停止服务")

	// 步骤 2：停止服务与进程深度清理
	globalTaskManager.SetStep(taskID, "stop_service", "running", "停止并杀死系统服务...", 50, "停止服务")
	globalTaskManager.AppendLog(taskID, "[停止] 正在执行 systemctl stop & disable aero-edge 并终结进程...")
	// 正常停止，让 ExecStopPost（cleanup-host）还原宿主状态；不强杀，不按路径前缀误杀其他进程。
	stopCmd := "systemctl stop aero-edge 2>/dev/null; systemctl disable aero-edge 2>/dev/null; true"
	_, _ = runSSH(client, stopCmd, 15*time.Second)
	globalTaskManager.SetStep(taskID, "stop_service", "success", "服务已停止并终结", 65, "清理文件与网络规则")

	// 步骤 3：清理文件与环境（同时清理 nftables 与 iptables 重定向规则，恢复宿主机初始状态）
	globalTaskManager.SetStep(taskID, "clean_files", "running", "深度清理核心文件、配置与网络规则...", 80, "清理文件与网络规则")
	globalTaskManager.AppendLog(taskID, "[清理] 正在清理 /usr/local/bin/aero-edge、systemd 单元、运行配置及 NAT 重定向规则...")
	// 使用节点自带的卸载脚本（与 aero uninstall 相同；只删除 AERO 自己的单元、程序与数据，不卸载 acme.sh、WARP）。
	cleanCmd := `set +e
if [ -x /usr/local/lib/aero/edge-uninstall.sh ]; then
  bash /usr/local/lib/aero/edge-uninstall.sh --purge
else  # 1.4.0 及更早：没有卸载脚本
  [ -x /usr/local/bin/aero-edge ] && /usr/local/bin/aero-edge cleanup-host -config /etc/aero/edge.json
  rm -rf /usr/local/bin/aero-edge /usr/local/bin/aero /etc/systemd/system/aero-edge.service /etc/systemd/system/aero-edge.service.d /etc/aero /var/lib/aero
  systemctl daemon-reload
fi
`
	if out, err := runSSH(client, cleanCmd, 60*time.Second); err != nil {
		globalTaskManager.AppendLog(taskID, "[清理 警告] "+err.Error()+" "+out)
	} else {
		globalTaskManager.AppendLog(taskID, "[清理] "+strings.TrimSpace(out))
	}
	globalTaskManager.SetStep(taskID, "clean_files", "success", "文件与网络规则清理完毕", 90, "卸载验收")

	// 步骤 4：卸载验收与中台状态联动 (卸载即从中台节点池彻底清理删除)
	if svc.eps != nil {
		if ep, ok := svc.eps.Get(vpsID); ok {
			ep.Installed = false
			ep.FeedKeyHash = "" // 卸载后该节点的 C4 密钥立即失效
			ep.UpdatedAt = time.Now()
			_ = svc.eps.Upsert(ep)
		}
	}
	if svc.nodeSvc != nil {
		_, _ = svc.nodeSvc.DeleteMatching(vpsID, cred.IP)
	}

	InvalidateDiagCache(vpsID)
	globalTaskManager.AppendLog(taskID, "===> AERO Edge 深度卸载完成，中台已同步切换为未安装状态！ <===")
	globalTaskManager.SetStep(taskID, "verify_clean", "success", "卸载完成", 100, "卸载完成")
	globalTaskManager.Finish(taskID, "success", "")
}

// geoAPIBase 是 IP 归属查询接口的前缀（免费 ip-api 只有明文 HTTP；测试里替换成本地服务，避免联网）。
var geoAPIBase = "http://ip-api.com/json/"

// sanitizeGeoText 只保留字母（含中文）、数字、空格与 ._-·()/，截断到 64 个字符。
func sanitizeGeoText(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= 64 {
			break
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' || r == '.' || r == '_' || r == '-' || r == '·' || r == '(' || r == ')' || r == '/' {
			b.WriteRune(r)
			n++
		}
	}
	return strings.TrimSpace(b.String())
}

// egressDegradedNote 返回追加到诊断日志末尾的降级提示；节点没有 egress 字段（旧版本）或出站健康时为空。
func egressDegradedNote(e *edgeEgressState) string {
	if e == nil || e.Healthy {
		return ""
	}
	return fmt.Sprintf(" · ⚠ 出站已降级（默认出站 %q 不通，节点正在用 VPS 自己的 IP 直连）", e.Final)
}
