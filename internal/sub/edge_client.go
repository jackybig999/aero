// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 中台调用 edge 接口的唯一出口（组件只通过接口连接）。
// 节点使用真实域名 + Let's Encrypt 证书：一律按域名严格校验证书，密钥只放 Authorization 头，
// 不放 URL（会进入日志）。域名解析失败时可按 IP 直连，但 SNI 与证书校验仍用域名；没有域名的节点
// 无法校验身份，不发送密钥。

// edgeTLSConfig 可由测试替换（信任测试证书）；生产使用系统根证书。
var edgeTLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}

// edgeDial 可由测试替换（避免真实 DNS）。
var edgeDial = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr)
}

var errEdgeNoDomain = errors.New("node has no domain; refusing to send credentials to an unverifiable peer")

// edgeDo 以 key 调用 edge 的 path，依次尝试域名与 IP；返回第一个建立连接的响应（调用方关闭 Body）。
func edgeDo(ctx context.Context, host, ip string, port int, method, path, key string, body []byte, timeout time.Duration) (*http.Response, error) {
	if host == "" || net.ParseIP(host) != nil {
		return nil, errEdgeNoDomain
	}
	if port <= 0 {
		port = 443
	}
	tlsCfg := edgeTLSConfig.Clone()
	tlsCfg.ServerName = host
	dial := edgeDial // net/http 的拨号协程可能活得比本次调用久，不让它事后再读包变量
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dial(ctx, network, addr, timeout)
			},
			TLSClientConfig:     tlsCfg,
			TLSHandshakeTimeout: timeout,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	targets := []string{host}
	if ip != "" && ip != host {
		targets = append(targets, ip)
	}
	var lastErr error
	for _, tgt := range targets {
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, "https://"+net.JoinHostPort(tgt, strconv.Itoa(port))+path, rd)
		if err != nil {
			return nil, err
		}
		req.Host = host
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("User-Agent", "AERO-Sub/1.0")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err == nil {
			return resp, nil
		}
		lastErr = fmt.Errorf("%s: %w", tgt, err)
	}
	return nil, lastErr
}

// ---- C13 远程管理接口（api/edge-remote.yaml）----

// errEdgeUnreachable：没拿到任何 HTTP 响应（连接被拒、超时、TLS 失败等）。
var errEdgeUnreachable = errors.New("节点不可达")

// errEdgeAPIUnavailable：节点返回伪装站（未开启 remote_admin_v1 或管理密钥不匹配）。
var errEdgeAPIUnavailable = errors.New("节点管理接口不可用：未开启 remote_admin_v1 或管理密钥不匹配")

// ---- 管理密钥失效熔断 ----
//
// 节点对“带了 Bearer 却错误”的来源计入 AuthFailureJail：1 分钟 5 次即封该 IP 15 分钟，且这张表与数据面共用。
// 中台保存的管理密钥一旦过期或写错，探测、计量、同步用户等多条路径都会反复带着错误密钥请求，
// 很快把中台出口 IP 封掉（连带中台自己也被挡在节点之外，修好密钥后仍要等封禁到期）。
// 判定“密钥被拒”的依据（见 edgeRejectedKey）：401/403，或在 status/subs 这两个必然存在的路径上收到伪装站。
// 连续 edgeAuthMaxFails 次后暂停该节点 edgeAuthPause，期间不再发送密钥；成功一次或管理密钥被更换即恢复。
// 并发约束：在途请求也计入额度（fails+inflight 不得达到上限），暂停到期后只放行一个探测请求。

const (
	edgeAuthMaxFails = 3
	edgeAuthPause    = 10 * time.Minute
	edgeAuthMaxKeys  = 1024 // 条目数硬顶：只会因密钥反复更换而增长，满了清空重来
)

var errEdgeAuthSuspended = errors.New("节点管理密钥疑似失效（也可能是节点关闭了 remote_admin_v1）：已暂停调用以免被节点封禁中台 IP；请核对管理密钥或开启开关")

// errEdgeAuthBusy：同一节点同一密钥的在途请求已达上限（密钥尚未被证明有效时，并发太多会把错误密钥瞬间打满节点的封禁阈值）。
var errEdgeAuthBusy = errors.New("该节点的管理请求过多，请稍后重试")

type edgeAuthState struct {
	fails    int
	inflight int
	until    time.Time
}

var edgeAuthBreaker = struct {
	mu  sync.Mutex
	m   map[string]*edgeAuthState
	now func() time.Time
}{m: map[string]*edgeAuthState{}, now: time.Now}

// edgeAuthKey 以“节点 + 端口 + 密钥摘要”为键：换了密钥就是新键，旧的失败记录自然失效；不保存密钥本身。
// 端口参与键，RefreshEndpoint 试候选端口时别的服务返回的网页不会连累登记端口。
func edgeAuthKey(vpsID uint64, port int, key string) string {
	if port <= 0 {
		port = 443 // 与 edgeDo 一致
	}
	sum := sha256.Sum256([]byte(key))
	return strconv.FormatUint(vpsID, 10) + ":" + strconv.Itoa(port) + "/" + hex.EncodeToString(sum[:6])
}

type edgeAuthOutcome int

const (
	edgeAuthNeutral       edgeAuthOutcome = iota // 网络错误、无法判断（对密钥好坏不作结论）
	edgeAuthAccepted                             // 节点接受了密钥
	edgeAuthRejected                             // 节点拒绝了密钥
	edgeAuthRejectedTwice                        // 节点拒绝了密钥，且预检 status 也被拒（节点侧共计 2 次失败）
)

// edgeAuthAcquire 在一次加锁内完成“检查 + 占用名额”；放行时调用方必须随后调用 edgeAuthRelease。
func edgeAuthAcquire(vpsID uint64, port int, key string) error {
	b := &edgeAuthBreaker
	k := edgeAuthKey(vpsID, port, key)
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.m[k]
	if st == nil {
		if len(b.m) >= edgeAuthMaxKeys {
			b.m = map[string]*edgeAuthState{}
		}
		st = &edgeAuthState{}
		b.m[k] = st
	}
	if st.fails > 0 {
		busy := false
		switch {
		case b.now().Before(st.until):
			return fmt.Errorf("%w（%s 后重试）", errEdgeAuthSuspended, st.until.Format("15:04"))
		case st.fails >= edgeAuthMaxFails:
			busy = st.inflight > 0 // 暂停已到期：只放行一个探测
		default:
			busy = st.fails+st.inflight >= edgeAuthMaxFails
		}
		if busy {
			return fmt.Errorf("%w（正在核对密钥，请稍后重试）", errEdgeAuthSuspended)
		}
	} else if st.inflight >= edgeAuthMaxFails {
		return errEdgeAuthBusy // 尚无失败记录时同样限制在途数：密钥若已失效，并发请求不能一次越过节点的 5 次阈值
	}
	st.inflight++
	return nil
}

// edgeAuthRelease 归还名额并登记结果。
func edgeAuthRelease(vpsID uint64, port int, key string, out edgeAuthOutcome) {
	b := &edgeAuthBreaker
	k := edgeAuthKey(vpsID, port, key)
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.m[k]
	if st == nil { // 条目已因硬顶被清空（只有密钥反复更换才会发生；之后同键重建时旧请求的归还可能少计一个在途名额，可接受）
		return
	}
	if st.inflight > 0 {
		st.inflight--
	}
	switch out {
	case edgeAuthAccepted:
		st.fails, st.until = 0, time.Time{}
	case edgeAuthRejected, edgeAuthRejectedTwice:
		st.fails++
		if out == edgeAuthRejectedTwice {
			st.fails++ // 节点侧的封禁计数多了一次（预检请求）
		}
		if st.fails >= edgeAuthMaxFails {
			st.until = b.now().Add(edgeAuthPause)
		}
	}
	if st.fails == 0 && st.inflight == 0 {
		delete(b.m, k)
	}
}

// edgeRejectedKey 判断响应是否表示节点拒绝了管理密钥：401/403；或在 status/subs 路径上收到伪装站。
// 其他 /admin/v1/* 路径收到伪装站有两种可能：密钥错误（节点对所有 /admin/v1/* 都先鉴权，错误密钥计入封禁），
// 或密钥正确但旧版节点没有这个接口。单看响应分不出来，调用方要用 status 预检再判定（见 edgeAPI）。
func edgeRejectedKey(resp *http.Response, path string) bool {
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return true
	}
	return strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") &&
		(path == "/admin/v1/status" || path == "/admin/subs")
}

// edgeAuthClassify 把响应归为接受/拒绝/无法判断。
func edgeAuthClassify(resp *http.Response, path string) edgeAuthOutcome {
	switch {
	case edgeRejectedKey(resp, path):
		return edgeAuthRejected
	case resp.StatusCode >= 200 && resp.StatusCode <= 299 && !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html"):
		return edgeAuthAccepted
	}
	return edgeAuthNeutral
}

type edgeRemoteStatus struct {
	NodeID      string       `json:"node_id"`
	Version     string       `json:"version"`
	Ready       bool         `json:"ready"`
	UptimeSec   int64        `json:"uptime_sec"`
	ListenPorts []int        `json:"listen_ports"`
	Cert        edgeCertInfo `json:"cert"`
	Sessions    struct {
		Active  int   `json:"active"`
		Tunnels int64 `json:"tunnels"`
	} `json:"sessions"`
	UsageAPI bool `json:"usage_api"`
	// C4 拉取情况：最后一次校验通过的时刻（节点时钟，Unix 秒），安装验收用
	FeedEnabled bool             `json:"feed_enabled"`
	FeedLastOK  int64            `json:"feed_last_ok"`
	Warp        edgeWarpState    `json:"warp"`
	Egress      *edgeEgressState `json:"egress,omitempty"` // 2.2.0 起的节点才有（ADR-0033）；旧节点为 nil
	Host        struct {
		CPUPercent float64 `json:"cpu_percent"`
		Load1      float64 `json:"load1"`
		MemTotal   uint64  `json:"mem_total"`
		MemUsed    uint64  `json:"mem_used"`
		DiskTotal  uint64  `json:"disk_total"`
		DiskUsed   uint64  `json:"disk_used"`
	} `json:"host"`
}

type edgeCertInfo struct {
	Domain   string `json:"domain"`
	Issuer   string `json:"issuer"`
	NotAfter int64  `json:"not_after"`
	DaysLeft int    `json:"days_left"`
}

type edgeWarpState struct {
	Enabled   bool `json:"enabled"`
	All       bool `json:"all"`
	Available bool `json:"available"`
}

// edgeEgressState 是节点 C13 `status.egress` 的只读副本（中台只读显示，不做 SSH 探测）。不含凭据与目标地址。
type edgeEgressState struct {
	Final         string `json:"final"`
	Active        string `json:"active"`
	Healthy       bool   `json:"healthy"`
	DegradedSince int64  `json:"degraded_since"`
	LastError     string `json:"last_error"`
	Source        string `json:"source"`
	ConfigError   string `json:"config_error"`
}

type edgeUsageState struct {
	Enabled     bool   `json:"enabled"`
	NodeID      string `json:"node_id"`
	MeteringKey string `json:"metering_key"`
}

// edgeAuthPreflight 对节点发一次 GET /admin/v1/status 判断密钥是否有效：JSON 2xx → 有效（中性：接口缺失属旧版节点）；
// 伪装站/401/403 → 密钥被拒（节点侧已计 2 次失败）；网络错误 → 无法判断。
func edgeAuthPreflight(ctx context.Context, ep EndpointInfo) edgeAuthOutcome {
	resp, err := edgeDo(ctx, ep.Host, ep.IP, ep.Port, http.MethodGet, "/admin/v1/status", ep.AdminKey, nil, 5*time.Second)
	if err != nil {
		return edgeAuthNeutral
	}
	defer resp.Body.Close()
	switch edgeAuthClassify(resp, "/admin/v1/status") {
	case edgeAuthRejected:
		return edgeAuthRejectedTwice
	case edgeAuthAccepted:
		return edgeAuthNeutral
	}
	return edgeAuthNeutral
}

// edgeAPI 以节点管理密钥调用 C13：in 非 nil 时作为 JSON 请求体，out 非 nil 时解码 JSON 响应。
func edgeAPI(ctx context.Context, ep EndpointInfo, method, path string, in, out any) error {
	if ep.AdminKey == "" {
		return errors.New("节点没有登记管理密钥")
	}
	var body []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = b
	}
	if err := edgeAuthAcquire(ep.VPSID, ep.Port, ep.AdminKey); err != nil {
		return err
	}
	resp, err := edgeDo(ctx, ep.Host, ep.IP, ep.Port, method, path, ep.AdminKey, body, 8*time.Second)
	if err != nil {
		edgeAuthRelease(ep.VPSID, ep.Port, ep.AdminKey, edgeAuthNeutral)
		return fmt.Errorf("%w: %w", errEdgeUnreachable, err)
	}
	defer resp.Body.Close()
	outcome := edgeAuthClassify(resp, path)
	if outcome == edgeAuthNeutral && path != "/admin/v1/status" && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		// 伪装站：密钥错误还是旧版节点没有该接口？用 status 预检区分，避免错误密钥在非 status 路径上不被熔断计数。
		outcome = edgeAuthPreflight(ctx, ep)
	}
	edgeAuthRelease(ep.VPSID, ep.Port, ep.AdminKey, outcome)
	ct := resp.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "text/html") {
		return errEdgeAPIUnavailable
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var p struct {
			Code  string `json:"code"`
			Title string `json:"title"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&p)
		return fmt.Errorf("%s %s: http %d %s %s", method, path, resp.StatusCode, p.Code, p.Title)
	}
	if out == nil {
		return nil
	}
	if !strings.HasPrefix(ct, "application/json") {
		return fmt.Errorf("%s %s: unexpected content type %q", method, path, ct)
	}
	limit := int64(1 << 20)
	if path == "/admin/subs" { // 全量用户记录（清理推送副本用），比状态类响应大得多
		limit = 32 << 20
	}
	return json.NewDecoder(io.LimitReader(resp.Body, limit)).Decode(out)
}

// endpointFor 返回已安装节点的登记信息。
func (s *VPSService) endpointFor(vpsID uint64) (EndpointInfo, error) {
	if s.eps == nil {
		return EndpointInfo{}, errors.New("no endpoint store")
	}
	ep, ok := s.eps.Get(vpsID)
	if !ok || !ep.Installed {
		return EndpointInfo{}, fmt.Errorf("vps %d 未安装 edge", vpsID)
	}
	return ep, nil
}

// edgeCandidatePorts 与 edge 的 StandardCandidatePorts 顺序一致（C12，ADR-0005 端口轮试）。
var edgeCandidatePorts = []int{443, 2083, 2087, 8443, 2053, 2096, 10443, 24443, 34443, 44443}

// isEdgeTablePort 报告 p 能否作节点主端口：443 或固定端口表内（ADR-0034）。
func isEdgeTablePort(p int) bool { return slices.Contains(edgeCandidatePorts, p) }

// portsFrom 返回以 first 开头、其后为其余候选端口的列表。
func portsFrom(first int) []int {
	out := make([]int, 0, len(edgeCandidatePorts)+1)
	if first > 0 {
		out = append(out, first)
	}
	for _, p := range edgeCandidatePorts {
		if p != first {
			out = append(out, p)
		}
	}
	return out
}

// preferEdgeErr 在轮试端口时挑选要报告的错误：节点给出的应答（密钥被拒、伪装站、HTTP 错误码、熔断暂停等）
// 比“连不上”更有诊断价值，先出现的应答类错误不被后续端口的连接失败覆盖。
func preferEdgeErr(prev, next error) error {
	if prev != nil && !errors.Is(prev, errEdgeUnreachable) {
		return prev // 已有应答类错误：保留最先（登记端口）的那个
	}
	return next
}

// RefreshEndpoint 经 C13 刷新节点登记（端口、版本、计量密钥）：依次尝试登记端口与候选端口
// （edge 遇端口被占用时会改用候选端口）。不登录节点、不读取节点文件；需要中台安装时登记的管理密钥。
func (s *VPSService) RefreshEndpoint(ctx context.Context, vpsID uint64) (*EndpointInfo, error) {
	if s.eps == nil {
		return nil, errors.New("no endpoint store")
	}
	ep, ok := s.eps.Get(vpsID)
	if !ok || ep.AdminKey == "" {
		return nil, fmt.Errorf("vps %d 没有中台登记的管理密钥：请经中台安装 edge", vpsID)
	}
	var lastErr error
	for _, p := range portsFrom(ep.Port) {
		try := ep
		try.Port = p
		var st edgeRemoteStatus
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := edgeAPI(attempt, try, http.MethodGet, "/admin/v1/status", nil, &st)
		cancel()
		if err != nil {
			lastErr = preferEdgeErr(lastErr, err)
			continue
		}
		ep.Port, ep.Version, ep.Installed = p, st.Version, true
		if len(st.ListenPorts) > 0 {
			ep.Port = st.ListenPorts[0]
		}
		if !isEdgeTablePort(ep.Port) {
			log.Printf("[EDGE] vps %d: main port %d is outside the port table; clients cannot find this node on it", vpsID, ep.Port)
		}
		ep.MeteringKey = ""
		if st.UsageAPI {
			var us edgeUsageState
			if err := edgeAPI(ctx, ep, http.MethodGet, "/admin/v1/usage-api", nil, &us); err == nil && us.Enabled {
				ep.MeteringKey = us.MeteringKey
			}
		}
		// 只写刷新得到的字段：查询期间别处可能改过登记（安装任务换了 C4 密钥哈希）
		got, ok, err := s.eps.Modify(vpsID, func(cur *EndpointInfo) {
			cur.Port, cur.Version, cur.Installed, cur.MeteringKey = ep.Port, ep.Version, ep.Installed, ep.MeteringKey
		})
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("vps %d 的登记已删除", vpsID)
		}
		return &got, nil
	}
	return nil, fmt.Errorf("vps %d 管理接口不可达: %w", vpsID, lastErr)
}

// SetUsageAPI 开关节点 C6 计量（C13 PUT /admin/v1/usage-api），并登记返回的计量只读密钥。
func (s *VPSService) SetUsageAPI(ctx context.Context, vpsID uint64, enabled bool) (bool, error) {
	ep, err := s.endpointFor(vpsID)
	if err != nil {
		return false, err
	}
	var us edgeUsageState
	if err := s.eps.call(ctx, &ep, http.MethodPut, "/admin/v1/usage-api", map[string]bool{"enabled": enabled}, &us); err != nil {
		return false, err
	}
	return us.Enabled, s.eps.SetMeteringKey(vpsID, us.MeteringKey)
}

// SetWarp 切换节点出站模式（C13 PUT /admin/v1/warp，2.2.0 起是兼容别名）：off 关闭（VPS 的 IP 直连），all 接管（全部流量经 WARP）。
// 旧的 ai 档已取消（ADR-0033），由调用方拒绝。
func (s *VPSService) SetWarp(ctx context.Context, vpsID uint64, mode string) (edgeWarpState, error) {
	ep, err := s.endpointFor(vpsID)
	if err != nil {
		return edgeWarpState{}, err
	}
	var st edgeWarpState
	err = s.eps.call(ctx, &ep, http.MethodPut, "/admin/v1/warp", map[string]bool{"enabled": mode != "off", "all": mode == "all"}, &st)
	if err == nil {
		InvalidateDiagCache(vpsID)
	}
	return st, err
}
