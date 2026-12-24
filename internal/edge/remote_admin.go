// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// C13 远程管理接口（api/edge-remote.yaml，ADR-0016）：中台管理节点的唯一通道。
// 只认 Authorization: Bearer <admin_key>；接口关闭、未鉴权、密钥错误或未知路径一律返回伪装站。
// 不提供执行命令、读写任意文件或修改宿主配置的能力；修改由 edge 校验后原子写入自身配置。

const (
	remoteAdminRatePerMinute = 120              // 契约：每个密钥 120 次/分钟
	purityForceInterval      = 10 * time.Minute // 契约：refresh 每 10 分钟至多一次
	remoteAdminBodyLimit     = 4 << 10
)

type remoteAdmin struct {
	s          *Server
	key        string
	keyEnabled bool          // remote_admin_v1 开启：接受管理密钥（中台、机器）。关闭时只接受控制台会话 token，控制台前端仍可用
	lim        minuteLimiter // 管理密钥的限流：每个密钥 120 次/分钟
	limSession minuteLimiter // 会话 token 单独限流：浏览器刷新不得挤占中台的额度
	now        func() time.Time

	purityMu   sync.Mutex
	lastForced time.Time

	geoMu         sync.Mutex // 直连名单“立即同步”的最小间隔（node_admin.go）
	lastGeoUpdate time.Time
}

func newRemoteAdmin(s *Server, adminKey string, keyEnabled bool) *remoteAdmin {
	return &remoteAdmin{s: s, key: strings.TrimSpace(adminKey), keyEnabled: keyEnabled,
		lim: minuteLimiter{max: remoteAdminRatePerMinute}, limSession: minuteLimiter{max: remoteAdminRatePerMinute}, now: time.Now}
}

// isSessionToken 判断 Bearer 值是否是控制台会话 token 的形状（v1.<载荷>.<签名>）；管理密钥是随机 hex，不会长这样。
func isSessionToken(tok string) bool {
	return strings.HasPrefix(tok, "v1.") && strings.Count(tok, ".") == 2
}

// authScope 是通过鉴权的凭据类别：管理密钥（中台、机器）或控制台会话 token（浏览器）。
type authScope int

const (
	scopeAdminKey authScope = iota + 1
	scopeSession
)

// authenticate 先认控制台会话 token（形状匹配才尝试，不计封禁），再认管理密钥。
// 持有本节点签名的过期/失效会话 token 的人得到可识别的 401（让前端回到登录页），其余未鉴权一律返回伪装站（返回 ok=false，已写好响应）。
func (a *remoteAdmin) authenticate(w http.ResponseWriter, r *http.Request) (authScope, bool) {
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") && a.s.consoleHandler != nil &&
		isSessionToken(strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))) {
		switch _, st := a.s.consoleHandler.authenticate(w, r); st {
		case sessionValid:
			return scopeSession, true
		case sessionStale:
			w.Header().Set("Cache-Control", "no-store")
			writeProblem(w, http.StatusUnauthorized, "EDGE_SESSION_EXPIRED", "session expired")
			return 0, false
		}
	}
	if a.keyEnabled {
		if a.s.adminAuth(r, a.key) { // 带了错误的 Bearer 时 adminAuth 自己计入封禁表
			return scopeAdminKey, true
		}
	} else if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") && !a.s.isIPBanned(r) {
		// 管理密钥入口关闭时没有 adminAuth 可调用：错误的 Bearer（含伪造的会话 token）仍要计入封禁表，与 /console/api 一致
		if jail := a.s.quicServer.AuthJail(); jail != nil {
			jail.RecordBearer(remoteIP(r), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		}
	}
	a.s.serveCover(w, r)
	return 0, false
}

// serve 处理 /admin/v1/*（调用方保证 a 非 nil）。
func (a *remoteAdmin) serve(w http.ResponseWriter, r *http.Request) {
	scope, ok := a.authenticate(w, r)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	lim := &a.lim
	if scope == scopeSession {
		lim = &a.limSession
	}
	if retry := lim.take(a.now()); retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeProblem(w, http.StatusTooManyRequests, "EDGE_RATE_LIMITED", "rate limited")
		return
	}
	// 会话 token 无权调用：usage-api（会返回中台用的计量只读密钥）与 restart（C13）
	if scope == scopeSession && (r.URL.Path == "/admin/v1/usage-api" || r.URL.Path == "/admin/v1/restart") {
		writeProblem(w, http.StatusForbidden, "EDGE_SESSION_SCOPE", "this endpoint requires the admin key")
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /admin/v1/status":
		writeAPIJSON(w, a.s.remoteStatus())
	case "GET /admin/v1/purity":
		a.purity(w, r)
	case "GET /admin/v1/usage-api":
		writeAPIJSON(w, a.s.usageState())
	case "PUT /admin/v1/usage-api":
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		if !decodeStrict(w, r, &req) || req.Enabled == nil {
			writeProblem(w, http.StatusBadRequest, "EDGE_BAD_REQUEST", "enabled is required")
			return
		}
		st, err := a.s.setUsageAPI(*req.Enabled)
		if err != nil {
			log.Printf("[ADMIN] usage-api: %v", err)
			writeProblem(w, http.StatusInternalServerError, "EDGE_INTERNAL", "internal error")
			return
		}
		writeAPIJSON(w, st)
	case "GET /admin/v1/egress":
		writeAPIJSON(w, a.s.egressView())
	case "PUT /admin/v1/egress":
		var req struct {
			Final *string `json:"final"`
		}
		if !decodeStrict(w, r, &req) || req.Final == nil {
			writeProblem(w, http.StatusBadRequest, "EDGE_BAD_REQUEST", "final is required")
			return
		}
		known, reachable := a.s.egressTargetReachable(*req.Final)
		if !known {
			writeProblem(w, http.StatusBadRequest, "EDGE_BAD_REQUEST", "unknown outbound tag")
			return
		}
		if !reachable {
			writeProblem(w, http.StatusConflict, "EDGE_EGRESS_UNAVAILABLE", "outbound is not reachable")
			return
		}
		if err := a.s.SetEgressFinal(*req.Final); err != nil {
			log.Printf("[ADMIN] egress: %v", err)
			writeProblem(w, http.StatusInternalServerError, "EDGE_INTERNAL", "internal error")
			return
		}
		writeAPIJSON(w, a.s.egressView())
	case "PUT /admin/v1/warp":
		var req struct {
			Enabled *bool `json:"enabled"`
			All     bool  `json:"all"`
		}
		if !decodeStrict(w, r, &req) || req.Enabled == nil {
			writeProblem(w, http.StatusBadRequest, "EDGE_BAD_REQUEST", "enabled is required")
			return
		}
		if *req.Enabled && req.All && !a.s.takeoverReachable() { // 只有接管需要代理在线；enabled 而 all=false（旧“仅 AI”）按关闭处理
			writeProblem(w, http.StatusConflict, "EDGE_WARP_UNAVAILABLE", "no local WARP proxy")
			return
		}
		if err := a.s.SetWarpEgress(*req.Enabled, req.All); err != nil {
			log.Printf("[ADMIN] warp: %v", err)
			writeProblem(w, http.StatusInternalServerError, "EDGE_INTERNAL", "internal error")
			return
		}
		writeAPIJSON(w, a.s.warpState())
	case "POST /admin/v1/cert/reload":
		ci, err := a.s.reloadCert()
		if err != nil {
			log.Printf("[ADMIN] cert reload: %v", err)
			writeProblem(w, http.StatusInternalServerError, "EDGE_INTERNAL", "certificate reload failed")
			return
		}
		writeAPIJSON(w, ci)
	case "POST /admin/v1/restart":
		w.WriteHeader(http.StatusAccepted)
		a.s.requestRestart()
	default:
		if !a.serveNode(w, r) && !a.serveUsers(w, r) {
			a.s.serveCover(w, r)
		}
	}
}

func (a *remoteAdmin) purity(w http.ResponseWriter, r *http.Request) {
	force := false
	if r.URL.Query().Get("refresh") == "true" {
		a.purityMu.Lock()
		if now := a.now(); now.Sub(a.lastForced) >= purityForceInterval {
			force, a.lastForced = true, now
		}
		a.purityMu.Unlock()
	}
	if a.s.purityEngine == nil {
		writeProblem(w, http.StatusInternalServerError, "EDGE_INTERNAL", "purity engine unavailable")
		return
	}
	rep, err := a.s.purityEngine.Probe(r.Context(), force)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "EDGE_INTERNAL", "purity probe failed")
		return
	}
	writeAPIJSON(w, purityState{CheckedAt: rep.LastProbeAt.Unix(), EgressIPCountry: rep.IPCountry, Results: rep})
}

// decodeStrict 读取至多 4 KiB 的 JSON，拒绝未知字段（契约 additionalProperties: false）。
func decodeStrict(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, remoteAdminBodyLimit))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil
}

// ---- 契约结构（api/edge-remote.yaml components.schemas） ----

type remoteStatus struct {
	NodeID      string        `json:"node_id"`
	Version     string        `json:"version"`
	Ready       bool          `json:"ready"`
	UptimeSec   int64         `json:"uptime_sec"`
	ListenPorts []int         `json:"listen_ports"`
	Cert        certInfo      `json:"cert"`
	Sessions    sessionCounts `json:"sessions"`
	UsageAPI    bool          `json:"usage_api"`
	InstanceID  string        `json:"instance_id"`  // C13 1.1.0 追加（ADR-0032）：users.db 的 meta，始终有值
	BindID      string        `json:"bind_id"`      // 'fk-'+SHA-256(feed_key) 前 16 位，即 C4 的 node_id；未配置 feed_key 为空
	IssuerKIDs  []string      `json:"issuer_kids"`  // token_issuers 的键（排序；不含公钥）；没有则 []
	ECHDigest   string        `json:"ech_digest"`   // ECHConfigList 原始字节 SHA-256 前 16 位 hex；ECH 未启用为空
	FeedEnabled bool          `json:"feed_enabled"` // C4（1.0.3 追加）
	FeedLastOK  int64         `json:"feed_last_ok"`
	FeedRev     int64         `json:"feed_rev"`
	Warp        warpState     `json:"warp"`
	Egress      *egressView   `json:"egress,omitempty"` // 2.2.0 追加（ADR-0033）
	Host        hostLoad      `json:"host"`
}

type sessionCounts struct {
	Active  int   `json:"active"`
	Tunnels int64 `json:"tunnels"`
}

type hostLoad struct {
	CPUPercent float64 `json:"cpu_percent"`
	Load1      float64 `json:"load1"`
	Load5      float64 `json:"load5"`        // 1.1.0 追加
	Load15     float64 `json:"load15"`       // 1.1.0 追加
	NetRxBps   float64 `json:"net_rx_bps"`   // 1.1.0 追加：网卡合计下行字节/秒（采集间隔内平均）
	NetTxBps   float64 `json:"net_tx_bps"`   // 1.1.0 追加
	NetRxTotal uint64  `json:"net_rx_total"` // 1.1.0 追加：开机以来累计字节
	NetTxTotal uint64  `json:"net_tx_total"`
	MemTotal   uint64  `json:"mem_total"`
	MemUsed    uint64  `json:"mem_used"`
	DiskTotal  uint64  `json:"disk_total"`
	DiskUsed   uint64  `json:"disk_used"`
}

type certInfo struct {
	Domain   string `json:"domain"`
	Issuer   string `json:"issuer"`
	NotAfter int64  `json:"not_after"`
	DaysLeft int    `json:"days_left"`
}

type purityState struct {
	CheckedAt       int64         `json:"checked_at"`
	EgressIPCountry string        `json:"egress_ip_country"`
	Results         *PurityReport `json:"results"`
}

type usageAPIState struct {
	Enabled     bool   `json:"enabled"`
	NodeID      string `json:"node_id"`
	MeteringKey string `json:"metering_key,omitempty"`
}

type warpState struct {
	Enabled   bool `json:"enabled"`
	All       bool `json:"all"`
	Available bool `json:"available"`
}

// ---- Server 侧操作 ----

func (s *Server) remoteStatus() remoteStatus {
	total, _ := s.quicServer.connTracker.Sessions()
	st := remoteStatus{
		Version:   Version,
		Ready:     s.ready.Load(),
		UptimeSec: int64(time.Since(s.startedAt).Seconds()),
		Cert:      s.certInfo(),
		Sessions:  sessionCounts{Active: total},
		Warp:      s.warpState(),
		Egress:    s.egressViewPtr(),
	}
	if s.connLimit != nil {
		st.Sessions.Tunnels = s.connLimit.Active()
	}
	us := s.usageState()
	st.NodeID, st.UsageAPI = us.NodeID, us.Enabled
	st.InstanceID = s.instanceID
	if s.cfg.FeedKey != "" {
		st.BindID = feedNodeID(s.cfg.FeedKey)
	}
	st.IssuerKIDs = make([]string, 0, len(s.cfg.TokenIssuers))
	for kid := range s.cfg.TokenIssuers {
		st.IssuerKIDs = append(st.IssuerKIDs, kid)
	}
	sort.Strings(st.IssuerKIDs)
	st.ECHDigest = echDigest(s.cfg.echConfigList)
	if s.feed != nil {
		st.FeedEnabled, st.FeedLastOK, st.FeedRev = true, s.accounts.LastOK(), s.accounts.Rev()
	}
	for _, addr := range append([]string{s.Addr()}, s.AltAddrs()...) {
		if _, p, err := net.SplitHostPort(addr); err == nil {
			if n, err := strconv.Atoi(p); err == nil && n > 0 {
				st.ListenPorts = append(st.ListenPorts, n)
			}
		}
	}
	if m := s.metricsCollector.GetMetrics(); m != nil {
		const mib = 1 << 20
		st.Host = hostLoad{CPUPercent: m.CPUUsagePct, Load1: m.LoadAverage[0], Load5: m.LoadAverage[1], Load15: m.LoadAverage[2],
			NetRxBps: m.NetRxRateKBps * 1024, NetTxBps: m.NetTxRateKBps * 1024, NetRxTotal: m.NetRxBytes, NetTxTotal: m.NetTxBytes,
			MemTotal: m.MemoryTotalMB * mib, MemUsed: m.MemoryUsedMB * mib}
	}
	st.Host.DiskTotal, st.Host.DiskUsed, _ = diskBytes(s.dataDir)
	return st
}

// echDigest 返回 ECHConfigList（标准 Base64）原始字节的 SHA-256 前 16 位小写 hex；空或无法解码返回空串（中台只比对，不解析）。
func echDigest(b64 string) string {
	if b64 == "" {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:16]
}

// certInfo 描述当前生效的证书。
func (s *Server) certInfo() certInfo {
	ci := certInfo{Domain: s.cfg.Domain}
	var c *tls.Certificate
	if s.certLoader != nil {
		c = s.certLoader.CurrentCert()
	} else {
		c = s.tlsCert
	}
	if c == nil || len(c.Certificate) == 0 {
		return ci
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return ci
	}
	ci.Issuer = leaf.Issuer.CommonName
	if ci.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
		ci.Issuer = leaf.Issuer.Organization[0]
	}
	ci.NotAfter = leaf.NotAfter.Unix()
	ci.DaysLeft = int(time.Until(leaf.NotAfter).Hours() / 24)
	return ci
}

// reloadCert 重新加载证书；证书来自系统 ACME 默认位置时先重新查找（续期可能换了目录）。
func (s *Server) reloadCert() (certInfo, error) {
	if s.certLoader == nil {
		return certInfo{}, errors.New("no file-backed certificate")
	}
	certFile, keyFile := s.certLoader.Files()
	if s.certDiscovered {
		if c, ok := findSystemCert(systemCertDirs(), normalizeCertDomain(s.cfg.Domain), time.Now()); ok {
			certFile, keyFile = c.CertFile, c.KeyFile
		}
	}
	if err := s.certLoader.Reload(certFile, keyFile); err != nil {
		return certInfo{}, err
	}
	if err := s.ech.reload(time.Now()); err != nil { // 外层名证书（ech_enabled 时）一并重载
		return certInfo{}, fmt.Errorf("reload ECH public certificate: %w", err)
	}
	return s.certInfo(), nil
}

// warpState 是旧 `status.warp` 字段（兼容期保留）：enabled/all 都表示“当前是接管”，available 是本机 40000 端口是否在线。
func (s *Server) warpState() warpState {
	take := s.egressView().takeover()
	return warpState{Enabled: take, All: take, Available: warpLocalProxyAvailable()}
}

func (s *Server) egressViewPtr() *egressView {
	if s.dialGuard == nil {
		return nil
	}
	st := s.egressView()
	return &st
}

func (s *Server) usageState() usageAPIState {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	st := usageAPIState{Enabled: s.usageMeter != nil && s.cfg.UsageAPI, NodeID: s.cfg.NodeID}
	if st.Enabled {
		st.MeteringKey = s.cfg.MeteringKey
	}
	return st
}

// setUsageAPI 运行时开关 C6 计量：开启时生成缺失的密钥与节点标识、在节点库上开始计量；
// 关闭时停止计量并做最后一次落盘。先持久化配置，持久化失败则不改变运行状态。
func (s *Server) setUsageAPI(enabled bool) (usageAPIState, error) {
	s.cfgMu.Lock()
	if enabled == (s.usageMeter != nil && s.cfg.UsageAPI) {
		s.cfgMu.Unlock()
		return s.usageState(), nil
	}
	cfg := s.cfg
	cfg.UsageAPI = enabled
	var meter *UsageMeter
	if enabled {
		if err := ensureUsageIdentity(&cfg); err != nil {
			s.cfgMu.Unlock()
			return usageAPIState{}, err
		}
	}
	if enabled && s.usageMeter == nil {
		if s.nodeDB == nil {
			s.cfgMu.Unlock()
			return usageAPIState{}, errors.New("node db closed")
		}
		meter = OpenUsageMeterOn(s.nodeDB)
	}
	updates := map[string]any{"usage_api": cfg.UsageAPI}
	if cfg.MeteringKey != "" {
		updates["metering_key"] = cfg.MeteringKey
	}
	if cfg.NodeID != "" {
		updates["node_id"] = cfg.NodeID
	}
	if err := persistServerConfig(cfg.ConfigPath, updates); err != nil {
		if meter != nil {
			_ = meter.Close()
		}
		s.cfgMu.Unlock()
		return usageAPIState{}, fmt.Errorf("persist usage_api: %w", err)
	}
	s.cfg.UsageAPI, s.cfg.MeteringKey, s.cfg.NodeID = cfg.UsageAPI, cfg.MeteringKey, cfg.NodeID
	switch {
	case enabled && meter != nil:
		s.startUsageLocked(meter)
	case enabled: // 计量已因 C4 在运行：只暴露 C6 接口
		s.exposeUsageAPILocked()
	case s.meterRequiredLocked(): // C4 或本地流量上限仍需本地计数：只摘除 C6 接口，继续计量
		s.usageAPI.Store(nil)
	default:
		s.stopUsageLocked()
	}
	s.cfgMu.Unlock()
	log.Printf("[USAGE] C6 metering %s via remote admin", map[bool]string{true: "enabled", false: "disabled"}[enabled])
	return s.usageState(), nil
}

// startUsageLocked 启用计量与 C6 接口并启动落盘协程（调用方持有 cfgMu）。
func (s *Server) startUsageLocked(m *UsageMeter) {
	s.usageMeter = m
	s.quicServer.SetUsageMeter(m)
	if s.cfg.UsageAPI {
		s.exposeUsageAPILocked()
	}
	stop, done := make(chan struct{}), make(chan struct{})
	s.usageStop, s.usageDone = stop, done
	go func() {
		defer close(done)
		m.Run(stop)
	}()
}

// exposeUsageAPILocked 暴露 C6 接口（调用方持有 cfgMu，计量已在运行）。
func (s *Server) exposeUsageAPILocked() {
	u := newUsageAPI(s.usageMeter, s.cfg.MeteringKey, s.cfg.NodeID, s.nodeStatus)
	u.isBanned = s.isIPBanned
	s.usageAPI.Store(u)
}

// stopUsageLocked 停止计量：先摘除接口与数据路径钩子，再等落盘协程退出并做最后一次落盘（共享的节点库不由计量器关闭；调用方持有 cfgMu）。
func (s *Server) stopUsageLocked() {
	if s.usageMeter == nil {
		return
	}
	s.usageAPI.Store(nil)
	s.quicServer.SetUsageMeter(nil)
	if s.usageStop != nil {
		close(s.usageStop)
		<-s.usageDone
		s.usageStop, s.usageDone = nil, nil
	}
	if err := s.usageMeter.Close(); err != nil {
		log.Printf("[USAGE] [ERROR] final flush: %v", err)
	}
	s.usageMeter = nil
}

// requestRestart 请求优雅重启：Run 排空后返回，进程退出，由服务单元 Restart=always 拉起。
func (s *Server) requestRestart() {
	s.restartOnce.Do(func() { close(s.restartCh) })
}
