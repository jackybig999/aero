// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2025 Aero AI System

package edge

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"math/big"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/console.html
var consoleHTML []byte

//go:embed web/console.css
var consoleCSS []byte

//go:embed web/aero-ui.css
var consoleAeroUICSS []byte

//go:embed web/console.js
var consoleJS []byte

var validUsernameRegex = regexp.MustCompile(`^[a-zA-Z0-9_@.-]{2,64}$`)
var validCodeRegex = regexp.MustCompile(`^[a-z0-9]{6}$`)

// validSubSlugRegex 约束订阅 slug（用户名最长 64 + 6 位随机码）；不允许引号、反斜杠、尖括号与空白。
var validSubSlugRegex = regexp.MustCompile(`^[a-zA-Z0-9_@.-]{2,72}$`)

func validSubSlug(s string) bool { return validSubSlugRegex.MatchString(s) }

// ConsoleHandler provides the embedded Web Console routes, authentication, and REST APIs.
type ConsoleHandler struct {
	adminKey         string
	server           *Server
	dialGuard        *DialGuard
	tokenStore       *TokenStore
	subStore         *SubStore
	metricsCollector *MetricsCollector
	purityEngine     *PurityEngine
	coverRenderer    func(http.ResponseWriter, *http.Request)
	sessions         *ConsoleSessions
	accounts         AdminAccountStore
	loginLimiter     *loginRateLimiter
	verifySem        chan struct{}
	warnNotInitOnce  sync.Once
}

// NewConsoleHandler instantiates the Web Console handler.
func NewConsoleHandler(
	adminKey string,
	server *Server,
	dialGuard *DialGuard,
	tokenStore *TokenStore,
	subStore *SubStore,
	metricsCollector *MetricsCollector,
	purityEngine *PurityEngine,
	coverRenderer func(http.ResponseWriter, *http.Request),
) *ConsoleHandler {
	return &ConsoleHandler{
		adminKey:         strings.TrimSpace(adminKey),
		server:           server,
		dialGuard:        dialGuard,
		tokenStore:       tokenStore,
		subStore:         subStore,
		metricsCollector: metricsCollector,
		purityEngine:     purityEngine,
		coverRenderer:    coverRenderer,
		loginLimiter:     newLoginRateLimiter(),
		verifySem:        make(chan struct{}, 2),
	}
}

// SetSessions 注入管理员账号库与会话签发验证器。
func (h *ConsoleHandler) SetSessions(sessions *ConsoleSessions, accounts AdminAccountStore) {
	h.sessions = sessions
	h.accounts = accounts
}

func (h *ConsoleHandler) effectiveAdminKey() string {
	if h.server != nil {
		return strings.TrimSpace(h.server.cfg.AdminKey)
	}
	return h.adminKey
}

func (h *ConsoleHandler) recordAuthFailure(r *http.Request) {
	if h.server != nil && h.server.quicServer != nil {
		if jail := h.server.quicServer.AuthJail(); jail != nil {
			jail.RecordFailure(remoteIP(r))
		}
	}
}

// authenticate 校验控制台会话 Bearer token（不接受 admin_key）；续期时下发 X-Aero-Session 头。
// 返回 sessionStale 表示 token 是本节点签发的但已过期/失效（见 ConsoleSessions.check）。
func (h *ConsoleHandler) authenticate(w http.ResponseWriter, r *http.Request) (AdminAccount, sessionState) {
	if h.sessions == nil || (h.server != nil && h.server.isIPBanned(r)) {
		return AdminAccount{}, sessionInvalid
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return AdminAccount{}, sessionInvalid
	}
	tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	if tok == "" {
		return AdminAccount{}, sessionInvalid
	}
	acct, renewed, st := h.sessions.check(tok)
	if st == sessionValid && renewed != "" {
		w.Header().Set("X-Aero-Session", renewed)
	}
	return acct, st
}

// consoleShellSegment 由管理密钥派生控制台外壳的隐藏路径段：hex(SHA-256("aero-console:"+key)) 前 16 位。
func consoleShellSegment(adminKey string) string {
	sum := sha256.Sum256([]byte("aero-console:" + strings.TrimSpace(adminKey)))
	return hex.EncodeToString(sum[:])[:16]
}

// ConsoleShellPath 返回控制台外壳路径 /console/<h>/（不含密钥）。
func ConsoleShellPath(adminKey string) string {
	return "/console/" + consoleShellSegment(adminKey) + "/"
}

// ConsoleURL 返回控制台隐藏路径网址 https://<domain>[:port]/console/<h>/（端口 443 省略，不含任何密钥或密码）。
func ConsoleURL(domain string, port int, adminKey string) string {
	host := domain
	if port > 0 && port != 443 {
		host = fmt.Sprintf("%s:%d", domain, port)
	}
	return "https://" + host + ConsoleShellPath(adminKey)
}

func (h *ConsoleHandler) matchShellSegment(r *http.Request) (string, bool) {
	key := h.effectiveAdminKey()
	if len(key) < minAdminKeyLen || !strings.HasPrefix(r.URL.Path, "/console/") {
		return "", false
	}
	if h.server != nil && h.server.isIPBanned(r) {
		return "", false
	}
	seg, file, hasSlash := strings.Cut(strings.TrimPrefix(r.URL.Path, "/console/"), "/")
	if !hasSlash || subtle.ConstantTimeCompare([]byte(seg), []byte(consoleShellSegment(key))) != 1 {
		return "", false
	}
	return file, true
}

// serveShell 在隐藏路径 /console/<h>/ 提供控制台外壳（HTML/CSS/JS，不含任何数据）。
func (h *ConsoleHandler) serveShell(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	file, ok := h.matchShellSegment(r)
	if !ok {
		return false
	}
	switch file {
	case "":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		_, _ = w.Write(consoleHTML)
	case "aero-ui.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(consoleAeroUICSS)
	case "console.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(consoleCSS)
	case "console.js":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(consoleJS)
	default:
		return false
	}
	return true
}

// serveLogin 处理隐藏路径下的 POST /console/<h>/login（用户名+密码换取会话 token）。
func (h *ConsoleHandler) serveLogin(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	file, ok := h.matchShellSegment(r)
	if !ok || file != "login" {
		return false
	}
	if h.loginLimiter != nil {
		if allowed, retry := h.loginLimiter.allow(ipBucketKey(remoteIP(r)), time.Now()); !allowed {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"ok":false,"error":"too many login attempts"}`))
			return true
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid request"}`))
		return true
	}
	select {
	case h.verifySem <- struct{}{}:
		defer func() { <-h.verifySem }()
	default:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"ok":false,"error":"login busy, retry later"}`))
		return true
	}
	writeInvalid := func() {
		h.recordAuthFailure(r)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid credentials"}`))
	}
	// 存储/密钥自身故障（账号文件损坏、会话签名器不可用）不是凭据错误：返回 500 并记日志，
	// 不计入共用封禁表，免得管理员被自己的坏文件锁在外面。
	unavailable := func(why string, err error) {
		log.Printf("[CONSOLE] [ERROR] login unavailable: %s: %v", why, err)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"ok":false,"error":"login unavailable"}`))
	}
	if h.accounts == nil || h.sessions == nil {
		unavailable("session store not initialized", errors.New("accounts or sessions nil"))
		return true
	}
	if _, lerr := h.accounts.Load(); errors.Is(lerr, ErrAdminAccountNotFound) {
		h.warnNotInitOnce.Do(func() {
			log.Printf("[CONSOLE] admin account not initialized: run `aero admin init`")
		})
	}
	verified, epoch, verr := h.accounts.Verify(req.Username, req.Password)
	if verr != nil {
		unavailable("verify", verr)
		return true
	}
	if !verified {
		writeInvalid()
		return true
	}
	acct, err := h.accounts.Load()
	if err != nil {
		unavailable("load account", err)
		return true
	}
	// Verify 与 Load 之间若改过密码，epoch 会不同：旧密码不能换到新 epoch 的会话。
	if acct.Epoch != epoch || subtle.ConstantTimeCompare([]byte(acct.Username), []byte(req.Username)) != 1 {
		writeInvalid()
		return true
	}
	tok, exp, err := h.sessions.Issue(acct)
	if err != nil {
		log.Printf("[CONSOLE] [ERROR] login: issue session: %v", err)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"ok":false,"error":"session issue failed"}`))
		return true
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{"ok": true, "token": tok, "expires_at": exp.Unix()})
	return true
}

// TryServe processes /console requests. Returns false if path does not match /console.
func (h *ConsoleHandler) TryServe(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	if p != "/console" && !strings.HasPrefix(p, "/console/") {
		return false
	}
	if h.server != nil && len(h.effectiveAdminKey()) < minAdminKeyLen {
		if h.coverRenderer != nil {
			h.coverRenderer(w, r)
		} else {
			w.WriteHeader(http.StatusForbidden)
		}
		return true
	}

	acct, st := h.authenticate(w, r)
	if st != sessionValid {
		// 与旧管理面一致（BASELINE #9）：未鉴权一律返回伪装站，不暴露 /console/api 的存在；
		// 带了 Bearer 却校验失败的计入封禁表（伪造或无效 token；封禁中的 IP 不再计数）。
		// 会话签名器未初始化（console_session.key 损坏等自身故障）时无从判断 token 真伪，不计封禁。
		if st == sessionInvalid && h.sessions != nil && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") && (h.server == nil || !h.server.isIPBanned(r)) {
			h.recordAuthFailure(r)
		}
		// 唯一例外：持有本节点签名的过期/失效 token（曾经登录过，改了密码或超过有效期），
		// 对 /console/api/* 返回 401 JSON，让前端回到登录页；伪造者拿不到这个响应。
		if st == sessionStale && strings.HasPrefix(p, "/console/api/") {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ok":false,"error":"session expired"}`))
			return true
		}
		if h.coverRenderer != nil {
			h.coverRenderer(w, r)
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("forbidden"))
		}
		return true
	}

	switch {
	case p == "/console/api/account" && r.Method == http.MethodGet:
		writeJSON(w, map[string]any{"ok": true, "username": acct.Username})
		return true

	case p == "/console/api/account/password" && r.Method == http.MethodPost:
		h.handleAPIChangePassword(w, r, acct)
		return true

	case p == "/console/api/status" && r.Method == http.MethodGet:
		h.handleAPIStatus(w, r)
		return true

	case p == "/console/api/purity" && r.Method == http.MethodGet:
		h.handleAPIPurity(w, r)
		return true

	case p == "/console/api/warp/install" || p == "/console/api/warp/uninstall" || p == "/console/api/warp/logs":
		// WARP 是插件（ADR-0012 第 6 条）：edge 不安装、不卸载，只读取状态并按开关使用。
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte(`{"ok":false,"error":"edge 不再安装或卸载 WARP：请按 Cloudflare 官方文档安装官方客户端（proxy 模式，端口 40000），此处只读取状态并用开关控制。"}`))
		return true

	case p == "/console/api/warp/toggle" && r.Method == http.MethodPost:
		h.handleAPIWarpToggle(w, r)
		return true

	case p == "/console/api/geodata/update" && r.Method == http.MethodPost:
		h.handleAPIGeoDataUpdate(w, r)
		return true

	case p == "/console/api/users" && r.Method == http.MethodGet:
		h.handleAPIListUsers(w, r)
		return true

	case p == "/console/api/users" && r.Method == http.MethodPost:
		h.handleAPICreateUser(w, r)
		return true

	case p == "/console/api/users" && r.Method == http.MethodDelete:
		h.handleAPIDeleteUser(w, r)
		return true

	default:
		http.NotFound(w, r)
		return true
	}
}

func (h *ConsoleHandler) primaryDomain() string {
	if h.server != nil && h.server.cfg.Domain != "" {
		return h.server.cfg.Domain
	}
	if h.server != nil && h.server.cfg.AdvertiseHost != "" {
		return h.server.cfg.AdvertiseHost
	}
	if h.subStore != nil {
		doc := h.subStore.Document()
		if len(doc.Servers) > 0 {
			if doc.Servers[0].Host != "" {
				return doc.Servers[0].Host
			}
			if doc.Servers[0].SNI != "" {
				return doc.Servers[0].SNI
			}
		}
	}
	return "localhost"
}

func (h *ConsoleHandler) handleAPIChangePassword(w http.ResponseWriter, r *http.Request, acct AdminAccount) {
	if h.accounts == nil || h.sessions == nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"ok":false,"error":"account store unavailable"}`))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid request"}`))
		return
	}
	select {
	case h.verifySem <- struct{}{}:
		defer func() { <-h.verifySem }()
	default:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"ok":false,"error":"busy, retry later"}`))
		return
	}
	ok, _, err := h.accounts.Verify(acct.Username, req.OldPassword)
	if err != nil {
		// 账号文件读不出来是服务端自身故障，不是旧密码错误：返回 500 并记日志，不计入封禁表
		log.Printf("[CONSOLE] [ERROR] change password: verify old password: %v", err)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"ok":false,"error":"account store unavailable"}`))
		return
	}
	if !ok {
		h.recordAuthFailure(r)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"ok":false,"error":"old password incorrect"}`))
		return
	}
	if _, err := h.accounts.SetPassword(req.NewPassword); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if errors.Is(err, ErrAdminPasswordInvalid) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"new password rejected: use 10-128 bytes"}`))
			return
		}
		log.Printf("[CONSOLE] change password failed: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"ok":false,"error":"change password failed"}`))
		return
	}
	updated, err := h.accounts.Load()
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"ok":false,"error":"reload account failed"}`))
		return
	}
	tok, exp, err := h.sessions.Issue(updated)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"ok":false,"error":"issue session failed"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{"ok": true, "token": tok, "expires_at": exp.Unix()})
}

func (h *ConsoleHandler) handleAPIStatus(w http.ResponseWriter, r *http.Request) {
	domain := h.primaryDomain()
	listen := ":443"
	var uptimeSec float64
	var activeTunnels int
	var maxConn int = DefaultMaxGlobal
	var tokenCount int

	if h.server != nil {
		listen = h.server.cfg.Listen
		uptimeSec = time.Since(h.server.startedAt).Seconds()
		if h.server.connLimit != nil {
			activeTunnels = int(h.server.connLimit.Active())
		}
		if h.server.cfg.MaxConn > 0 {
			maxConn = h.server.cfg.MaxConn
		}
	}
	if h.tokenStore != nil && h.tokenStore.v != nil {
		tokenCount = h.tokenStore.v.Count()
	}

	// Cert info
	certInfo := map[string]any{
		"domain":         domain,
		"status":         "none",
		"auto_reload":    false,
		"is_self_signed": false,
		"days_left":      nil,
		"days_remaining": nil,
	}
	if h.server != nil {
		if cert := h.server.CurrentCert(); cert != nil && len(cert.Certificate) > 0 {
			if parsed, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
				until := time.Until(parsed.NotAfter)
				certInfo["auto_reload"] = h.server.certLoader != nil
				certInfo["domain"] = parsed.Subject.CommonName
				certInfo["not_after"] = parsed.NotAfter.Format(time.RFC3339)
				certInfo["expires_at"] = parsed.NotAfter.Unix()
				if until <= 0 {
					daysLeft := int64(until.Hours() / 24)
					certInfo["status"] = "expired"
					certInfo["days_left"] = daysLeft
					certInfo["days_remaining"] = daysLeft
				} else {
					daysLeft := int64(math.Ceil(until.Hours() / 24.0))
					certInfo["status"] = "valid"
					certInfo["days_left"] = daysLeft
					certInfo["days_remaining"] = daysLeft
				}
				if parsed.Issuer.CommonName == parsed.Subject.CommonName {
					certInfo["is_self_signed"] = true
				}
			} else {
				certInfo["status"] = "unknown"
			}
		}
	}

	// VPS Metrics
	var vpsMetrics *SystemMetrics
	if h.metricsCollector != nil {
		vpsMetrics = h.metricsCollector.GetMetrics()
	}
	if vpsMetrics == nil {
		vpsMetrics, _ = collectPlatformMetrics(nil)
	}

	// WARP Status
	var warpProxy string
	var warpAll, warpEnabled, warpHealthy bool
	if h.dialGuard != nil {
		warpProxy, warpAll, warpEnabled, warpHealthy = h.dialGuard.GetWarpStatus()
	}

	// 管理员订阅 URL（免端口）：仅在已鉴权的控制台返回，未初始化账号时为空。
	adminURL := ""
	if h.subStore != nil {
		if slug := h.subStore.AdminSlug(); slug != "" {
			adminURL = FormatZeroPortSubURL(domain, slug)
		}
	}

	var userCount int
	if h.subStore != nil {
		userCount = len(h.subStore.ListUserSubs())
	}

	resp := map[string]any{
		"ok":         true,
		"version":    Version,
		"protocol":   Protocol,
		"domain":     domain,
		"listen":     listen,
		"uptime_sec": uptimeSec,
		"node": map[string]any{
			"version":        Version,
			"protocol":       Protocol,
			"api_level":      APILevel,
			"domain":         domain,
			"listen":         listen,
			"active_tunnels": activeTunnels,
			"max_conn":       maxConn,
			"token_count":    tokenCount,
			"uptime_sec":     uptimeSec,
		},
		"vps":           vpsMetrics,
		"system":        vpsMetrics,
		"cert":          certInfo,
		"admin_sub_url": adminURL,
		"admin_sub": map[string]any{
			"url":                 adminURL,
			"expire_at":           int64(0),
			"traffic_limit_bytes": int64(0),
		},
		"warp": map[string]any{
			"installed":        warpEnabled || warpLocalProxyAvailable(), // 只读状态：本机官方客户端 proxy 模式端口是否在线
			"running":          warpEnabled,
			"active":           warpEnabled,
			"proxy_addr":       warpProxy,
			"warp_all":         warpAll,
			"smart_routing":    warpEnabled && !warpAll,
			"healthy":          warpHealthy,
			"update_available": false,
		},
		"geodata": func() map[string]any {
			if h.server != nil && h.server.geoHandler != nil {
				rulesCount, lastUpdate, etag := h.server.geoHandler.GetStatus()
				return map[string]any{
					"rules_count":  rulesCount,
					"last_updated": lastUpdate.Unix(),
					"etag":         etag,
				}
			}
			return map[string]any{
				"rules_count":  0,
				"last_updated": int64(0),
				"etag":         "",
			}
		}(),
		"stats": map[string]any{
			"active_tunnels": activeTunnels,
			"max_conn":       maxConn,
			"user_sub_count": userCount,
		},
	}

	writeJSON(w, resp)
}

func (h *ConsoleHandler) handleAPIGeoDataUpdate(w http.ResponseWriter, r *http.Request) {
	if h.server == nil || h.server.geoHandler == nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"ok":false,"error":"geodata handler not available"}`))
		return
	}
	if err := h.server.geoHandler.ForceUpdate(r.Context()); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(fmt.Sprintf(`{"ok":false,"error":%q}`, err.Error())))
		return
	}
	rulesCount, lastUpdate, etag := h.server.geoHandler.GetStatus()
	writeJSON(w, map[string]any{
		"ok":           true,
		"rules_count":  rulesCount,
		"last_updated": lastUpdate.Unix(),
		"etag":         etag,
	})
}

func (h *ConsoleHandler) handleAPIPurity(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("force") == "1" || r.URL.Query().Get("force") == "true"
	if h.purityEngine == nil {
		h.purityEngine = NewPurityEngine("127.0.0.1:40000")
	}
	report, err := h.purityEngine.Probe(r.Context(), force)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(fmt.Sprintf(`{"ok":false,"error":%q}`, err.Error())))
		return
	}
	resp := map[string]any{
		"ok":                   true,
		"score":                report.Score,
		"purity_score":         report.Score,
		"ip_country":           report.IPCountry,
		"youtube_loc":          report.YouTubeLoc,
		"google_clean":         report.GoogleClean,
		"google_hk_redirect":   report.GoogleHKRedirect,
		"cf_clean":             report.CFClean,
		"native_gemini_ok":     report.NativeGeminiOK,
		"gemini_country":       report.GeminiCountry,
		"warp_installed":       report.WARPInstalled,
		"warp_running":         report.WARPRunning,
		"warp_gemini_ok":       report.WARPGeminiOK,
		"gemini_ok":            report.GeminiOK,
		"is_cn_marked":         report.IsCNMarked,
		"is_region_mismatched": report.IsRegionMismatched,
		"ai_blocked":           report.AIBlocked,
		"is_warp_egress":       report.IsWARPEgress,
		"last_probe_at":        report.LastProbeAt,
		"probe_duration_ms":    report.ProbeDurationMs,
	}
	if report.ProbeError != "" {
		resp["probe_error"] = report.ProbeError
	}
	writeJSON(w, resp)
}

type warpToggleRequest struct {
	Enabled  *bool `json:"enabled"`
	WarpAll  *bool `json:"warp_all"`
	CamelAll *bool `json:"warpAll"`
}

func (h *ConsoleHandler) handleAPIWarpToggle(w http.ResponseWriter, r *http.Request) {
	var req warpToggleRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(fmt.Sprintf(`{"ok":false,"error":"invalid request json: %s"}`, err.Error())))
		return
	}

	if req.Enabled != nil {
		if *req.Enabled && !warpLocalProxyAvailable() {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"WARP local proxy 127.0.0.1:40000 is not active; install and start the official client in proxy mode first."}`))
			return
		}
		warpAll := true
		if req.WarpAll != nil {
			warpAll = *req.WarpAll
		} else if req.CamelAll != nil {
			warpAll = *req.CamelAll
		}
		if h.server == nil {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"ok":false,"error":"server not available"}`))
			return
		}
		// 开关持久化到配置文件，重启后保持（ADR-0012 第 6 条）。
		if err := h.server.SetWarpEgress(*req.Enabled, warpAll); err != nil {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(fmt.Sprintf(`{"ok":false,"error":%q}`, err.Error())))
			return
		}
	}

	var proxy string
	var all, enabled, healthy bool
	if h.dialGuard != nil {
		proxy, all, enabled, healthy = h.dialGuard.GetWarpStatus()
	}

	writeJSON(w, map[string]any{
		"ok":           true,
		"warp_enabled": enabled,
		"warp_proxy":   proxy,
		"warp_all":     all,
		"warp_healthy": healthy,
	})
}

// CreateUserRequest supports strict JSON validation with dual snake_case and camelCase.
type CreateUserRequest struct {
	Username          string `json:"username"`
	Code              string `json:"code,omitempty"`
	ExpireDays        int    `json:"expire_days"`
	ExpireAt          int64  `json:"expire_at"`
	TrafficLimitGB    int64  `json:"traffic_limit_gb"`
	TrafficLimitBytes int64  `json:"traffic_limit_bytes"`
}

func (r *CreateUserRequest) UnmarshalJSON(data []byte) error {
	type Alias CreateUserRequest
	aux := struct {
		*Alias
		CamelCode         string `json:"code"`
		CamelExpireDays   int    `json:"expireDays"`
		CamelExpireAt     int64  `json:"expireAt"`
		CamelTrafficGB    int64  `json:"trafficLimitGb"`
		CamelTrafficBytes int64  `json:"trafficLimitBytes"`
	}{
		Alias: (*Alias)(r),
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&aux); err != nil {
		return fmt.Errorf("decode create user request: %w", err)
	}
	if r.Code == "" && aux.CamelCode != "" {
		r.Code = aux.CamelCode
	}
	if r.ExpireDays == 0 && aux.CamelExpireDays != 0 {
		r.ExpireDays = aux.CamelExpireDays
	}
	if r.ExpireAt == 0 && aux.CamelExpireAt != 0 {
		r.ExpireAt = aux.CamelExpireAt
	}
	if r.TrafficLimitGB == 0 && aux.CamelTrafficGB != 0 {
		r.TrafficLimitGB = aux.CamelTrafficGB
	}
	if r.TrafficLimitBytes == 0 && aux.CamelTrafficBytes != 0 {
		r.TrafficLimitBytes = aux.CamelTrafficBytes
	}
	return nil
}

func (r *CreateUserRequest) ValidateAndNormalize() error {
	r.Username = strings.TrimSpace(r.Username)
	if r.Username == "" {
		return fmt.Errorf("username required")
	}
	if !validUsernameRegex.MatchString(r.Username) {
		return fmt.Errorf("invalid username format (alphanumeric, underscore, hyphen, dot, @, length 2-64)")
	}
	if r.Code != "" {
		r.Code = strings.ToLower(strings.TrimSpace(r.Code))
		if !validCodeRegex.MatchString(r.Code) {
			return fmt.Errorf("invalid code format: must be 6 lowercase alphanumeric characters")
		}
	}
	now := time.Now().Unix()
	if r.ExpireDays < 0 {
		return fmt.Errorf("expire_days must not be negative")
	}
	if r.ExpireAt != 0 && r.ExpireAt <= now {
		return fmt.Errorf("expire_at is in the past")
	}
	if r.ExpireAt == 0 && r.ExpireDays > 0 {
		r.ExpireAt = now + int64(r.ExpireDays)*86400
	}
	if r.TrafficLimitBytes == 0 && r.TrafficLimitGB > 0 {
		r.TrafficLimitBytes = r.TrafficLimitGB * 1024 * 1024 * 1024
	}
	return nil
}

func (h *ConsoleHandler) handleAPICreateUser(w http.ResponseWriter, r *http.Request) {
	if h.subStore == nil || h.tokenStore == nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"ok":false,"error":"sub store or token store uninitialized"}`))
		return
	}

	var req CreateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(fmt.Sprintf(`{"ok":false,"error":%q}`, err.Error())))
		return
	}
	if err := req.ValidateAndNormalize(); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(fmt.Sprintf(`{"ok":false,"error":%q}`, err.Error())))
		return
	}

	// Generate 6-char random code if not provided
	code := req.Code
	if code == "" {
		c, err := randomHexCode(6)
		if err != nil {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(fmt.Sprintf(`{"ok":false,"error":"generate random code: %s"}`, err.Error())))
			return
		}
		code = c
	}

	slug := req.Username + code

	// 同 slug 已存在：拒绝（否则旧 token 失去订阅引用却仍有效，界面也删不掉）
	if _, exists := h.subStore.GetUserSub(slug); exists {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"ok":false,"error":"user already exists"}`))
		return
	}

	// Calculate token TTL (default 100 years for permanent valid subscriptions)
	ttl := 100 * 365 * 24 * time.Hour
	if req.ExpireAt > 0 {
		rem := time.Until(time.Unix(req.ExpireAt, 0))
		if rem > 0 {
			ttl = rem
		}
	}

	// 先判与管理员订阅 slug 的冲突，再登记 token：避免留下没有订阅的长期有效 token
	if adminSlug := h.subStore.AdminSlug(); adminSlug != "" && slug == adminSlug {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"ok":false,"error":"slug conflicts with admin subscription"}`))
		return
	}

	// Generate & register user token
	token, err := h.tokenStore.AddReturn("", "user:"+slug, ttl)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(fmt.Sprintf(`{"ok":false,"error":"add user token: %s"}`, err.Error())))
		return
	}

	// Persist UserSub
	now := time.Now().Unix()
	userSub := UserSub{
		Username:          req.Username,
		Slug:              slug,
		Token:             token,
		ExpireAt:          req.ExpireAt,
		TrafficLimitBytes: req.TrafficLimitBytes,
		CreatedAt:         now,
	}
	if err := h.subStore.UpsertUserSub(userSub); err != nil {
		if rerr := h.tokenStore.Remove(token); rerr != nil { // 订阅没写成：撤销刚登记的 token，不留孤儿
			log.Printf("[CONSOLE] revoke orphan user token: %v", rerr)
		}
		log.Printf("[CONSOLE] upsert user sub: %v", err)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"ok":false,"error":"upsert user sub failed"}`))
		return
	}

	domain := h.primaryDomain()
	subURL := FormatZeroPortSubURL(domain, slug)

	w.WriteHeader(http.StatusOK)
	writeJSON(w, map[string]any{
		"ok":                  true,
		"username":            req.Username,
		"slug":                slug,
		"sub_url":             subURL,
		"token":               token,
		"expire_at":           req.ExpireAt,
		"traffic_limit_bytes": req.TrafficLimitBytes,
		"created_at":          now,
	})
}

func (h *ConsoleHandler) handleAPIListUsers(w http.ResponseWriter, r *http.Request) {
	if h.subStore == nil {
		writeJSON(w, map[string]any{"ok": true, "count": 0, "users": []any{}})
		return
	}

	domain := h.primaryDomain()
	userSubs := h.subStore.ListUserSubs()
	out := make([]map[string]any, 0, len(userSubs))
	now := time.Now().Unix()

	for _, u := range userSubs {
		isExpired := u.ExpireAt > 0 && now > u.ExpireAt
		// 用量与超额来自本节点计量（ADR-0022）；未计量时不输出用量，也不判超额
		used, metered, isOverQuota := h.server.localQuota(u)
		status := "active"
		if isExpired {
			status = "expired"
		} else if isOverQuota {
			status = "quota_exceeded"
		}

		subURL := FormatZeroPortSubURL(domain, u.Slug)
		item := map[string]any{
			"username":            u.Username,
			"slug":                u.Slug,
			"sub_url":             subURL,
			"expire_at":           u.ExpireAt,
			"traffic_limit_bytes": u.TrafficLimitBytes,
			"is_expired":          isExpired,
			"is_traffic_exceeded": isOverQuota,
			"status":              status,
			"created_at":          u.CreatedAt,
		}
		if metered {
			item["traffic_used_bytes"] = used
		}
		out = append(out, item)
	}

	writeJSON(w, map[string]any{
		"ok":    true,
		"count": len(out),
		"users": out,
	})
}

func (h *ConsoleHandler) handleAPIDeleteUser(w http.ResponseWriter, r *http.Request) {
	if h.subStore == nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"ok":false,"error":"user store not ready"}`))
		return
	}

	slug := strings.TrimSpace(r.URL.Query().Get("slug"))
	username := strings.TrimSpace(r.URL.Query().Get("username"))

	if slug == "" && username == "" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"missing slug or username parameter"}`))
		return
	}

	targetSlug := slug
	var foundSub UserSub
	var found bool

	if targetSlug != "" {
		foundSub, found = h.subStore.GetUserSub(targetSlug)
	} else {
		// Search by username
		for _, u := range h.subStore.ListUserSubs() {
			if u.Username == username {
				targetSlug = u.Slug
				foundSub = u
				found = true
				break
			}
		}
	}

	if !found {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"ok":false,"error":"user not found"}`))
		return
	}

	// Purge token
	// 撤销失败时不删订阅（否则重启后 token 复活且无处可删）
	if foundSub.Token != "" && h.tokenStore != nil {
		if err := h.tokenStore.Remove(foundSub.Token); err != nil {
			log.Printf("[CONSOLE] [WARN] revoke token failed: %v", err)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"ok":false,"error":"revoke token failed"}`))
			return
		}
	}
	// Delete sub
	if err := h.subStore.DeleteUserSub(targetSlug); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(fmt.Sprintf(`{"ok":false,"error":"delete sub: %s"}`, err.Error())))
		return
	}

	writeJSON(w, map[string]any{
		"ok":           true,
		"deleted_slug": targetSlug,
	})
}

func randomHexCode(n int) (string, error) {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	var sb strings.Builder
	sb.Grow(n)
	for i := 0; i < n; i++ {
		num, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		if err != nil {
			return "", err
		}
		sb.WriteByte(chars[num.Int64()])
	}
	return sb.String(), nil
}

// warpLocalProxy 是 Cloudflare 官方客户端 proxy 模式的默认本地 SOCKS5 地址。
const warpLocalProxy = "127.0.0.1:40000"

// warpLocalProxyAvailable 只读检测本机 WARP 代理端口是否在线（不执行 warp-cli，不修改任何状态）。
func warpLocalProxyAvailable() bool {
	conn, err := net.DialTimeout("tcp", warpLocalProxy, 350*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
