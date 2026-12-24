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

//go:embed web/qr.js
var consoleQRJS []byte

//go:embed web/users.js
var consoleUsersJS []byte

//go:embed web/logic.js
var consoleLogicJS []byte

//go:embed web/overview.js
var consoleOverviewJS []byte

//go:embed web/pages.js
var consolePagesJS []byte

// consoleScripts 是外壳下可取的脚本（文件名 → 内容）；加载顺序由 console.html 决定。
var consoleScripts = map[string][]byte{
	"console.js": consoleJS, "qr.js": consoleQRJS, "users.js": consoleUsersJS,
	"logic.js": consoleLogicJS, "overview.js": consoleOverviewJS, "pages.js": consolePagesJS,
}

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
	default:
		js, ok := consoleScripts[file]
		if !ok {
			return false
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(js)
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
			if h.server != nil && h.server.quicServer != nil {
				if jail := h.server.quicServer.AuthJail(); jail != nil {
					jail.RecordBearer(remoteIP(r), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
				}
			}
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

	case p == "/console/api/account/username" && r.Method == http.MethodPost:
		h.handleAPIChangeUsername(w, r, acct)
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
	if h.server != nil {
		return h.server.primaryDomain()
	}
	return primaryDomainOf(ServerConfig{}, h.subStore)
}

func (h *ConsoleHandler) handleAPIChangePassword(w http.ResponseWriter, r *http.Request, acct AdminAccount) {
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if !h.decodeAccountChange(w, r, &req) || !h.verifyCurrentPassword(w, r, acct, req.OldPassword) {
		return
	}
	if _, err := h.accounts.SetPassword(req.NewPassword); err != nil {
		if errors.Is(err, ErrAdminPasswordInvalid) {
			consoleFail(w, http.StatusBadRequest, "new password rejected: use 10-128 bytes")
			return
		}
		log.Printf("[CONSOLE] change password failed: %v", err)
		consoleFail(w, http.StatusInternalServerError, "change password failed")
		return
	}
	h.issueAfterChange(w)
}

// handleAPIChangeUsername 改管理员用户名（须验当前密码）。管理员订阅链接以用户名开头，改名后更换。
func (h *ConsoleHandler) handleAPIChangeUsername(w http.ResponseWriter, r *http.Request, acct AdminAccount) {
	var req struct {
		Password string `json:"password"`
		Username string `json:"username"`
	}
	if !h.decodeAccountChange(w, r, &req) || !h.verifyCurrentPassword(w, r, acct, req.Password) {
		return
	}
	if _, err := h.accounts.SetUsername(req.Username); err != nil {
		if errors.Is(err, ErrAdminUsernameInvalid) {
			consoleFail(w, http.StatusBadRequest, "username rejected: use 3-32 lowercase letters or digits")
			return
		}
		log.Printf("[CONSOLE] change username failed: %v", err)
		consoleFail(w, http.StatusInternalServerError, "change username failed")
		return
	}
	h.issueAfterChange(w)
}

func consoleFail(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSONStatus(w, status, map[string]any{"ok": false, "error": message})
}

func (h *ConsoleHandler) decodeAccountChange(w http.ResponseWriter, r *http.Request, dst any) bool {
	if h.accounts == nil || h.sessions == nil {
		consoleFail(w, http.StatusServiceUnavailable, "account store unavailable")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		consoleFail(w, http.StatusBadRequest, "invalid request")
		return false
	}
	return true
}

// verifyCurrentPassword 改账号前校验当前密码；失败时已写好响应。
func (h *ConsoleHandler) verifyCurrentPassword(w http.ResponseWriter, r *http.Request, acct AdminAccount, password string) bool {
	select {
	case h.verifySem <- struct{}{}:
		defer func() { <-h.verifySem }()
	default:
		w.Header().Set("Retry-After", "1")
		consoleFail(w, http.StatusTooManyRequests, "busy, retry later")
		return false
	}
	ok, _, err := h.accounts.Verify(acct.Username, password)
	if err != nil {
		// 账号文件读不出来是服务端自身故障，不是密码错误：返回 500 并记日志，不计入封禁表
		log.Printf("[CONSOLE] [ERROR] account change: verify password: %v", err)
		consoleFail(w, http.StatusInternalServerError, "account store unavailable")
		return false
	}
	if !ok {
		h.recordAuthFailure(r)
		consoleFail(w, http.StatusForbidden, "old password incorrect")
		return false
	}
	return true
}

// issueAfterChange 账号改过后旧会话全部失效，给当前页面发一个新的。
func (h *ConsoleHandler) issueAfterChange(w http.ResponseWriter) {
	updated, err := h.accounts.Load()
	if err != nil {
		consoleFail(w, http.StatusInternalServerError, "reload account failed")
		return
	}
	tok, exp, err := h.sessions.Issue(updated)
	if err != nil {
		consoleFail(w, http.StatusInternalServerError, "issue session failed")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{"ok": true, "token": tok, "expires_at": exp.Unix(), "username": updated.Username})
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

	// 出站状态（兼容期：旧 `warp` 块保留，数据来自 egress；ADR-0033）
	var egress *egressView
	var warpProxy string
	var warpTakeover, warpHealthy bool
	if h.server != nil && h.server.dialGuard != nil {
		v := h.server.egressView()
		egress = &v
		warpTakeover, warpHealthy = v.takeover(), v.Healthy
		for _, ob := range v.Outbounds {
			if ob.Type == egressTypeSocks {
				warpProxy = net.JoinHostPort(ob.Server, strconv.Itoa(ob.ServerPort))
				break
			}
		}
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
		"warp": map[string]any{ // 兼容旧前端（Deprecated）：新前端读 egress
			"installed":        warpTakeover || warpLocalProxyAvailable(), // 只读状态：本机官方客户端 proxy 模式端口是否在线
			"running":          warpTakeover,
			"active":           warpTakeover,
			"proxy_addr":       warpProxy,
			"warp_all":         warpTakeover,
			"smart_routing":    false,
			"healthy":          warpHealthy,
			"update_available": false,
		},
		"egress": egress,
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
		warpAll := true
		if req.WarpAll != nil {
			warpAll = *req.WarpAll
		} else if req.CamelAll != nil {
			warpAll = *req.CamelAll
		}
		if *req.Enabled && warpAll && h.server != nil && h.server.dialGuard != nil && !h.server.takeoverReachable() {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"the WARP local proxy is not reachable; install and start the official client in proxy mode first (install the official Cloudflare WARP client in proxy mode)."}`))
			return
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
	var take, healthy bool
	if h.server != nil && h.server.dialGuard != nil {
		v := h.server.egressView()
		take, healthy = v.takeover(), v.Healthy
		for _, ob := range v.Outbounds {
			if ob.Type == egressTypeSocks {
				proxy = net.JoinHostPort(ob.Server, strconv.Itoa(ob.ServerPort))
				break
			}
		}
	}

	writeJSON(w, map[string]any{ // Deprecated 别名（ADR-0033）：warp_enabled 与 warp_all 都表示“当前是接管”
		"ok":           true,
		"warp_enabled": take,
		"warp_proxy":   proxy,
		"warp_all":     take,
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

	// 请求里是否明确给了到期/流量上限（含显式的 0 = 不限）：旧前端每次都发 expire_days 与 traffic_limit_gb，0 就是“永久/无限”，
	// 不能当成“没给”而套用节点缺省值。值为 null（前端输入框留空解析成 NaN）按没给处理。
	expireGiven, trafficGiven bool
}

// jsonKeyGiven 报告 JSON 对象里是否有 keys 之一且值不是 null。
func jsonKeyGiven(raw map[string]json.RawMessage, keys ...string) bool {
	for _, k := range keys {
		if v, ok := raw[k]; ok && strings.TrimSpace(string(v)) != "null" {
			return true
		}
	}
	return false
}

func (r *CreateUserRequest) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err == nil {
		r.expireGiven = jsonKeyGiven(raw, "expire_days", "expireDays", "expire_at", "expireAt")
		r.trafficGiven = jsonKeyGiven(raw, "traffic_limit_gb", "trafficLimitGb", "traffic_limit_bytes", "trafficLimitBytes")
	}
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

// 旧控制台的用户接口（/console/api/users）：已弃用别名，下一个次版本删除。实现上是对 C13 业务函数（users_ops.go / users_view.go）
// 的薄包装——只负责旧的请求/响应格式，创建、列表、删除的规则与 /admin/v1/users 完全一致（ADR-0031 D1）。
// 新代码与新前端请用 /admin/v1/users。
const consoleUsersSuccessor = `</admin/v1/users>; rel="successor-version"`

func markConsoleUsersDeprecated(w http.ResponseWriter) {
	w.Header().Set("Deprecation", "true")
	w.Header().Set("Link", consoleUsersSuccessor)
}

func writeConsoleJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg})
}

// consoleUserError 把业务错误映射成旧接口的 {"ok":false,"error":…}：4xx 带说明（不含 token/slug），5xx 只写通用文字并记日志。
func consoleUserError(w http.ResponseWriter, err error) {
	status, _ := userErrorStatus(err)
	switch {
	case errors.Is(err, errUserExists):
		writeConsoleJSONError(w, http.StatusConflict, "user already exists")
	case status >= 500:
		log.Printf("[CONSOLE] users: %v", err)
		writeConsoleJSONError(w, status, "internal error")
	default:
		writeConsoleJSONError(w, status, err.Error())
	}
}

func (h *ConsoleHandler) handleAPICreateUser(w http.ResponseWriter, r *http.Request) {
	markConsoleUsersDeprecated(w)
	if h.server == nil || h.subStore == nil || h.tokenStore == nil {
		writeConsoleJSONError(w, http.StatusInternalServerError, "sub store or token store uninitialized")
		return
	}
	var req CreateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeConsoleJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := req.ValidateAndNormalize(); err != nil {
		writeConsoleJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	create := UserCreate{Username: req.Username, Code: req.Code}
	// 没给到期/流量上限才取节点的新用户缺省值（C13 user-defaults，缺省不限期、不限量）；显式给了（含 0 = 不限）就照给的值
	if req.ExpireAt != 0 || req.expireGiven {
		create.ExpireAt = &req.ExpireAt
	}
	if req.TrafficLimitBytes != 0 || req.trafficGiven {
		create.TrafficLimitBytes = &req.TrafficLimitBytes
	}
	u, err := h.server.createUser(create)
	if err != nil {
		consoleUserError(w, err)
		return
	}
	token := u.token // 创建时取得（在同一把操作锁内），不再事后按 slug 查：期间用户可能被换订阅码或删除
	writeJSON(w, map[string]any{
		"ok":                  true,
		"username":            u.Username,
		"slug":                u.Slug,
		"sub_url":             u.SubURL,
		"token":               token,
		"expire_at":           u.ExpireAt,
		"traffic_limit_bytes": u.TrafficLimitBytes,
		"created_at":          u.CreatedAt,
	})
}

func (h *ConsoleHandler) handleAPIListUsers(w http.ResponseWriter, r *http.Request) {
	markConsoleUsersDeprecated(w)
	if h.server == nil || h.subStore == nil {
		writeJSON(w, map[string]any{"ok": true, "count": 0, "users": []any{}})
		return
	}
	domain := h.primaryDomain()
	out := []map[string]any{}
	for _, row := range h.server.userSnapshot(time.Now()) { // 与 C13 列表同一快照与同一状态口径；这里只要本地用户，且旧接口带 slug 与订阅链接
		v := row.view
		if v.Owner != ownerLocal {
			continue
		}
		item := map[string]any{
			"username":            v.Username,
			"slug":                row.slug,
			"sub_url":             FormatZeroPortSubURL(domain, row.slug),
			"expire_at":           v.ExpireAt,
			"traffic_limit_bytes": v.TrafficLimitBytes,
			"is_expired":          v.Status == acctExpired,
			"is_traffic_exceeded": v.Status == acctQuotaExceeded,
			"status":              v.Status, // 旧值 active|expired|quota_exceeded，现在还可能是 disabled
			"enabled":             v.Enabled,
			"created_at":          v.CreatedAt,
		}
		if v.TrafficUsedBytes != nil {
			item["traffic_used_bytes"] = *v.TrafficUsedBytes
		}
		out = append(out, item)
	}
	writeJSON(w, map[string]any{"ok": true, "count": len(out), "users": out})
}

func (h *ConsoleHandler) handleAPIDeleteUser(w http.ResponseWriter, r *http.Request) {
	markConsoleUsersDeprecated(w)
	if h.server == nil || h.subStore == nil {
		writeConsoleJSONError(w, http.StatusNotFound, "user store not ready")
		return
	}
	slug := strings.TrimSpace(r.URL.Query().Get("slug"))
	username := strings.TrimSpace(r.URL.Query().Get("username"))
	if slug == "" && username == "" {
		writeConsoleJSONError(w, http.StatusBadRequest, "missing slug or username parameter")
		return
	}
	var target UserSub
	found := false
	if slug != "" {
		target, found = h.subStore.GetUserSub(slug)
	} else {
		for _, u := range h.subStore.ListUserSubs() {
			if u.Username == username {
				target, found = u, true
				break
			}
		}
	}
	if !found {
		writeConsoleJSONError(w, http.StatusNotFound, "user not found")
		return
	}
	if err := h.server.deleteUser(target.uid()); err != nil {
		if errors.Is(err, errUserNotFound) {
			writeConsoleJSONError(w, http.StatusNotFound, "user not found")
			return
		}
		consoleUserError(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "deleted_slug": target.Slug})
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
