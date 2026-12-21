// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

// safeGo launches a background goroutine protected by recover() against panics,
// fulfilling GLOBAL MASTER RULES v1.4.0 and Level 1 Rule 8.
func safeGo(name string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[PANIC RECOVER] goroutine %s panicked: %v\n%s", name, r, debug.Stack())
			}
		}()
		fn()
	}()
}

// ============================================================================
// Shared HTTP JSON Serialization Helpers
// ============================================================================

// writeJSON serializes response as application/json.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteJSON is the exported alias for writeJSON.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	writeJSON(w, status, v)
}

// errResp produces standard code/message error maps.
func errResp(code int, msg string) map[string]any {
	return map[string]any{"code": code, "message": msg}
}

// decodeStrictJSON decodes request JSON body and disallows unknown fields per PROJECT_RULES.md P19.
func decodeStrictJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("strict decode: %w", err)
	}
	return nil
}

// ============================================================================
// Authentication & Security Middleware (from middleware.go)
// ============================================================================

type CtxKey string

const (
	CtxUserID  CtxKey = "user_id"
	CtxIsStaff CtxKey = "is_staff"
)

// TokenVerifier validates a session token and returns (userID, isStaff, error).
type TokenVerifier func(token string) (userID uint64, isStaff bool, err error)

// Gate wraps the app mux and enforces authentication on protected API endpoints.
type Gate struct {
	Verify TokenVerifier
	Next   http.Handler
}

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	method := r.Method

	if method == http.MethodOptions {
		g.Next.ServeHTTP(w, r)
		return
	}

	// Non-API paths (/health, /sub/..., /admin/..., /login) bypass gate
	if !strings.HasPrefix(path, "/api/") {
		g.Next.ServeHTTP(w, r)
		return
	}

	// 公开接口不要求凭据；但带了有效令牌就“软鉴权”写入上下文（无令牌或无效按匿名放行），
	// 让 CreateUser 之类的公开入口能区分管理员与匿名调用方。
	if isPublicAPI(method, path) {
		if tok := ExtractToken(r); tok != "" {
			if uid, staff, err := g.Verify(tok); err == nil {
				r = r.WithContext(WithUser(r, uid, staff))
			}
		}
		g.Next.ServeHTTP(w, r)
		return
	}

	token := ExtractToken(r)
	if token == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 1003, "message": "unauthorized: login required"})
		return
	}

	uid, staff, err := g.Verify(token)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 1003, "message": "invalid token"})
		return
	}

	ctx := WithUser(r, uid, staff)
	r = r.WithContext(ctx)

	if isUserOpenAPI(method, path) {
		g.Next.ServeHTTP(w, r)
		return
	}

	if !staff {
		writeJSON(w, http.StatusForbidden, map[string]any{"code": 1003, "message": "admin privilege required"})
		return
	}

	g.Next.ServeHTTP(w, r)
}

func isPublicAPI(method, path string) bool {
	if method == http.MethodPost && path == "/api/v1/auth/login/" {
		return true
	}
	if method == http.MethodPost && path == "/api/v1/users/" {
		return true
	}
	if method == http.MethodGet && path == "/api/v1/plans/" {
		return true
	}
	if method == http.MethodGet && (path == "/api/v1/payments/in/channels/" || path == "/api/v1/payments/in/channels") {
		return true
	}
	// 节点列表、可用节点与心跳不是公开接口：节点的地址/端口属于敏感信息，心跳会改写节点状态。
	if method == http.MethodPost && strings.HasPrefix(path, "/api/v1/webhooks/") {
		return true
	}
	// 沙盒收银台页面只是静态页（浏览器跳转无法带令牌），完成动作 POST /mock/complete 必须是管理员。
	if method == http.MethodGet && path == "/api/v1/payments/mock/checkout" {
		return true
	}
	return false
}

func isUserOpenAPI(method, path string) bool {
	if strings.HasPrefix(path, "/api/v1/orders/") {
		return true
	}
	if strings.HasPrefix(path, "/api/v1/user/subscription") {
		return true
	}
	if method == http.MethodGet && path == "/api/v1/auth/me/" {
		return true
	}
	// 已登录用户在用户中心里选节点需要可用节点列表（完整列表与心跳仅管理员）。
	if method == http.MethodGet && path == "/api/v1/nodes/available/" {
		return true
	}
	if method == http.MethodGet && strings.HasPrefix(path, "/api/v1/users/") && strings.HasSuffix(path, "/traffic/") {
		return true
	}
	if method == http.MethodGet && strings.HasPrefix(path, "/api/v1/users/") {
		rest := strings.TrimPrefix(path, "/api/v1/users/")
		if rest != "" && !strings.Contains(strings.Trim(rest, "/"), "/") {
			return true
		}
	}
	return false
}

// Recover catches panics and prevents the middle platform from crashing.
func Recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{
					"code":    1006,
					"message": "internal server error recovered",
				})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// CORSPermissive enables CORS headers for cross-origin browser requests.
func CORSPermissive(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization,Content-Type,Accept")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ExtractToken parses Bearer or Token headers.
func ExtractToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if s, ok := strings.CutPrefix(auth, "Bearer "); ok {
		return strings.TrimSpace(s)
	}
	if s, ok := strings.CutPrefix(auth, "Token "); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

// WithUser binds user session values into request context.
func WithUser(r *http.Request, userID uint64, isStaff bool) context.Context {
	ctx := r.Context()
	ctx = context.WithValue(ctx, CtxUserID, userID)
	ctx = context.WithValue(ctx, CtxIsStaff, isStaff)
	return ctx
}

// ============================================================================
// Web SPA Static File Serving & Asset Discovery (from web_handler.go)
// ============================================================================

type WebPaths struct {
	UserDist  string
	AdminDist string
}

func FindWebDist() WebPaths {
	candidates := []string{
		".",
		"web",
		"cmd/sub/web",
		filepath.Dir(os.Args[0]),
		filepath.Join(filepath.Dir(os.Args[0]), "web"),
		filepath.Join(filepath.Dir(os.Args[0]), "..", "web"),
	}
	cwd, _ := os.Getwd()
	candidates = append(candidates, cwd, filepath.Join(cwd, "web"), filepath.Join(cwd, "cmd", "sub", "web"))

	var p WebPaths
	for _, root := range candidates {
		try := func(parts ...string) string {
			fp := filepath.Join(append([]string{root}, parts...)...)
			if st, err := os.Stat(filepath.Join(fp, "index.html")); err == nil && !st.IsDir() {
				abs, _ := filepath.Abs(fp)
				return abs
			}
			return ""
		}
		if p.UserDist == "" {
			p.UserDist = try("web", "user", "dist")
			if p.UserDist == "" {
				p.UserDist = try("user", "dist")
			}
		}
		if p.AdminDist == "" {
			p.AdminDist = try("web", "admin", "dist")
			if p.AdminDist == "" {
				p.AdminDist = try("admin", "dist")
			}
		}
		if p.UserDist != "" && p.AdminDist != "" {
			break
		}
	}
	return p
}

func serveSPA(w http.ResponseWriter, r *http.Request, distDir, urlPrefix string) {
	reqPath := r.URL.Path
	if urlPrefix != "" {
		reqPath = strings.TrimPrefix(reqPath, urlPrefix)
	}
	if reqPath == "" || reqPath == "/" {
		reqPath = "/index.html"
	}

	rel := path.Clean("/" + strings.TrimPrefix(reqPath, "/"))
	full := filepath.Join(distDir, filepath.FromSlash(rel))
	if !strings.HasPrefix(full, distDir) {
		http.NotFound(w, r)
		return
	}

	if st, err := os.Stat(full); err == nil && !st.IsDir() {
		if strings.HasSuffix(rel, ".html") {
			w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
			w.Header().Set("Pragma", "no-cache")
			w.Header().Set("Expires", "0")
		}
		http.ServeFile(w, r, full)
		return
	}

	if ext := path.Ext(rel); ext != "" && ext != ".html" {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
	http.ServeFile(w, r, filepath.Join(distDir, "index.html"))
}

// NewFSWebHandler supports serving directly from an embedded fs.FS (e.g. //go:embed all:web)
// with automatic fallback to filesystem paths.
func NewFSWebHandler(embeddedFS fs.FS, p WebPaths, api http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upath := path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))

		// /v1/edge/feed：C4 账户状态拉取（节点以 feed_key 鉴权，不经会话 Gate，ADR-0022）
		if upath == "/health" || upath == "/healthz" || upath == "/metrics" || strings.HasPrefix(upath, "/api/") || strings.HasPrefix(upath, "/sub/") || upath == "/v1/edge/feed" {
			api.ServeHTTP(w, r)
			return
		}

		if r.URL.Path == "/admin" {
			http.Redirect(w, r, "/admin/", http.StatusMovedPermanently)
			return
		}
		if upath == "/admin" || strings.HasPrefix(upath, "/admin/") {
			if serveSPAFromEmbeddedFS(w, r, embeddedFS, "web/admin/dist", "/admin") {
				return
			}
			if p.AdminDist != "" {
				serveSPA(w, r, p.AdminDist, "/admin")
				return
			}
			http.Error(w, "admin UI not found", http.StatusServiceUnavailable)
			return
		}

		if serveSPAFromEmbeddedFS(w, r, embeddedFS, "web/user/dist", "") {
			return
		}
		if p.UserDist != "" {
			serveSPA(w, r, p.UserDist, "")
			return
		}
		http.Error(w, "user UI not found", http.StatusServiceUnavailable)
	})
}

func serveSPAFromEmbeddedFS(w http.ResponseWriter, r *http.Request, fsys fs.FS, baseDir, urlPrefix string) bool {
	if fsys == nil {
		return false
	}
	sub, err := fs.Sub(fsys, baseDir)
	if err != nil {
		return false
	}
	// Check if index.html exists in sub
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return false
	}

	reqPath := r.URL.Path
	if urlPrefix != "" {
		reqPath = strings.TrimPrefix(reqPath, urlPrefix)
	}
	if reqPath == "" || reqPath == "/" {
		reqPath = "/index.html"
	}

	rel := strings.TrimPrefix(path.Clean("/"+reqPath), "/")
	if rel == "" {
		rel = "index.html"
	}

	f, err := sub.Open(rel)
	if err == nil {
		defer f.Close()
		st, statErr := f.Stat()
		if statErr == nil && !st.IsDir() {
			if strings.HasSuffix(rel, ".html") {
				w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
			}
			if rs, ok := f.(io.ReadSeeker); ok {
				http.ServeContent(w, r, st.Name(), st.ModTime(), rs)
				return true
			}
		}
	}

	// Fallback to index.html for SPA client-side routing
	if ext := path.Ext(rel); ext != "" && ext != ".html" {
		return false
	}

	idxFile, err := sub.Open("index.html")
	if err == nil {
		defer idxFile.Close()
		st, statErr := idxFile.Stat()
		if statErr == nil {
			w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
			if rs, ok := idxFile.(io.ReadSeeker); ok {
				http.ServeContent(w, r, "index.html", st.ModTime(), rs)
				return true
			}
		}
	}

	return false
}

// ============================================================================
// Modular AERO Console & Management API Handlers (from aero_handler.go)
// ============================================================================

// AeroHandler exposes /api/v1/aero/* endpoints for the modular AERO Console.
type AeroHandler struct {
	svc *VPSService
}

func NewAeroHandler(svc *VPSService) *AeroHandler {
	return &AeroHandler{svc: svc}
}

func (h *AeroHandler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/aero/vps-options/", h.VPSOptions)
	mux.HandleFunc("GET /api/v1/aero/source-status/", h.SourceStatus)
	mux.HandleFunc("GET /api/v1/aero/token-issuer/", h.TokenIssuer)
	mux.HandleFunc("GET /api/v1/aero/tasks/", h.ListTasks)
	mux.HandleFunc("GET /api/v1/aero/tasks/{id}/", h.GetTask)
	mux.HandleFunc("DELETE /api/v1/aero/tasks/{id}/", h.DeleteTask)
	mux.HandleFunc("POST /api/v1/aero/tasks/clear-failed/", h.ClearFailed)

	mux.HandleFunc("POST /api/v1/aero/install/", h.Install)
	mux.HandleFunc("POST /api/v1/aero/uninstall/", h.Uninstall)

	mux.HandleFunc("GET /api/v1/aero/vps/{id}/endpoint/", h.GetEndpoint)
	mux.HandleFunc("POST /api/v1/aero/vps/{id}/endpoint/refresh/", h.RefreshEndpoint)

	mux.HandleFunc("GET /api/v1/aero/vps/{id}/status/", h.Diagnose)
	mux.HandleFunc("GET /api/v1/aero/vps/{id}/diagnose/", h.Diagnose)
	mux.HandleFunc("POST /api/v1/aero/vps/{id}/cert/renew/", h.RenewCert)
	mux.HandleFunc("POST /api/v1/aero/vps/{id}/restart/", h.RestartEdge)
	mux.HandleFunc("POST /api/v1/aero/vps/{id}/subs/sync/", h.SyncSubs)
	mux.HandleFunc("POST /api/v1/aero/subs/broadcast/", h.BroadcastSubs)
	mux.HandleFunc("PUT /api/v1/aero/vps/{id}/warp/", h.SetWarp)
	mux.HandleFunc("POST /api/v1/aero/vps/{id}/purity/check/", h.CheckPurity)
	mux.HandleFunc("GET /api/v1/aero/vps/{id}/purity/", h.GetPurity)
	mux.HandleFunc("PUT /api/v1/aero/vps/{id}/usage-api/", h.SetUsageAPI)

}

// SetUsageAPI 开关节点计量（经 C13；密钥由中台登记，不返回给管理端）。
func (h *AeroHandler) SetUsageAPI(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Enabled == nil {
		writeJSON(w, 422, errResp(1002, "enabled is required"))
		return
	}
	enabled, err := h.svc.SetUsageAPI(r.Context(), id, *req.Enabled)
	if err != nil {
		writeJSON(w, 502, errResp(1006, err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]bool{"enabled": enabled}})
}

func (h *AeroHandler) VPSOptions(w http.ResponseWriter, r *http.Request) {
	hosts, err := h.svc.List()
	if err != nil {
		writeJSON(w, 500, errResp(1003, err.Error()))
		return
	}
	type item struct {
		ID     uint64 `json:"id"`
		Name   string `json:"name"`
		IP     string `json:"ip"`
		Domain string `json:"domain"`
	}
	res := make([]item, 0, len(hosts))
	for _, v := range hosts {
		res = append(res, item{ID: v.ID, Name: v.Name, IP: v.IP, Domain: v.Domain})
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": res, "results": res})
}

func (h *AeroHandler) SourceStatus(w http.ResponseWriter, r *http.Request) {
	st := DetectAeroSource()
	writeJSON(w, 200, map[string]any{"code": 0, "data": st})
}

func (h *AeroHandler) ListTasks(w http.ResponseWriter, r *http.Request) {
	tasks := globalTaskManager.List()
	writeJSON(w, 200, map[string]any{"code": 0, "data": tasks, "results": tasks})
}

func (h *AeroHandler) GetTask(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseUint(idStr, 10, 64)
	if err != nil {
		writeJSON(w, 400, errResp(1002, "invalid task id"))
		return
	}
	task, ok := globalTaskManager.Get(id)
	if !ok {
		writeJSON(w, 404, errResp(1001, "task not found"))
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": task})
}

func (h *AeroHandler) DeleteTask(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, _ := strconv.ParseUint(idStr, 10, 64)
	globalTaskManager.Delete(id)
	writeJSON(w, 200, map[string]any{"code": 0, "message": "deleted"})
}

func (h *AeroHandler) ClearFailed(w http.ResponseWriter, r *http.Request) {
	cnt := globalTaskManager.ClearFailed()
	writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"deleted": cnt}})
}

func parseReqVPSID(r *http.Request) (uint64, error) {
	var raw map[string]any
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		return 0, fmt.Errorf("invalid json: %w", err)
	}
	v, ok := raw["vps_id"]
	if !ok || v == nil {
		return 0, fmt.Errorf("vps_id required")
	}
	switch val := v.(type) {
	case float64:
		if val <= 0 {
			return 0, fmt.Errorf("vps_id must be positive")
		}
		return uint64(val), nil
	case string:
		s := strings.TrimSpace(val)
		if s == "" {
			return 0, fmt.Errorf("vps_id required")
		}
		id, err := strconv.ParseUint(s, 10, 64)
		if err != nil || id == 0 {
			return 0, fmt.Errorf("invalid vps_id string: %s", val)
		}
		return id, nil
	default:
		return 0, fmt.Errorf("vps_id required")
	}
}

// vpsBusy 保证同一台 VPS 同一时刻只有一个安装/卸载任务：并发安装会让节点上写入的管理密钥与中台登记的不一致。
var (
	vpsBusyMu sync.Mutex
	vpsBusy   = map[uint64]bool{}
)

func tryLockVPS(id uint64) bool {
	vpsBusyMu.Lock()
	defer vpsBusyMu.Unlock()
	if vpsBusy[id] {
		return false
	}
	vpsBusy[id] = true
	return true
}

func unlockVPS(id uint64) {
	vpsBusyMu.Lock()
	delete(vpsBusy, id)
	vpsBusyMu.Unlock()
}

func (h *AeroHandler) Install(w http.ResponseWriter, r *http.Request) {
	var req struct {
		VPSID uint64 `json:"vps_id"`
		Port  int    `json:"port"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errResp(1001, "invalid json body: "+err.Error()))
		return
	}
	if req.VPSID == 0 {
		writeJSON(w, 422, errResp(1002, "vps_id required"))
		return
	}
	if req.Port != 0 && (req.Port < 1 || req.Port > 65535) {
		writeJSON(w, 422, errResp(1002, "port must be 1-65535"))
		return
	}
	cred, err := h.svc.store.GetCredentials(req.VPSID)
	if err != nil {
		writeCredentialsError(w, err)
		return
	}
	if !tryLockVPS(req.VPSID) {
		writeJSON(w, http.StatusConflict, errResp(1005, "该主机已有安装/卸载任务在进行"))
		return
	}
	task := globalTaskManager.CreateTask("install", req.VPSID, cred.Name, DefaultInstallSteps())
	go func() {
		defer unlockVPS(req.VPSID)
		RunInstallTask(task.ID, req.VPSID, req.Port, h.svc)
	}()
	writeJSON(w, 201, map[string]any{"code": 0, "data": task})
}

func (h *AeroHandler) Uninstall(w http.ResponseWriter, r *http.Request) {
	vpsID, err := parseReqVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "vps_id required"))
		return
	}
	cred, err := h.svc.store.GetCredentials(vpsID)
	if err != nil {
		writeCredentialsError(w, err)
		return
	}
	if !tryLockVPS(vpsID) {
		writeJSON(w, http.StatusConflict, errResp(1005, "该主机已有安装/卸载任务在进行"))
		return
	}
	task := globalTaskManager.CreateTask("uninstall", vpsID, cred.Name, DefaultUninstallSteps())
	go func() {
		defer unlockVPS(vpsID)
		RunUninstallTask(task.ID, vpsID, h.svc)
	}()
	writeJSON(w, 200, map[string]any{"code": 0, "data": task})
}

func (h *AeroHandler) GetEndpoint(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	if h.svc.eps != nil {
		if ep, ok := h.svc.eps.Get(id); ok {
			writeJSON(w, 200, map[string]any{"code": 0, "data": ep.public()})
			return
		}
	}
	v, err := h.svc.Get(id)
	if err != nil {
		writeJSON(w, 404, errResp(1001, "vps not found"))
		return
	}
	host := v.Domain
	if host == "" {
		host = v.IP
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": EndpointInfo{
		VPSID:     id,
		Name:      v.Name,
		Host:      host,
		Port:      443,
		Installed: false,
	}})
}

func (h *AeroHandler) RefreshEndpoint(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	ep, err := h.svc.RefreshEndpoint(r.Context(), id)
	if err != nil {
		writeJSON(w, 500, errResp(1003, err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": ep.public()})
}

func (h *AeroHandler) Diagnose(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	if r.URL.Query().Get("force") == "true" || r.URL.Query().Get("force") == "1" {
		InvalidateDiagCache(id)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	diag, err := h.svc.Diagnose(ctx, id)
	if err != nil {
		writeJSON(w, 502, errResp(1006, err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": diag})
}

func (h *AeroHandler) RenewCert(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	var req struct {
		Force bool `json:"force"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeJSON(w, http.StatusBadRequest, errResp(1001, "invalid json body: "+err.Error()))
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	res, err := h.svc.RenewCert(ctx, id, req.Force)
	if err != nil {
		writeJSON(w, 502, map[string]any{"code": 1006, "message": err.Error(), "data": res})
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": res})
}

func (h *AeroHandler) RestartEdge(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	res, err := h.svc.RestartEdge(ctx, id)
	if err != nil {
		writeJSON(w, 502, errResp(1006, err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": res})
}

func (h *AeroHandler) SyncSubs(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	if h.svc == nil || h.svc.userStore == nil {
		writeJSON(w, 500, errResp(1004, "user store unavailable"))
		return
	}
	if err := h.svc.SyncAllUsersToVPS(id, h.svc.userStore); err != nil {
		writeJSON(w, 502, map[string]any{"code": 1006, "message": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "message": "synced successfully"})
}

func (h *AeroHandler) BroadcastSubs(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil || h.svc.userStore == nil {
		writeJSON(w, 500, errResp(1004, "user store unavailable"))
		return
	}
	h.svc.BroadcastAllUsersToAllEdges(h.svc.userStore)
	writeJSON(w, 200, map[string]any{"code": 0, "message": "broadcasted successfully"})
}

// SetWarp 切换节点的出站模式（off=VPS 直连、all=接管），经 C13；WARP 客户端由节点上的 aero warp install 安装。旧的 ai 档已取消。
func (h *AeroHandler) SetWarp(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || (req.Mode != "off" && req.Mode != "all") {
		writeJSON(w, 422, errResp(1002, "mode must be off or all (the \"ai\" mode was removed)"))
		return
	}
	st, err := h.svc.SetWarp(r.Context(), id, req.Mode)
	if err != nil {
		writeJSON(w, 502, errResp(1006, err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "data": st})
}

func (h *AeroHandler) CheckPurity(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	res, err := h.svc.ProbePurity(r.Context(), id)
	if err != nil {
		writeJSON(w, 502, errResp(1006, err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{
		"code": 0,
		"data": res,
	})
}

func (h *AeroHandler) GetPurity(w http.ResponseWriter, r *http.Request) {
	id, err := parseVPSID(r)
	if err != nil {
		writeJSON(w, 422, errResp(1002, "invalid vps id"))
		return
	}
	host, err := h.svc.Get(id)
	if err != nil || host == nil {
		writeJSON(w, 404, errResp(1004, "vps not found"))
		return
	}
	data := map[string]any{
		"vps_id":               id,
		"ip_country":           host.IPCountry,
		"purity_score":         host.PurityScore,
		"ai_blocked":           host.AIBlocked,
		"google_clean":         host.GoogleClean,
		"cf_clean":             host.CFClean,
		"is_warp_egress":       host.IsWARPEgress,
		"youtube_loc":          host.YouTubeLoc,
		"gemini_ok":            host.GeminiOK,
		"native_gemini_ok":     host.NativeGeminiOK,
		"is_cn_marked":         host.IsCNMarked,
		"is_region_mismatched": host.IsRegionMismatched,
		"warp_installed":       host.WARPInstalled,
		"warp_running":         host.WARPRunning,
		"warp_gemini_ok":       host.WARPGeminiOK,
		"last_probe_at":        host.LastPurityProbeAt,
	}
	writeJSON(w, 200, map[string]any{
		"code": 0,
		"data": data,
	})
}

// TokenIssuer 返回 C3 签发公钥（管理员接口）：运维据此配置节点 edge.json 的 token_issuers。不返回私钥。
func (h *AeroHandler) TokenIssuer(w http.ResponseWriter, r *http.Request) {
	ti := h.svc.issuer
	if ti == nil {
		writeJSON(w, http.StatusServiceUnavailable, errResp(1011, "token issuer not configured"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": map[string]any{
		"kid":           ti.Kid(),
		"public_key":    ti.PublicKeyBase64(),
		"token_issuers": map[string]string{ti.Kid(): ti.PublicKeyBase64()},
	}})
}

// writeCredentialsError 区分“主机不存在”（404）与“口令解不开”（500），避免运维被误导去查 ID。
func writeCredentialsError(w http.ResponseWriter, err error) {
	if errors.Is(err, errCredentialDecrypt) {
		writeJSON(w, 500, errResp(1003, "vps credentials unavailable: "+err.Error()))
		return
	}
	writeJSON(w, 404, errResp(1001, "vps not found: "+err.Error()))
}
