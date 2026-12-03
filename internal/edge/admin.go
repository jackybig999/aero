// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2025 Aero AI System

package edge

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

var (
	Version  = "1.8.3"
	Protocol = "aero/3.0"
	APILevel = 3
)

// AdminHandler handles /admin/* management endpoints
type AdminHandler struct {
	adminKey   string
	validator  *Validator
	tokenStore *TokenStore
	subStore   *SubStore
}

// NewAdminHandler 创建旧管理接口处理器（只剩 /admin/subs）。
func NewAdminHandler(key string, v *Validator, ts *TokenStore, ss *SubStore) *AdminHandler {
	return &AdminHandler{adminKey: strings.TrimSpace(key), validator: v, tokenStore: ts, subStore: ss}
}

func (h *AdminHandler) adminOK(r *http.Request) bool {
	// 只接受 Authorization: Bearer <key>，两侧均 TrimSpace；空密钥直接拒绝。
	expected := strings.TrimSpace(h.adminKey)
	if expected == "" {
		return false
	}
	tok, ok := bearerToken(r)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1
}

// TryServe processes /admin/* requests. Returns false if path does not start with /admin.
func (h *AdminHandler) TryServe(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/admin") {
		return false
	}
	if !h.adminOK(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return true
	}

	// 旧管理接口只保留订阅注入（签名 token 过渡期结束后删除）；其余由 C13 /admin/v1/* 取代。
	switch {
	case r.URL.Path == "/admin/subs" && r.Method == http.MethodGet:
		h.handleListSubs(w)
	case r.URL.Path == "/admin/subs" && r.Method == http.MethodPost:
		h.handleUpsertSubs(w, r)
	case r.URL.Path == "/admin/subs" && r.Method == http.MethodDelete:
		h.handleDeleteSub(w, r)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
	return true
}

func (h *AdminHandler) handleListSubs(w http.ResponseWriter) {
	if h.subStore == nil {
		writeJSON(w, map[string]any{"subs": []any{}, "count": 0, "admin_sub": ""})
		return
	}
	subs := h.subStore.ListUserSubs()
	adminSub := ""
	if slug := h.subStore.AdminSlug(); slug != "" {
		adminSub = "/sub/" + slug
	}
	writeJSON(w, map[string]any{
		"subs":      subs,
		"count":     len(subs),
		"admin_sub": adminSub,
	})
}

type upsertSubsAdminReq struct {
	Username          string      `json:"username"`
	Slug              string      `json:"slug"`
	Token             string      `json:"token"`
	ExpireAt          int64       `json:"expire_at"`
	TrafficLimitBytes int64       `json:"traffic_limit_bytes"`
	TrafficUsedBytes  int64       `json:"traffic_used_bytes"`
	Servers           []SubServer `json:"servers"`
	Subs              []UserSub   `json:"subs"`
}

func (r *upsertSubsAdminReq) UnmarshalJSON(data []byte) error {
	type Alias upsertSubsAdminReq
	aux := struct {
		*Alias
		CamelExpireAt     int64 `json:"expireAt"`
		CamelTrafficLimit int64 `json:"trafficLimitBytes"`
		CamelTrafficUsed  int64 `json:"trafficUsedBytes"`
	}{
		Alias: (*Alias)(r),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if r.ExpireAt == 0 && aux.CamelExpireAt != 0 {
		r.ExpireAt = aux.CamelExpireAt
	}
	if r.TrafficLimitBytes == 0 && aux.CamelTrafficLimit != 0 {
		r.TrafficLimitBytes = aux.CamelTrafficLimit
	}
	if r.TrafficUsedBytes == 0 && aux.CamelTrafficUsed != 0 {
		r.TrafficUsedBytes = aux.CamelTrafficUsed
	}
	return nil
}

func (h *AdminHandler) handleUpsertSubs(w http.ResponseWriter, r *http.Request) {
	if h.subStore == nil {
		http.Error(w, "subscription store unavailable", http.StatusServiceUnavailable)
		return
	}
	var req upsertSubsAdminReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
		return
	}
	toProcess := req.Subs
	if req.Slug != "" {
		toProcess = append(toProcess, UserSub{
			Username:          req.Username,
			Slug:              req.Slug,
			Token:             req.Token,
			ExpireAt:          req.ExpireAt,
			TrafficLimitBytes: req.TrafficLimitBytes,
			TrafficUsedBytes:  req.TrafficUsedBytes,
			Servers:           req.Servers,
		})
	}
	if len(toProcess) == 0 {
		http.Error(w, "no subscriptions provided", http.StatusBadRequest)
		return
	}

	// 信任边界：slug / 用户名只允许安全字符，整批先校验，避免部分写入
	for _, item := range toProcess {
		if item.Slug == "" {
			continue
		}
		if !validSubSlug(item.Slug) || (item.Username != "" && !validUsernameRegex.MatchString(item.Username)) {
			http.Error(w, "invalid slug or username", http.StatusBadRequest)
			return
		}
	}

	synced := 0
	for _, item := range toProcess {
		if item.Slug == "" {
			continue
		}
		// 同 slug 换 token 是合法的（中台续费/重置）；记下旧 token，新订阅落盘并挂载成功后撤销，
		// 否则旧 token 在界面删不掉且长期有效。
		oldToken := ""
		if prev, ok := h.subStore.GetUserSub(item.Slug); ok {
			oldToken = prev.Token
		}
		if err := h.subStore.UpsertUserSub(item); err != nil {
			http.Error(w, "upsert failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		// 挂载 token：有效期与订阅到期时间一致；订阅已过期则移除 token（在线会话由
		// token 执行器断开），不得挂载成长期 token。
		if item.Token != "" {
			if err := h.mountSubToken(item); err != nil {
				http.Error(w, "mount token failed: "+err.Error(), http.StatusInternalServerError)
				return
			}
			if oldToken != "" && oldToken != item.Token {
				if err := h.revokeToken(oldToken); err != nil {
					http.Error(w, "revoke old token failed: "+err.Error(), http.StatusInternalServerError)
					return
				}
			}
		}
		synced++
	}
	writeJSON(w, map[string]any{"ok": true, "synced_count": synced})
}

// mountSubToken 按订阅到期时间挂载或移除用户 token。ExpireAt 为 0 表示不限期，
// 沿用一年有效期（启动时 Ensure 会续期）。
func (h *AdminHandler) mountSubToken(item UserSub) error {
	now := time.Now()
	if item.ExpireAt > 0 && item.ExpireAt <= now.Unix() {
		if h.tokenStore != nil {
			return h.tokenStore.Remove(item.Token)
		}
		if h.validator != nil {
			h.validator.RemoveToken(item.Token)
		}
		return nil
	}
	ttl := 365 * 24 * time.Hour
	if item.ExpireAt > 0 {
		ttl = time.Unix(item.ExpireAt, 0).Sub(now)
	}
	label := "user:" + item.Username
	if item.Username == "" {
		label = "user:" + item.Slug
	}
	if h.tokenStore != nil {
		_, err := h.tokenStore.AddReturn(item.Token, label, ttl)
		return err
	}
	if h.validator != nil {
		h.validator.AddToken(item.Token, label, ttl)
	}
	return nil
}

// revokeToken 撤销 token：优先走持久化存储（写盘失败返回错误且内存已回滚），否则只改内存校验器。
func (h *AdminHandler) revokeToken(token string) error {
	if h.tokenStore != nil {
		return h.tokenStore.Remove(token)
	}
	if h.validator != nil {
		h.validator.RemoveToken(token)
	}
	return nil
}

func (h *AdminHandler) handleDeleteSub(w http.ResponseWriter, r *http.Request) {
	if h.subStore == nil {
		http.Error(w, "subscription store unavailable", http.StatusServiceUnavailable)
		return
	}
	slug := r.URL.Query().Get("slug")
	if slug == "" {
		http.Error(w, "slug required", http.StatusBadRequest)
		return
	}
	if sub, ok := h.subStore.GetUserSub(slug); ok && sub.Token != "" {
		// token 撤销失败（落盘错误）时不删订阅，否则重启后被删 token 复活
		if err := h.revokeToken(sub.Token); err != nil {
			http.Error(w, "revoke token failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if err := h.subStore.DeleteUserSub(slug); err != nil {
		http.Error(w, "delete failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "deleted_slug": slug})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
