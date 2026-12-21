// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2025 Aero AI System

package edge

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"
)

var (
	Version  = "2.1.6"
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
	Servers           []SubServer `json:"servers"`
	Subs              []UserSub   `json:"subs"`
}

func (r *upsertSubsAdminReq) UnmarshalJSON(data []byte) error {
	type Alias upsertSubsAdminReq
	aux := struct {
		*Alias
		CamelExpireAt     int64 `json:"expireAt"`
		CamelTrafficLimit int64 `json:"trafficLimitBytes"`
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
	return nil
}

// skippedSub 是推送里被跳过的一条（不是整批失败）。
type skippedSub struct {
	Slug   string `json:"slug"`
	Reason string `json:"reason"` // token_retired
}

func (h *AdminHandler) handleUpsertSubs(w http.ResponseWriter, r *http.Request) {
	if h.subStore == nil {
		http.Error(w, "subscription store unavailable", http.StatusServiceUnavailable)
		return
	}
	defer h.subStore.lockUserOps()() // 与新用户接口同一把锁：读旧 token → 写入 → 撤销旧 token 不能被 PATCH 等交错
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
	// 凭据冲突也整批先校验（不能前几条已落库、后一条才 400）：与主人 token 同字符串、与别的用户（含本批里的别人）同 token。
	batchTokens := make(map[string]string, len(toProcess))
	skip := make(map[int]bool)
	var skipped []skippedSub
	for i, item := range toProcess {
		if item.Slug == "" {
			continue
		}
		if err := validateUserSub(item, time.Now()); err != nil { // 字段范围也整批先校验，不部分写入
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if item.Token == "" {
			continue
		}
		if h.tokenStore != nil && h.tokenStore.HasOwnerToken(item.Token) {
			http.Error(w, "token collides with an owner token", http.StatusBadRequest)
			return
		}
		// 已退役的 token（该用户在节点上被换过订阅码，中台还不知道）：只跳过这一条并在响应里报告，其余用户照常同步。
		// 整批 400 的话，中台按 500 人一页推送且遇错即停，一个被换码的用户会让它之后的所有用户都同步不上（续费、新建都不生效）。
		retired, rerr := h.subStore.ndb.checkRetiredToken(item.Token)
		if rerr != nil { // 读不出来不能当作“没退役”放行，也不能当作“已退役”静默跳过
			log.Printf("[EDGE] [ERROR] read retired tokens: %v", rerr)
			http.Error(w, "retired token lookup failed", http.StatusInternalServerError)
			return
		}
		if retired {
			skip[i] = true
			skipped = append(skipped, skippedSub{Slug: item.Slug, Reason: "token_retired"})
			log.Printf("[EDGE] [WARN] /admin/subs: skip user %q: its token was retired by a link rotation on this node (the center still pushes the old token)", item.Username)
			continue
		}
		if h.subStore.tokenUsedByOther(item.Token, item.Slug) {
			http.Error(w, "token already belongs to another user", http.StatusBadRequest)
			return
		}
		if other, dup := batchTokens[item.Token]; dup && other != item.Slug {
			http.Error(w, "duplicate token in request", http.StatusBadRequest)
			return
		}
		batchTokens[item.Token] = item.Slug
	}

	synced := 0
	for i, item := range toProcess {
		if item.Slug == "" || skip[i] {
			continue
		}
		// 同 slug 换 token 是合法的（中台续费/重置）；记下旧 token，新订阅落盘并挂载成功后撤销，
		// 否则旧 token 在界面删不掉且长期有效。
		oldToken := ""
		if prev, ok := h.subStore.GetUserSub(item.Slug); ok {
			oldToken = prev.Token
		}
		if err := h.subStore.PushUserSub(item); err != nil {
			if errors.Is(err, errInvalidUserField) {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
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
		}
		if oldToken != "" && oldToken != item.Token { // 换 token（含推送清空 token）：旧 token 立即撤销，不留到重启
			h.revokeToken(oldToken)
		}
		synced++
	}
	resp := map[string]any{"ok": true, "synced_count": synced}
	if len(skipped) > 0 {
		resp["skipped"] = skipped
	}
	writeJSON(w, resp)
}

// mountSubToken 按订阅到期时间挂载或移除用户 token。ExpireAt 为 0 表示不限期，
// 沿用一年有效期（启动时 Ensure 会续期）。
func (h *AdminHandler) mountSubToken(item UserSub) error {
	now := time.Now()
	if item.ExpireAt > 0 && item.ExpireAt <= now.Unix() {
		h.revokeToken(item.Token)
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

// revokeToken 撤销用户 token（用户 token 不落库，只改内存；不会失败）。
func (h *AdminHandler) revokeToken(token string) {
	if h.tokenStore != nil {
		h.tokenStore.RemoveUser(token)
		return
	}
	if h.validator != nil {
		h.validator.RemoveToken(token)
	}
}

func (h *AdminHandler) handleDeleteSub(w http.ResponseWriter, r *http.Request) {
	if h.subStore == nil {
		http.Error(w, "subscription store unavailable", http.StatusServiceUnavailable)
		return
	}
	defer h.subStore.lockUserOps()()
	slug := r.URL.Query().Get("slug")
	if slug == "" {
		http.Error(w, "slug required", http.StatusBadRequest)
		return
	}
	sub, had := h.subStore.GetUserSub(slug)
	// 先删用户行（库）：失败则整体不变（token 仍有效、用户仍在）。用户 token 由用户行推导，行没了就撤销内存里的 token；
	// 反过来先撤 token 再删行，删行失败会留下“用户在、token 被撤”的半状态，重启后 token 又被推导回来。
	if err := h.subStore.DeleteUserSub(slug); err != nil {
		http.Error(w, "delete failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if had && sub.Token != "" {
		h.revokeToken(sub.Token)
	}
	writeJSON(w, map[string]any{"ok": true, "deleted_slug": slug})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
