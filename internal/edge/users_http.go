// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
)

// C13 用户资源的 HTTP 层（ADR-0031 第 3c 块）。只做解析、调用 users_view.go / users_ops.go 的业务函数、映射错误；
// 鉴权（管理密钥或控制台会话 token）与限流在 remoteAdmin.serve 里已经完成，所以控制台与中台调用的是同一批处理函数。

const (
	userBodyLimit  = 4 << 10  // 创建、PATCH、缺省值
	batchBodyLimit = 16 << 10 // 批量：200 个 uid 约 6~8 KiB
)

// decodeStrictN 读取至多 limit 字节的 JSON：拒绝未知字段与尾随内容（契约 additionalProperties: false）。
func decodeStrictN(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil {
		return false
	}
	_, err := dec.Token() // 只允许一个 JSON 值
	return errors.Is(err, io.EOF)
}

// writeUserError 把业务错误写成 problem+json：4xx 带错误说明（业务层的信息不含 token/slug），5xx 只写通用文字并记日志。
func writeUserError(w http.ResponseWriter, err error) {
	status, code := userErrorStatus(err)
	if status >= 500 {
		log.Printf("[ADMIN] users: %v", err)
		writeProblem(w, status, code, "internal error")
		return
	}
	writeProblem(w, status, code, err.Error())
}

func writeBadRequest(w http.ResponseWriter, msg string) {
	writeProblem(w, http.StatusBadRequest, "EDGE_BAD_REQUEST", msg)
}

// setETag 写强校验 ETag（= rev，带双引号）。
func setETag(w http.ResponseWriter, rev int64) {
	w.Header().Set("ETag", `"`+strconv.FormatInt(rev, 10)+`"`)
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// parseUserListQuery 解析列表参数；非法值返回错误（400）。
func parseUserListQuery(r *http.Request) (UserListQuery, error) {
	v := r.URL.Query()
	q := UserListQuery{Q: v.Get("q"), Owner: v.Get("owner"), Status: v.Get("status"), Sort: v.Get("sort"), Order: v.Get("order")}
	parseBool := func(name string) (*bool, error) {
		raw := v.Get(name)
		if raw == "" {
			return nil, nil
		}
		b, err := strconv.ParseBool(raw)
		if err != nil || (raw != "true" && raw != "false") {
			return nil, errors.New(name + " must be true or false")
		}
		return &b, nil
	}
	parseInt := func(name string) (int, error) {
		raw := v.Get(name)
		if raw == "" {
			return 0, nil
		}
		n, err := strconv.Atoi(raw)
		if err != nil {
			return 0, errors.New(name + " must be an integer")
		}
		return n, nil
	}
	var err error
	if q.Online, err = parseBool("online"); err != nil {
		return q, err
	}
	if q.ExpiringSoon, err = parseBool("expiring_soon"); err != nil {
		return q, err
	}
	if q.Exhausted, err = parseBool("exhausted"); err != nil {
		return q, err
	}
	if q.Limit, err = parseInt("limit"); err != nil {
		return q, err
	}
	if q.Offset, err = parseInt("offset"); err != nil {
		return q, err
	}
	return q, nil
}

// serveUsers 处理 /admin/v1/users…、/admin/v1/user-defaults；不是这些路径或方法不支持返回 false（调用方回伪装站）。
func (a *remoteAdmin) serveUsers(w http.ResponseWriter, r *http.Request) bool {
	s := a.s
	p := r.URL.Path
	switch {
	case p == "/admin/v1/users":
		switch r.Method {
		case http.MethodGet:
			q, err := parseUserListQuery(r)
			if err != nil {
				writeBadRequest(w, err.Error())
				return true
			}
			l, err := s.listUsers(q)
			if err != nil {
				writeUserError(w, err)
				return true
			}
			writeAPIJSON(w, l)
		case http.MethodPost:
			var req UserCreate
			if !decodeStrictN(w, r, &req, userBodyLimit) {
				writeBadRequest(w, "malformed request body")
				return true
			}
			u, err := s.createUser(req)
			if err != nil {
				writeUserError(w, err)
				return true
			}
			setETag(w, u.Rev)
			writeJSONStatus(w, http.StatusCreated, u)
		default:
			return false
		}
	case p == "/admin/v1/users/batch" && r.Method == http.MethodPost:
		var req struct {
			Op   string   `json:"op"`
			UIDs []string `json:"uids"`
			Days int      `json:"days"`
		}
		if !decodeStrictN(w, r, &req, batchBodyLimit) {
			writeBadRequest(w, "malformed request body")
			return true
		}
		for _, uid := range req.UIDs {
			if !uidPattern.MatchString(uid) {
				writeBadRequest(w, "uid format")
				return true
			}
		}
		res, err := s.batchUsers(req.Op, req.UIDs, req.Days)
		if err != nil {
			writeUserError(w, err)
			return true
		}
		writeAPIJSON(w, map[string]any{"results": res})
	case p == "/admin/v1/user-defaults":
		switch r.Method {
		case http.MethodGet:
			writeAPIJSON(w, s.userDefaults())
		case http.MethodPut:
			var d UserDefaults // 契约要求五项全给；缺项为 0 会被范围校验拒绝（expire_days、traffic_limit_bytes 的 0 是合法值）
			if !decodeStrictN(w, r, &d, userBodyLimit) {
				writeBadRequest(w, "malformed request body")
				return true
			}
			out, err := s.setUserDefaults(d)
			if err != nil {
				writeUserError(w, err)
				return true
			}
			writeAPIJSON(w, out)
		default:
			return false
		}
	case strings.HasPrefix(p, "/admin/v1/users/"):
		return a.serveUserByUID(w, r, strings.TrimPrefix(p, "/admin/v1/users/"))
	default:
		return false
	}
	return true
}

// serveUserByUID 处理 /admin/v1/users/{uid}[/action]。
func (a *remoteAdmin) serveUserByUID(w http.ResponseWriter, r *http.Request, rest string) bool {
	s := a.s
	uid, action, _ := strings.Cut(rest, "/")
	if !uidPattern.MatchString(uid) {
		return false // 格式不符的路径与不存在的路径一样回伪装站，不区分
	}
	switch {
	case action == "" && r.Method == http.MethodGet:
		u, err := s.getUserWithLink(uid)
		if err != nil {
			writeUserError(w, err)
			return true
		}
		setETag(w, u.Rev)
		writeAPIJSON(w, u)
	case action == "" && r.Method == http.MethodPatch:
		var patch UserPatch
		if !decodeStrictN(w, r, &patch, userBodyLimit) {
			writeBadRequest(w, "malformed request body")
			return true
		}
		v, err := s.updateUser(uid, r.Header.Get("If-Match"), patch)
		if err != nil {
			writeUserError(w, err)
			return true
		}
		setETag(w, v.Rev)
		writeAPIJSON(w, v)
	case action == "" && r.Method == http.MethodDelete:
		if err := s.deleteUser(uid); err != nil {
			writeUserError(w, err)
			return true
		}
		w.WriteHeader(http.StatusNoContent)
	case action == "reset-traffic" && r.Method == http.MethodPost:
		v, err := s.resetTraffic(uid)
		if err != nil {
			writeUserError(w, err)
			return true
		}
		setETag(w, v.Rev)
		writeAPIJSON(w, v)
	case action == "kick" && r.Method == http.MethodPost:
		n, err := s.kickUser(uid)
		if err != nil {
			writeUserError(w, err)
			return true
		}
		writeAPIJSON(w, map[string]int{"kicked": n})
	case action == "rotate-link" && r.Method == http.MethodPost:
		u, err := s.rotateLink(uid)
		if err != nil {
			writeUserError(w, err)
			return true
		}
		setETag(w, u.Rev)
		writeAPIJSON(w, u)
	default:
		return false
	}
	return true
}
