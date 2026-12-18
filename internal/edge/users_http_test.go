// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// httpUsers 在 usersFixture 的完整 Server 上发 HTTP 请求：管理密钥与控制台会话 token 两种凭据走同一批处理函数。
type httpUsers struct {
	*usersFixture
	session string
}

func newHTTPUsers(t *testing.T) *httpUsers {
	t.Helper()
	f := newUsersFixture(t)
	if f.srv.consoleHandler == nil || f.srv.consoleHandler.accounts == nil {
		t.Fatal("console handler not available in fixture")
	}
	if _, _, err := f.srv.consoleHandler.accounts.Init(); err != nil {
		t.Fatal(err)
	}
	acct, err := f.srv.consoleHandler.accounts.Load()
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := f.srv.consoleHandler.sessions.Issue(acct)
	if err != nil {
		t.Fatal(err)
	}
	return &httpUsers{usersFixture: f, session: tok}
}

type hdr map[string]string

func (h *httpUsers) req(method, target, bearer string, body any, headers hdr) *httptest.ResponseRecorder {
	h.t.Helper()
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	r := httptest.NewRequest(method, target, rd)
	r.RemoteAddr = "203.0.113.9:4000"
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, r)
	return rec
}

// ---- 鉴权与范围 ----

func TestAdminV1AcceptsAdminKeyAndSessionToken(t *testing.T) {
	h := newHTTPUsers(t)
	for name, cred := range map[string]string{"admin key": testAdminKey, "session": h.session} {
		if rec := h.req(http.MethodGet, "/admin/v1/users?limit=1", cred, nil, nil); rec.Code != http.StatusOK || isCover(rec) {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
	for name, cred := range map[string]string{"none": "", "wrong key": "wrong-key-wrong-key-wrong-key-wrong", "forged session": "v1.eyJ1IjoieCJ9.AAAA"} {
		if rec := h.req(http.MethodGet, "/admin/v1/users", cred, nil, nil); !isCover(rec) {
			t.Errorf("%s: want camouflage cover, got %d %s", name, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
}

// 伪造的会话形 token 与错误的管理密钥一样计入封禁表；封禁后连正确凭据也只看到伪装站。
func TestForgedSessionTokenCountsTowardBan(t *testing.T) {
	h := newHTTPUsers(t)
	for i := 0; i < 5; i++ {
		r := httptest.NewRequest(http.MethodGet, "/admin/v1/users", nil)
		r.RemoteAddr = "198.51.100.50:1"
		r.Header.Set("Authorization", "Bearer v1.forged"+strconv.Itoa(i)+".sig")
		h.srv.ServeHTTP(httptest.NewRecorder(), r)
	}
	r := httptest.NewRequest(http.MethodGet, "/admin/v1/users", nil)
	r.RemoteAddr = "198.51.100.50:1"
	r.Header.Set("Authorization", "Bearer "+h.session)
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, r)
	if !isCover(rec) {
		t.Fatalf("banned IP with a valid session still served: %d", rec.Code)
	}
}

// 有效的会话 token 不计入失败（浏览器每次请求都带它），反复使用不会被封。
func TestValidSessionTokenNeverBans(t *testing.T) {
	h := newHTTPUsers(t)
	for i := 0; i < 20; i++ {
		if rec := h.req(http.MethodGet, "/admin/v1/users?limit=1", h.session, nil, nil); rec.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
}

// 本节点签发过的会话 token 过期：401 EDGE_SESSION_EXPIRED（让前端回登录页）；伪造者仍看不到这个响应。
func TestExpiredSessionGets401(t *testing.T) {
	h := newHTTPUsers(t)
	real := h.srv.consoleHandler.sessions.now
	h.srv.consoleHandler.sessions.now = func() time.Time { return real().Add(consoleSessionTTL + time.Hour) }
	defer func() { h.srv.consoleHandler.sessions.now = real }()
	rec := h.req(http.MethodGet, "/admin/v1/users", h.session, nil, nil)
	if rec.Code != http.StatusUnauthorized || problemCode(t, rec) != "EDGE_SESSION_EXPIRED" {
		t.Fatalf("expired session: %d %s", rec.Code, rec.Body.String())
	}
}

// 会话 token 无权调用 usage-api（会返回中台用的计量只读密钥）与 restart：403 EDGE_SESSION_SCOPE；管理密钥照常。
func TestSessionTokenScope(t *testing.T) {
	h := newHTTPUsers(t)
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/admin/v1/usage-api"}, {http.MethodPut, "/admin/v1/usage-api"}, {http.MethodPost, "/admin/v1/restart"},
	} {
		rec := h.req(c.method, c.path, h.session, `{"enabled":true}`, nil)
		if rec.Code != http.StatusForbidden || problemCode(t, rec) != "EDGE_SESSION_SCOPE" {
			t.Errorf("%s %s with session: %d %s", c.method, c.path, rec.Code, rec.Body.String())
		}
	}
	select {
	case <-h.srv.restartCh:
		t.Fatal("a session token triggered a restart")
	default:
	}
	if strings.Contains(h.req(http.MethodGet, "/admin/v1/usage-api", h.session, nil, nil).Body.String(), "metering_key") {
		t.Fatal("session token received the metering key")
	}
	if rec := h.req(http.MethodGet, "/admin/v1/usage-api", testAdminKey, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("admin key usage-api: %d", rec.Code)
	}
	for _, p := range []string{"/admin/v1/status", "/admin/v1/purity"} { // 其余接口会话 token 可用
		if rec := h.req(http.MethodGet, p, h.session, nil, nil); rec.Code != http.StatusOK && rec.Code != http.StatusInternalServerError {
			t.Errorf("session on %s: %d", p, rec.Code)
		}
	}
}

// 两种凭据各自限流：中台把管理密钥的额度用完，浏览器的会话仍可用，反之亦然。
func TestSessionAndAdminKeyHaveSeparateRateLimits(t *testing.T) {
	h := newHTTPUsers(t)
	now := time.Now()
	h.srv.remoteAdmin.now = func() time.Time { return now }
	for i := 0; i < remoteAdminRatePerMinute; i++ {
		h.req(http.MethodGet, "/admin/v1/user-defaults", testAdminKey, nil, nil)
	}
	if rec := h.req(http.MethodGet, "/admin/v1/user-defaults", testAdminKey, nil, nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("admin key over limit: %d", rec.Code)
	}
	if rec := h.req(http.MethodGet, "/admin/v1/user-defaults", h.session, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("session must have its own budget: %d", rec.Code)
	}
}

// remote_admin_v1=false 只关闭管理密钥这条入口（中台、机器）；控制台会话 token 仍可用，否则控制台前端整个失效。
func TestRemoteAdminV1OffStillServesConsoleSession(t *testing.T) {
	off := false
	f := newRemoteFixtureCfg(t, t.TempDir(), func(c *ServerConfig) { c.RemoteAdminV1 = &off })
	if _, _, err := f.srv.consoleHandler.accounts.Init(); err != nil {
		t.Fatal(err)
	}
	acct, _ := f.srv.consoleHandler.accounts.Load()
	tok, _, err := f.srv.consoleHandler.sessions.Issue(acct)
	if err != nil {
		t.Fatal(err)
	}
	if rec := f.do(http.MethodGet, "/admin/v1/users", testAdminKey, nil); !isCover(rec) {
		t.Fatalf("admin key must be rejected when remote_admin_v1=false: %d", rec.Code)
	}
	if rec := f.do(http.MethodGet, "/admin/v1/users", tok, nil); rec.Code != http.StatusOK || isCover(rec) {
		t.Fatalf("session must still work: %d", rec.Code)
	}
}

// ---- 用户资源 ----

func TestUsersListAndDetailOverHTTP(t *testing.T) {
	h := newHTTPUsers(t)
	rec := h.req(http.MethodGet, "/admin/v1/users?limit=200", testAdminKey, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{`"slug"`, `"sub_url"`, `"token"`, "tok-alice", "alice111111", "sub-token"} {
		if strings.Contains(body, secret) {
			t.Fatalf("list leaks %s", secret)
		}
	}
	var l UserList
	if err := json.Unmarshal(rec.Body.Bytes(), &l); err != nil || l.Total != 9 || l.Summary.Total != 9 || len(l.Items) != 9 {
		t.Fatalf("list body: %v %+v", err, l.Summary)
	}
	// 筛选参数
	if rec = h.req(http.MethodGet, "/admin/v1/users?owner=sub&status=active&online=true&sort=online_sessions&order=desc", h.session, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("filtered list: %d", rec.Code)
	}
	// 详情：local 带 slug 与 sub_url + ETag；sub 没有
	alice := h.uid("alice")
	rec = h.req(http.MethodGet, "/admin/v1/users/"+alice, h.session, nil, nil)
	var d UserWithLink
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil || rec.Code != 200 || d.Slug != "alice111111" || !strings.Contains(d.SubURL, "/sub/alice111111") ||
		rec.Header().Get("ETag") != `"`+strconv.FormatInt(d.Rev, 10)+`"` {
		t.Fatalf("detail: %d %+v etag=%q", rec.Code, d, rec.Header().Get("ETag"))
	}
	rec = h.req(http.MethodGet, "/admin/v1/users/u_aaaaaa-1", testAdminKey, nil, nil)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), `"slug"`) || strings.Contains(rec.Body.String(), `"username"`) {
		t.Fatalf("sub detail: %d %s", rec.Code, rec.Body.String())
	}
	if rec = h.req(http.MethodGet, "/admin/v1/users/edge_ffffffffffffffff", testAdminKey, nil, nil); rec.Code != 404 || problemCode(t, rec) != "EDGE_USER_NOT_FOUND" {
		t.Fatalf("missing: %d %s", rec.Code, rec.Body.String())
	}
}

func TestUsersListQueryErrorsAndUnsupportedMethods(t *testing.T) {
	h := newHTTPUsers(t)
	for _, q := range []string{"limit=abc", "limit=0x", "limit=201", "online=yes", "expiring_soon=1", "sort=slug", "order=up", "owner=x", "status=gone", "offset=-1"} {
		rec := h.req(http.MethodGet, "/admin/v1/users?"+q, testAdminKey, nil, nil)
		if rec.Code != http.StatusBadRequest || problemCode(t, rec) != "EDGE_BAD_REQUEST" {
			t.Errorf("?%s: %d %s", q, rec.Code, rec.Body.String())
		}
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPut, "/admin/v1/users"}, {http.MethodDelete, "/admin/v1/users"}, {http.MethodPost, "/admin/v1/users/" + h.uid("alice")},
		{http.MethodGet, "/admin/v1/users/" + h.uid("alice") + "/kick"}, {http.MethodPost, "/admin/v1/users/bad"}, {http.MethodGet, "/admin/v1/users/" + h.uid("alice") + "/nope"},
		{http.MethodGet, "/admin/v1/users/batch"}, {http.MethodDelete, "/admin/v1/user-defaults"},
	} {
		if rec := h.req(c.method, c.path, testAdminKey, nil, nil); !isCover(rec) {
			t.Errorf("%s %s: want cover, got %d", c.method, c.path, rec.Code)
		}
	}
}

func TestUsersCreateOverHTTP(t *testing.T) {
	h := newHTTPUsers(t)
	rec := h.req(http.MethodPost, "/admin/v1/users", h.session, `{"username":"httpuser","max_devices":2}`, nil)
	var u UserWithLink
	if err := json.Unmarshal(rec.Body.Bytes(), &u); err != nil || rec.Code != http.StatusCreated || u.Username != "httpuser" || u.MaxDevices != 2 ||
		!strings.Contains(u.SubURL, u.Slug) || rec.Header().Get("ETag") == "" {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	if rec = h.req(http.MethodPost, "/admin/v1/users", testAdminKey, `{"username":"HTTPUSER"}`, nil); rec.Code != 409 || problemCode(t, rec) != "EDGE_USER_EXISTS" {
		t.Fatalf("duplicate: %d %s", rec.Code, rec.Body.String())
	}
	for name, body := range map[string]string{
		"unknown field": `{"username":"okname","bw_bps":1}`, "trailing json": `{"username":"okname"}{"x":1}`, "not json": `nope`, "empty": ``,
		"bad username": `{"username":"x"}`, "wrong type": `{"username":5}`,
	} {
		if rec = h.req(http.MethodPost, "/admin/v1/users", testAdminKey, body, nil); rec.Code != 400 || problemCode(t, rec) != "EDGE_BAD_REQUEST" {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if rec = h.req(http.MethodPost, "/admin/v1/users", testAdminKey, `{"username":"big`+strings.Repeat("a", 5000)+`"}`, nil); rec.Code != 400 {
		t.Errorf("oversized body: %d", rec.Code)
	}
}

func TestUsersPatchOverHTTP(t *testing.T) {
	h := newHTTPUsers(t)
	u := h.mustCreate(UserCreate{Username: "patchhttp"})
	path := "/admin/v1/users/" + u.UID
	if rec := h.req(http.MethodPatch, path, h.session, `{"max_devices":4}`, nil); rec.Code != 428 || problemCode(t, rec) != "EDGE_PRECONDITION_REQUIRED" {
		t.Fatalf("no If-Match: %d %s", rec.Code, rec.Body.String())
	}
	if rec := h.req(http.MethodPatch, path, h.session, `{"max_devices":4}`, hdr{"If-Match": `"999"`}); rec.Code != 412 || problemCode(t, rec) != "EDGE_PRECONDITION_FAILED" {
		t.Fatalf("stale If-Match: %d %s", rec.Code, rec.Body.String())
	}
	rec := h.req(http.MethodPatch, path, h.session, `{"max_devices":4,"enabled":false}`, hdr{"If-Match": `"` + strconv.FormatInt(u.Rev, 10) + `"`})
	var v UserView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != 200 || v.MaxDevices != 4 || v.Enabled || v.Rev != u.Rev+1 ||
		rec.Header().Get("ETag") != `"`+strconv.FormatInt(u.Rev+1, 10)+`"` {
		t.Fatalf("patch: %d %s etag=%q", rec.Code, rec.Body.String(), rec.Header().Get("ETag"))
	}
	if strings.Contains(rec.Body.String(), `"slug"`) {
		t.Fatal("PATCH response must not carry the subscription code")
	}
	for name, c := range map[string]struct {
		body string
		code int
	}{
		"unknown field": {`{"slug":"x"}`, 400}, "bw_bps removed": {`{"bw_bps":5}`, 400}, "empty object": {`{}`, 400},
		"bad range": {`{"max_devices":99}`, 400}, "name taken": {`{"username":"ALICE"}`, 409},
	} {
		if rec = h.req(http.MethodPatch, path, h.session, c.body, hdr{"If-Match": "*"}); rec.Code != c.code {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if rec = h.req(http.MethodPatch, "/admin/v1/users/u_aaaaaa-1", testAdminKey, `{"enabled":false}`, hdr{"If-Match": "*"}); rec.Code != 403 || problemCode(t, rec) != "EDGE_USER_NOT_OWNED" {
		t.Fatalf("sub user: %d %s", rec.Code, rec.Body.String())
	}
	if rec = h.req(http.MethodPatch, "/admin/v1/users/edge_ffffffffffffffff", testAdminKey, `{"enabled":false}`, hdr{"If-Match": "*"}); rec.Code != 404 {
		t.Fatalf("unknown: %d", rec.Code)
	}
}

func TestUsersActionsOverHTTP(t *testing.T) {
	h := newHTTPUsers(t)
	alice, erin := h.uid("alice"), h.uid("erin1")
	// kick
	rec := h.req(http.MethodPost, "/admin/v1/users/"+alice+"/kick", h.session, nil, nil)
	var k struct{ Kicked int }
	if err := json.Unmarshal(rec.Body.Bytes(), &k); err != nil || rec.Code != 200 || k.Kicked != 2 {
		t.Fatalf("kick: %d %s", rec.Code, rec.Body.String())
	}
	if rec = h.req(http.MethodPost, "/admin/v1/users/u_aaaaaa-1/kick", testAdminKey, nil, nil); rec.Code != 200 {
		t.Fatalf("kick sub: %d", rec.Code)
	}
	// reset-traffic
	rec = h.req(http.MethodPost, "/admin/v1/users/"+erin+"/reset-traffic", testAdminKey, nil, nil)
	var v UserView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != 200 || v.TrafficUsedBytes == nil || *v.TrafficUsedBytes != 0 {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body.String())
	}
	if rec = h.req(http.MethodPost, "/admin/v1/users/u_aaaaaa-1/reset-traffic", testAdminKey, nil, nil); rec.Code != 403 {
		t.Fatalf("reset sub: %d", rec.Code)
	}
	// rotate-link
	u := h.mustCreate(UserCreate{Username: "rotatehttp"})
	rec = h.req(http.MethodPost, "/admin/v1/users/"+u.UID+"/rotate-link", h.session, nil, nil)
	var w UserWithLink
	if err := json.Unmarshal(rec.Body.Bytes(), &w); err != nil || rec.Code != 200 || w.Slug == u.Slug || !strings.Contains(w.SubURL, w.Slug) || w.UID != u.UID {
		t.Fatalf("rotate: %d %s", rec.Code, rec.Body.String())
	}
	// delete
	if rec = h.req(http.MethodDelete, "/admin/v1/users/"+u.UID, h.session, nil, nil); rec.Code != 204 || rec.Body.Len() != 0 {
		t.Fatalf("delete: %d %q", rec.Code, rec.Body.String())
	}
	if rec = h.req(http.MethodDelete, "/admin/v1/users/"+u.UID, h.session, nil, nil); rec.Code != 404 {
		t.Fatalf("delete again: %d", rec.Code)
	}
	if rec = h.req(http.MethodDelete, "/admin/v1/users/u_aaaaaa-1", testAdminKey, nil, nil); rec.Code != 403 {
		t.Fatalf("delete sub: %d", rec.Code)
	}
}

func TestUsersBatchOverHTTP(t *testing.T) {
	h := newHTTPUsers(t)
	a := h.mustCreate(UserCreate{Username: "bathttp1"})
	body, _ := json.Marshal(map[string]any{"op": "disable", "uids": []string{a.UID, "u_aaaaaa-1", "edge_ffffffffffffffff"}})
	rec := h.req(http.MethodPost, "/admin/v1/users/batch", h.session, string(body), nil)
	var out struct{ Results []BatchResult }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 || len(out.Results) != 3 ||
		!out.Results[0].OK || out.Results[1].Code != "EDGE_USER_NOT_OWNED" || out.Results[2].Code != "EDGE_USER_NOT_FOUND" {
		t.Fatalf("batch: %d %s", rec.Code, rec.Body.String())
	}
	for name, b := range map[string]string{
		"bad op": `{"op":"explode","uids":["edge_aaaaaaaaaaaaaaaa"]}`, "uid format": `{"op":"enable","uids":["x"]}`, "empty uids": `{"op":"enable","uids":[]}`,
		"unknown field": `{"op":"enable","uids":["edge_aaaaaaaaaaaaaaaa"],"x":1}`, "extend no days": `{"op":"extend","uids":["edge_aaaaaaaaaaaaaaaa"]}`,
		"duplicate": `{"op":"enable","uids":["edge_aaaaaaaaaaaaaaaa","edge_aaaaaaaaaaaaaaaa"]}`,
	} {
		if rec = h.req(http.MethodPost, "/admin/v1/users/batch", testAdminKey, b, nil); rec.Code != 400 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	// 200 个 uid 的批量请求在 16 KiB 内
	uids := make([]string, 200)
	for i := range uids {
		uids[i] = "edge_" + strings.Repeat("a", 15) + strconv.Itoa(100+i)
	}
	big, _ := json.Marshal(map[string]any{"op": "enable", "uids": uids})
	if rec = h.req(http.MethodPost, "/admin/v1/users/batch", testAdminKey, string(big), nil); rec.Code != 200 {
		t.Fatalf("200-uid batch: %d (%d bytes)", rec.Code, len(big))
	}
}

func TestUserDefaultsOverHTTP(t *testing.T) {
	h := newHTTPUsers(t)
	rec := h.req(http.MethodGet, "/admin/v1/user-defaults", h.session, nil, nil)
	var d UserDefaults
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil || d != builtinUserDefaults() {
		t.Fatalf("get: %d %s", rec.Code, rec.Body.String())
	}
	want := UserDefaults{ExpireDays: 30, TrafficLimitBytes: 1 << 30, MaxDevices: 5, ExpiringDays: 10, ExhaustingPercent: 90}
	rec = h.req(http.MethodPut, "/admin/v1/user-defaults", h.session, want, nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil || rec.Code != 200 || d != want || h.srv.userDefaults() != want {
		t.Fatalf("put: %d %s", rec.Code, rec.Body.String())
	}
	for name, b := range map[string]string{"partial": `{"max_devices":3}`, "range": `{"expire_days":1,"traffic_limit_bytes":0,"max_devices":3,"expiring_days":7,"exhausting_percent":100}`, "unknown": `{"x":1}`} {
		if rec = h.req(http.MethodPut, "/admin/v1/user-defaults", testAdminKey, b, nil); rec.Code != 400 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if h.srv.userDefaults() != want {
		t.Fatal("a rejected PUT changed the defaults")
	}
}

// remote_admin_v1=false（管理密钥入口关闭）时，伪造的会话形 token 与任何错误的 Bearer 仍计入封禁表（与 /console/api 一致）。
func TestForgedTokensCountTowardBanWhenAdminKeyEntryOff(t *testing.T) {
	off := false
	f := newRemoteFixtureCfg(t, t.TempDir(), func(c *ServerConfig) { c.RemoteAdminV1 = &off })
	ip := "198.51.100.77"
	for i := 0; i < 5; i++ {
		r := httptest.NewRequest(http.MethodGet, "/admin/v1/users", nil)
		r.RemoteAddr = ip + ":1"
		r.Header.Set("Authorization", "Bearer v1.forged"+strconv.Itoa(i)+".sig")
		f.srv.ServeHTTP(httptest.NewRecorder(), r)
	}
	if !f.srv.quicServer.AuthJail().IsBanned(ip) {
		t.Fatal("5 forged tokens must ban the IP even when the admin-key entry is off")
	}
}

// 过期会话的 401 带 Cache-Control: no-store。
func TestExpiredSession401IsNotCacheable(t *testing.T) {
	h := newHTTPUsers(t)
	real := h.srv.consoleHandler.sessions.now
	h.srv.consoleHandler.sessions.now = func() time.Time { return real().Add(consoleSessionTTL + time.Hour) }
	defer func() { h.srv.consoleHandler.sessions.now = real }()
	rec := h.req(http.MethodGet, "/admin/v1/users", h.session, nil, nil)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expired session: %d Cache-Control=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
}

// PATCH 里值为 null 的字段等同于不传：classes:null 不清空 classes，只有 [] 才清空。
func TestPatchNullFieldMeansUnchanged(t *testing.T) {
	h := newHTTPUsers(t)
	u := h.mustCreate(UserCreate{Username: "nullpatch", Classes: []string{"default", "ai"}})
	path := "/admin/v1/users/" + u.UID
	rec := h.req(http.MethodPatch, path, testAdminKey, `{"classes":null,"max_devices":4}`, hdr{"If-Match": "*"})
	var v UserView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != 200 || len(v.Classes) != 2 || v.MaxDevices != 4 {
		t.Fatalf("classes:null must leave classes alone: %d %s", rec.Code, rec.Body.String())
	}
	rec = h.req(http.MethodPatch, path, testAdminKey, `{"classes":[]}`, hdr{"If-Match": "*"})
	var cleared UserView // 新变量：响应里 classes 为空时被省略，复用旧变量会保留旧值
	if err := json.Unmarshal(rec.Body.Bytes(), &cleared); err != nil || rec.Code != 200 || len(cleared.Classes) != 0 {
		t.Fatalf("classes:[] must clear: %d %s", rec.Code, rec.Body.String())
	}
}
