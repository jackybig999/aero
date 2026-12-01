// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const subAuthTestToken = "aero_sub_auth_regression_master_token"

func bindTestAdminAccount(t *testing.T, dir string, store *SubStore) string {
	t.Helper()
	accts := OpenAdminAccountStore(dir)
	user, _, err := accts.Init()
	if err != nil {
		t.Fatalf("Init admin account: %v", err)
	}
	store.SetAdminAccountSource(accts)
	return user
}

func newSubAuthTestHandler(t *testing.T) (*SubHandler, *SubStore) {
	t.Helper()
	dir := t.TempDir()
	store, _, err := BootstrapSubscription(ServerConfig{
		DataDir:                    dir,
		Listen:                     ":443",
		Domain:                     "edge.aero.test",
		Token:                      subAuthTestToken,
		AllowSelfSignedCertForTest: true,
	}, nil)
	if err != nil {
		t.Fatalf("BootstrapSubscription: %v", err)
	}
	user := bindTestAdminAccount(t, dir, store)
	slug := store.AdminSlug()
	if !strings.HasPrefix(slug, user) || len(slug) != len(user)+3 {
		t.Fatalf("unexpected AdminSlug %q for admin %q", slug, user)
	}
	return &SubHandler{Store: store}, store
}

func subAuthGet(t *testing.T, h *SubHandler, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://edge.aero.test"+path, nil)
	req.RemoteAddr = "203.0.113.9:40000"
	rec := httptest.NewRecorder()
	if !h.TryServe(rec, req) {
		t.Fatalf("TryServe(%s) did not handle a /sub/ path", path)
	}
	return rec
}

// 回归：匿名请求 /sub/admin 曾返回 200 并带出主 token（2026-11-10 审查 P0-1）。
func TestSubAdminAnonymousRequestIsNotFoundAndLeaksNoToken(t *testing.T) {
	h, _ := newSubAuthTestHandler(t)
	rec := subAuthGet(t, h, "/sub/admin")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /sub/admin status = %d, want 404", rec.Code)
	}
	if strings.Contains(rec.Body.String(), subAuthTestToken) {
		t.Fatal("GET /sub/admin response leaks the primary token")
	}
}

// 匿名探测 /sub/admin 与任意不存在的路径必须不可区分。
func TestSubAdminAnonymousResponseMatchesUnknownPath(t *testing.T) {
	h, _ := newSubAuthTestHandler(t)
	admin := subAuthGet(t, h, "/sub/admin")
	unknown := subAuthGet(t, h, "/sub/doesnotexist0000")
	if admin.Code != unknown.Code || admin.Body.String() != unknown.Body.String() {
		t.Fatalf("/sub/admin (%d %q) distinguishable from unknown path (%d %q)",
			admin.Code, admin.Body.String(), unknown.Code, unknown.Body.String())
	}
}

// 管理员订阅经 /sub/{admin}{3random} 获取永久、不限量文档。
func TestSubAdminSecretPathServesUnlimitedAdminDocument(t *testing.T) {
	h, store := newSubAuthTestHandler(t)
	rec := subAuthGet(t, h, "/sub/"+store.AdminSlug())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sub/{adminSlug} status = %d, want 200", rec.Code)
	}
	body, err := io.ReadAll(rec.Result().Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var doc SubDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("unmarshal admin document: %v", err)
	}
	if doc.UserID != "admin" || doc.ExpireAt != 0 || doc.TrafficLimitBytes != 0 {
		t.Fatalf("admin document = userId %q expireAt %d limit %d", doc.UserID, doc.ExpireAt, doc.TrafficLimitBytes)
	}
	if len(doc.Servers) == 0 || doc.Servers[0].Token != subAuthTestToken {
		t.Fatal("admin document must carry the primary token")
	}
}

// expectedAdminSubPath 是已鉴权管理接口应返回的管理员订阅路径；未初始化时为空。
func expectedAdminSubPath(store *SubStore) string {
	if store == nil {
		return ""
	}
	slug := store.AdminSlug()
	if slug == "" {
		return ""
	}
	return "/sub/" + slug
}

func TestSubFormsOnlyUser6AndAdmin3_Q31(t *testing.T) {
	dir := t.TempDir()
	store, _, err := BootstrapSubscription(ServerConfig{
		DataDir:                    dir,
		Listen:                     ":443",
		Domain:                     "edge.aero.test",
		Token:                      subAuthTestToken,
		AllowSelfSignedCertForTest: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	accts := OpenAdminAccountStore(dir)
	store.SetAdminAccountSource(accts)
	h := &SubHandler{Store: store}

	// ① 无账号时 AdminSlug() 为空且 /sub/* 管理员分支 404（包括空 slug）
	if got := store.AdminSlug(); got != "" {
		t.Fatalf("AdminSlug without account = %q, want empty", got)
	}
	for _, p := range []string{"/sub/", "/sub/anything", "/sub/admin", "/sub/0123456789abcdef0123456789abcdef"} {
		if rec := subAuthGet(t, h, p); rec.Code != http.StatusNotFound {
			t.Fatalf("%s without admin account = %d, want 404", p, rec.Code)
		}
	}

	// ② 建账号后稳定返回 {username}{3random}；改账号用户名后重新生成
	user, _, err := accts.Init()
	if err != nil {
		t.Fatal(err)
	}
	slug1 := store.AdminSlug()
	if !strings.HasPrefix(slug1, user) || len(slug1) != len(user)+3 {
		t.Fatalf("slug1 = %q for user %q", slug1, user)
	}
	if slug2 := store.AdminSlug(); slug2 != slug1 {
		t.Fatalf("AdminSlug unstable: %q vs %q", slug1, slug2)
	}
	acctPath := filepath.Join(dir, adminAccountFile)
	raw, _ := os.ReadFile(acctPath)
	var rec adminAccountRecord
	_ = json.Unmarshal(raw, &rec)
	rec.Username = "renamed9"
	raw2, _ := json.MarshalIndent(rec, "", "  ")
	_ = os.WriteFile(acctPath, raw2, 0o600)
	slugRenamed := store.AdminSlug()
	if !strings.HasPrefix(slugRenamed, "renamed9") || len(slugRenamed) != len("renamed9")+3 || slugRenamed == slug1 {
		t.Fatalf("AdminSlug after rename = %q", slugRenamed)
	}

	// ③ 旧 32 位 hex 与 /sub/admin 都 404
	for _, p := range []string{"/sub/0123456789abcdef0123456789abcdef", "/sub/admin"} {
		if r := subAuthGet(t, h, p); r.Code != http.StatusNotFound {
			t.Fatalf("%s = %d, want 404", p, r.Code)
		}
	}

	// ④ 管理员与用户各自返回各自文档；⑤ UpsertUserSub 拒绝撞管理员 slug
	if err := store.UpsertUserSub(UserSub{Username: "u", Slug: slugRenamed, Token: "tok_u"}); err == nil {
		t.Fatal("UpsertUserSub accepted colliding admin slug")
	}
	if err := store.UpsertUserSub(UserSub{Username: "bob", Slug: "bob123456", Token: "tok_bob"}); err != nil {
		t.Fatalf("UpsertUserSub normal user: %v", err)
	}
	rAdm := subAuthGet(t, h, "/sub/"+slugRenamed)
	rUsr := subAuthGet(t, h, "/sub/bob123456")
	if rAdm.Code != http.StatusOK || rUsr.Code != http.StatusOK || !strings.Contains(rAdm.Body.String(), subAuthTestToken) || !strings.Contains(rUsr.Body.String(), "tok_bob") {
		t.Fatalf("admin/user docs mismatch: adm=%d usr=%d", rAdm.Code, rUsr.Code)
	}

	// ⑥ /admin/subs 不再有 legacy_sub
	ah := NewAdminHandler(testConsoleKey, NewValidator(), nil, store)
	recSubs := httptest.NewRecorder()
	ah.TryServe(recSubs, legacyReq(http.MethodGet, "/admin/subs", testConsoleKey, "127.0.0.1:1"))
	var subsJSON map[string]any
	_ = json.Unmarshal(recSubs.Body.Bytes(), &subsJSON)
	if _, hasLegacy := subsJSON["legacy_sub"]; hasLegacy || subsJSON["admin_sub"] != "/sub/"+slugRenamed {
		t.Fatalf("/admin/subs unexpected payload: %+v", subsJSON)
	}
}

// 升级兼容：旧版本 sub_meta.json 里的 32 位 hex secret 不再是订阅路径，且落盘后字段被清除。
func TestSubStore_LegacySecretIgnoredAndDropped(t *testing.T) {
	dir := t.TempDir()
	const legacy = "786d35aabbccddeeff00112233445566"
	if err := os.WriteFile(filepath.Join(dir, "sub_meta.json"), []byte(`{"secret":"`+legacy+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store, _, err := BootstrapSubscription(ServerConfig{
		DataDir: dir, Listen: ":443", Domain: "edge.aero.test", Token: subAuthTestToken, AllowSelfSignedCertForTest: true,
	}, nil)
	if err != nil {
		t.Fatalf("BootstrapSubscription: %v", err)
	}
	user := bindTestAdminAccount(t, dir, store)
	h := &SubHandler{Store: store}
	if rec := subAuthGet(t, h, "/sub/"+legacy); rec.Code != http.StatusNotFound {
		t.Fatalf("legacy secret path = %d, want 404", rec.Code)
	}
	if slug := store.AdminSlug(); !strings.HasPrefix(slug, user) || subAuthGet(t, h, "/sub/"+slug).Code != http.StatusOK {
		t.Fatalf("admin slug %q should serve the admin subscription", slug)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "sub_meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["secret"]; ok {
		t.Fatalf("legacy secret still persisted: %s", raw)
	}
}
