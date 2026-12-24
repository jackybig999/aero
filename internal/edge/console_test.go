// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2025 Aero AI System

package edge

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// testConsoleKey 满足 minAdminKeyLen，旧管理面才会开启。
const testConsoleKey = "secret_key_secret_key_secret_key_123"

// setupTestConsole creates an in-process edge server with Web Console enabled
func setupTestConsole(t *testing.T, adminKey string) (*Server, string) {
	tempDir := t.TempDir()
	certPEM, keyPEM := generateTestCertPEMForEdge(t, "edge.example.com", "Aero Edge Test")
	certFile := filepath.Join(tempDir, "fullchain.cer")
	keyFile := filepath.Join(tempDir, "edge.example.com.key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	cfg := ServerConfig{
		Listen:                     "127.0.0.1:0",
		Domain:                     "edge.example.com",
		Token:                      "bootstrap_token_test_123456789012",
		CertFile:                   certFile,
		KeyFile:                    keyFile,
		DataDir:                    tempDir,
		AdminKey:                   adminKey,
		AllowSelfSignedCertForTest: true,
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	return srv, tempDir
}

func setupTestConsoleWithSession(t *testing.T, adminKey string) (*Server, string, string, string, string) {
	t.Helper()
	srv, dir := setupTestConsole(t, adminKey)
	user, pass, err := srv.consoleHandler.accounts.Init()
	if err != nil {
		t.Fatalf("init admin account: %v", err)
	}
	acct, err := srv.consoleHandler.accounts.Load()
	if err != nil {
		t.Fatalf("load admin account: %v", err)
	}
	tok, _, err := srv.consoleHandler.sessions.Issue(acct)
	if err != nil {
		t.Fatalf("issue console session: %v", err)
	}
	return srv, dir, user, pass, tok
}

func TestConsoleAuth_InvalidKey_CamouflageDecoy(t *testing.T) {
	srv, _ := setupTestConsole(t, testConsoleKey)
	defer srv.Close()

	// Access with wrong key
	req := httptest.NewRequest(http.MethodGet, "/console", nil)
	req.Header.Set("Authorization", "Bearer wrong_key_xyz")
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	// Must return HTTP 200 OK camouflage decoy cover page (preventing scanner fingerprinting)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for camouflage decoy, got %d", rec.Code)
	}

	body := rec.Body.String()
	// Must NOT contain console SPA content
	if strings.Contains(body, "AERO 节点控制台") {
		t.Errorf("unauthorized response leaked Web Console content!")
	}
	// Must contain cover HTML content
	if !strings.Contains(body, "AERO Edge Cloud") && !strings.Contains(body, "CloudEdge CDN") {
		t.Errorf("expected camouflage cover page, got: %s", body)
	}
}

func TestConsoleAuth_NoKey_CamouflageDecoy(t *testing.T) {
	srv, _ := setupTestConsole(t, testConsoleKey)
	defer srv.Close()

	// External remote address (non-loopback)
	req := httptest.NewRequest(http.MethodGet, "/console", nil)
	req.RemoteAddr = "203.0.113.195:48920"
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for camouflage decoy, got %d", rec.Code)
	}

	body := rec.Body.String()
	if strings.Contains(body, "AERO 节点控制台") {
		t.Errorf("unauthorized response leaked Web Console content!")
	}
}

// BASELINE #9：未鉴权（含伪造/错误的 Bearer、admin_key）访问 /console/api/* 经 Server 入口只能看到伪装站，
// 不得暴露 JSON 403；带了错误 Bearer 的来源计入封禁表。
func TestConsoleAPI_UnauthorizedReturnsCoverAndRecordsFailure(t *testing.T) {
	srv, _ := setupTestConsole(t, testConsoleKey)
	defer srv.Close()

	for _, bearer := range []string{"", "wrong_key_xyz", testConsoleKey} { // admin_key 也不再是控制台凭据
		auth := ""
		if bearer != "" {
			auth = "Bearer " + bearer
		}
		rec := doReqWithRemote(srv, http.MethodGet, "/console/api/status", auth, "198.51.100.61:1234")
		if rec.Code != http.StatusOK || !isCover(rec) || strings.Contains(rec.Body.String(), `"ok"`) {
			t.Fatalf("bearer %q: status=%d ct=%q body=%s, want cover page", bearer, rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
		}
	}
	// 没带凭据的请求不计失败；上面 2 次错误 Bearer 也不足以封禁，继续发到阈值
	jail := srv.quicServer.AuthJail()
	if jail.IsBanned("198.51.100.61") {
		t.Fatal("2 次失败不应封禁")
	}
	for i := 0; i < 5; i++ {
		doReqWithRemote(srv, http.MethodGet, "/console/api/status", "Bearer forged-"+strconv.Itoa(i), "198.51.100.61:1234")
	}
	if !jail.IsBanned("198.51.100.61") {
		t.Fatal("连续错误 Bearer 应计入封禁表（改前经 legacyAdminGate 会封）")
	}
	// 没带 Bearer 的探测不计失败，免得被健康检查/扫描封掉自己
	for i := 0; i < 8; i++ {
		doReqWithRemote(srv, http.MethodGet, "/console/api/status", "", "198.51.100.62:1234")
	}
	if jail.IsBanned("198.51.100.62") {
		t.Fatal("没带凭据的请求不应计入封禁")
	}
}

// 只有“本节点签发、但已过期/失效”的会话 token（改密码后、超过有效期）才得到可识别的 401，让前端回登录页；
// 伪造的 token 得不到这个响应。
func TestConsoleAPI_StaleSessionGets401ForgedGetsCover(t *testing.T) {
	srv, _, _, pass, tok := setupTestConsoleWithSession(t, testConsoleKey)
	defer srv.Close()

	if rec := doReqWithRemote(srv, http.MethodGet, "/console/api/account", "Bearer "+tok, "198.51.100.63:1234"); rec.Code != http.StatusOK || isCover(rec) {
		t.Fatalf("valid session: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := srv.consoleHandler.accounts.SetPassword(pass + "-changed"); err != nil { // epoch+1，旧 token 失效
		t.Fatalf("SetPassword: %v", err)
	}
	rec := doReqWithRemote(srv, http.MethodGet, "/console/api/account", "Bearer "+tok, "198.51.100.63:1234")
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "session expired") {
		t.Fatalf("stale session: %d %s, want 401 session expired", rec.Code, rec.Body.String())
	}
	if srv.quicServer.AuthJail().IsBanned("198.51.100.63") {
		t.Fatal("过期 token 不应计入封禁")
	}
	forged := tok[:len(tok)-2] + "xx"
	rec = doReqWithRemote(srv, http.MethodGet, "/console/api/account", "Bearer "+forged, "198.51.100.64:1234")
	if rec.Code != http.StatusOK || !isCover(rec) {
		t.Fatalf("forged token must get the cover page, got %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
}

// 管理员订阅 slug 冲突：建用户前判断，不留下没有订阅的孤儿 token。
func TestConsoleAPI_CreateUserAdminSlugConflictLeavesNoOrphanToken(t *testing.T) {
	srv, _, _, _, tok := setupTestConsoleWithSession(t, testConsoleKey)
	defer srv.Close()

	adminSlug := srv.subStore.AdminSlug()
	if len(adminSlug) < 8 {
		t.Fatalf("admin slug %q too short", adminSlug)
	}
	name, code := adminSlug[:len(adminSlug)-6], adminSlug[len(adminSlug)-6:] // username+6 位 code == 管理员 slug
	before := srv.tokenStore.v.Count()
	body := fmt.Sprintf(`{"username":%q,"code":%q}`, name, code)
	req := httptest.NewRequest(http.MethodPost, "/console/api/users", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.RemoteAddr = "198.51.100.65:1234"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	if after := srv.tokenStore.v.Count(); after != before {
		t.Fatalf("orphan token registered: count %d -> %d", before, after)
	}
}

func TestConsoleAPI_Status_ZeroPortUrls(t *testing.T) {
	srv, _, _, _, tok := setupTestConsoleWithSession(t, testConsoleKey)
	defer srv.Close()

	req := httptest.NewRequest(http.MethodGet, "/console/api/status", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}

	var res map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal status json: %v", err)
	}

	if res["ok"] != true {
		t.Errorf("expected ok: true")
	}

	// Zero-port admin subscription URL assertions (Rule 11 & Rule 22)
	adminURL, ok := res["admin_sub_url"].(string)
	if !ok || adminURL == "" {
		t.Fatalf("missing or empty admin_sub_url")
	}
	if strings.Contains(adminURL, ":") {
		u, err := url.Parse(adminURL)
		if err != nil || u.Port() != "" {
			t.Errorf("admin_sub_url MUST be strictly zero-port! Got: %q", adminURL)
		}
	}
	if !strings.HasPrefix(adminURL, "https://") {
		t.Errorf("admin_sub_url must start with https://, got %q", adminURL)
	}
	wantSuffix := "/sub/" + srv.subStore.AdminSlug()
	if srv.subStore.AdminSlug() == "" || !strings.HasSuffix(adminURL, wantSuffix) {
		t.Errorf("admin_sub_url must end with the admin slug %q, got %q", wantSuffix, adminURL)
	}
	if strings.HasSuffix(adminURL, "/sub/admin") {
		t.Errorf("admin_sub_url must not use the anonymous /sub/admin path, got %q", adminURL)
	}

	// Verify cert countdown info is present
	certObj, ok := res["cert"].(map[string]any)
	if !ok {
		t.Fatalf("missing cert object in status response")
	}
	if certObj["status"] != "valid" {
		t.Errorf("expected cert status valid, got %v", certObj["status"])
	}
}

func TestConsoleAPI_Users_Lifecycle(t *testing.T) {
	srv, _, _, _, tok := setupTestConsoleWithSession(t, testConsoleKey)
	defer srv.Close()

	// 1. Create user via POST /console/api/users
	createPayload := `{"username":"alice","code":"888xyz","expire_days":30,"traffic_limit_gb":50}`
	req := httptest.NewRequest(http.MethodPost, "/console/api/users", strings.NewReader(createPayload))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for create user, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var createRes map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &createRes); err != nil {
		t.Fatalf("unmarshal create user response: %v", err)
	}

	if createRes["slug"] != "alice888xyz" {
		t.Errorf("expected slug 'alice888xyz', got %v", createRes["slug"])
	}
	subURL, ok := createRes["sub_url"].(string)
	if !ok || !strings.HasPrefix(subURL, "https://") || !strings.HasSuffix(subURL, "/sub/alice888xyz") {
		t.Errorf("invalid sub_url format: %q", subURL)
	}
	// Zero-port verification
	if strings.Contains(subURL, ":") {
		u, err := url.Parse(subURL)
		if err == nil && u.Port() != "" {
			t.Errorf("sub_url violated zero-port mandate: %q", subURL)
		}
	}

	// 2. Fetch subscription via GET /sub/alice888xyz
	subReq := httptest.NewRequest(http.MethodGet, "/sub/alice888xyz", nil)
	subRec := httptest.NewRecorder()
	srv.ServeHTTP(subRec, subReq)

	if subRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK fetching created user subscription, got %d", subRec.Code)
	}

	var subDoc SubDocument
	if err := json.Unmarshal(subRec.Body.Bytes(), &subDoc); err != nil {
		t.Fatalf("unmarshal SubDocument: %v", err)
	}
	if subDoc.UserID != "alice" {
		t.Errorf("expected UserID 'alice', got %q", subDoc.UserID)
	}
	if subDoc.TrafficLimitBytes != 50*1024*1024*1024 {
		t.Errorf("expected 50GB traffic limit, got %d", subDoc.TrafficLimitBytes)
	}

	// 3. List users via GET /console/api/users
	listReq := httptest.NewRequest(http.MethodGet, "/console/api/users", nil)
	listReq.Header.Set("Authorization", "Bearer "+tok)
	listRec := httptest.NewRecorder()
	srv.ServeHTTP(listRec, listReq)

	if listRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK listing users, got %d", listRec.Code)
	}
	var listRes struct {
		OK    bool             `json:"ok"`
		Count int              `json:"count"`
		Users []map[string]any `json:"users"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listRes); err != nil {
		t.Fatalf("unmarshal list users: %v", err)
	}
	if listRes.Count != 1 || len(listRes.Users) != 1 {
		t.Fatalf("expected 1 user, got count=%d, len=%d", listRes.Count, len(listRes.Users))
	}
	if listRes.Users[0]["slug"] != "alice888xyz" {
		t.Errorf("expected slug 'alice888xyz' in list, got %v", listRes.Users[0]["slug"])
	}

	// 4. Delete user via DELETE /console/api/users?slug=alice888xyz
	delReq := httptest.NewRequest(http.MethodDelete, "/console/api/users?slug=alice888xyz", nil)
	delReq.Header.Set("Authorization", "Bearer "+tok)
	delRec := httptest.NewRecorder()
	srv.ServeHTTP(delRec, delReq)

	if delRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK deleting user, got %d", delRec.Code)
	}

	// Subsequent fetch of deleted sub must return 404
	subReq2 := httptest.NewRequest(http.MethodGet, "/sub/alice888xyz", nil)
	subRec2 := httptest.NewRecorder()
	srv.ServeHTTP(subRec2, subReq2)

	if subRec2.Code != http.StatusNotFound {
		t.Errorf("expected 404 Not Found after deletion, got %d", subRec2.Code)
	}
}

func TestWebAssets_EmbeddingAndGzipSize(t *testing.T) {
	if len(consoleHTML) == 0 {
		t.Fatal("consoleHTML is empty")
	}
	if len(consoleCSS) == 0 {
		t.Fatal("consoleCSS is empty")
	}
	if len(consoleAeroUICSS) == 0 {
		t.Fatal("consoleAeroUICSS is empty")
	}
	if len(consoleJS) == 0 {
		t.Fatal("consoleJS is empty")
	}

	// Gzip all embedded console assets together
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write(consoleHTML)
	_, _ = gw.Write(consoleCSS)
	_, _ = gw.Write(consoleAeroUICSS)
	_, _ = gw.Write(consoleJS)
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	totalGzipSize := buf.Len()
	t.Logf("Web Console embedded assets gzipped size: %d bytes (%.2f KB)", totalGzipSize, float64(totalGzipSize)/1024.0)

	// Must be well below 150KB limit per Rule 1 & §5.1
	maxAllowed := 150 * 1024
	if totalGzipSize >= maxAllowed {
		t.Errorf("embedded web assets gzipped size %d exceeds 150KB limit", totalGzipSize)
	}
}

func TestConsoleAPI_WarpToggle(t *testing.T) {
	srv, _, _, _, tok := setupTestConsoleWithSession(t, testConsoleKey)
	defer srv.Close()

	// 1. Enabling WARP when port 40000 is closed must return 400 Bad Request
	req := httptest.NewRequest(http.MethodPost, "/console/api/warp/toggle", strings.NewReader(`{"enabled":true,"warp_all":true}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 Bad Request when port 40000 closed, got %d", rec.Code)
	}

	// 旧“仅 AI”（warp_all=false）已取消，按关闭处理：不需要代理在线，也不会接管
	reqAI := httptest.NewRequest(http.MethodPost, "/console/api/warp/toggle", strings.NewReader(`{"enabled":true,"warp_all":false}`))
	reqAI.Header.Set("Authorization", "Bearer "+tok)
	reqAI.Header.Set("Content-Type", "application/json")
	recAI := httptest.NewRecorder()
	srv.ServeHTTP(recAI, reqAI)
	if recAI.Code != http.StatusOK || strings.Contains(recAI.Body.String(), `"warp_enabled":true`) {
		t.Errorf("legacy ai-only request should be treated as off: %d %s", recAI.Code, recAI.Body.String())
	}

	// 2. Disabling WARP
	reqOff := httptest.NewRequest(http.MethodPost, "/console/api/warp/toggle", strings.NewReader(`{"enabled":false}`))
	reqOff.Header.Set("Authorization", "Bearer "+tok)
	reqOff.Header.Set("Content-Type", "application/json")
	recOff := httptest.NewRecorder()
	srv.ServeHTTP(recOff, reqOff)

	if recOff.Code != http.StatusOK {
		t.Errorf("expected 200 OK disabling WARP, got %d", recOff.Code)
	}
	var resOff map[string]any
	_ = json.Unmarshal(recOff.Body.Bytes(), &resOff)
	if resOff["warp_enabled"] != false {
		t.Errorf("expected warp_enabled false")
	}
}

func TestConsoleAPI_Users_Validation(t *testing.T) {
	srv, _, _, _, tok := setupTestConsoleWithSession(t, testConsoleKey)
	defer srv.Close()

	// 1. Path traversal or invalid username rejected
	badUserJSON := `{"username":"../admin","expire_days":30,"traffic_limit_gb":50}`
	req := httptest.NewRequest(http.MethodPost, "/console/api/users", strings.NewReader(badUserJSON))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for path traversal username, got %d", rec.Code)
	}

	// 2. Invalid code length rejected
	badCodeJSON := `{"username":"bob","code":"123","expire_days":30,"traffic_limit_gb":50}`
	req2 := httptest.NewRequest(http.MethodPost, "/console/api/users", strings.NewReader(badCodeJSON))
	req2.Header.Set("Authorization", "Bearer "+tok)
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for 3-char code, got %d", rec2.Code)
	}

	// 3. Unknown fields rejected per Rule 21
	unknownFieldJSON := `{"username":"bob","code":"123456","expire_days":30,"traffic_limit_gb":50,"evil_unknown_field":"hack"}`
	req3 := httptest.NewRequest(http.MethodPost, "/console/api/users", strings.NewReader(unknownFieldJSON))
	req3.Header.Set("Authorization", "Bearer "+tok)
	rec3 := httptest.NewRecorder()
	srv.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for unknown field, got %d", rec3.Code)
	}
}

func TestConsoleAPI_UserHardening_EmailAndDirectURLAndSignature(t *testing.T) {
	srv, _, _, _, tok := setupTestConsoleWithSession(t, testConsoleKey)
	defer srv.Close()

	// 1. Create user with email format username & permanent expiration (expire_days = 0)
	payload := `{"username":"alice.dev@company-tech.com","code":"123abc","expire_days":0,"traffic_limit_gb":100}`
	req := httptest.NewRequest(http.MethodPost, "/console/api/users", strings.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for email username, got %d: %s", rec.Code, rec.Body.String())
	}

	var res map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal create response: %v", err)
	}

	slug := res["slug"].(string)
	if slug != "alice.dev@company-tech.com123abc" {
		t.Errorf("expected slug 'alice.dev@company-tech.com123abc', got %v", slug)
	}

	subURL, _ := res["sub_url"].(string)
	if subURL == "" {
		t.Errorf("expected sub_url to be non-empty")
	}
	if _, hasDirect := res["direct_sub_url"]; hasDirect {
		t.Errorf("direct_sub_url must be removed from create user response, got %v", res["direct_sub_url"])
	}
	listReq := httptest.NewRequest(http.MethodGet, "/console/api/users", nil)
	listReq.Header.Set("Authorization", "Bearer "+tok)
	listRec := httptest.NewRecorder()
	srv.ServeHTTP(listRec, listReq)
	if strings.Contains(listRec.Body.String(), "direct_sub_url") {
		t.Errorf("direct_sub_url must be removed from list users response: %s", listRec.Body.String())
	}

	// 2. Fetch user subscription document
	subReq := httptest.NewRequest(http.MethodGet, "/sub/"+slug, nil)
	subRec := httptest.NewRecorder()
	srv.ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK fetching sub, got %d", subRec.Code)
	}
	var doc SubDocument
	if err := json.Unmarshal(subRec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal sub doc: %v", err)
	}
	assertSubConforms(t, subRec.Body.Bytes())

	// 3. 经真实计量路径产生 50MB 用量（创建带上限的用户时计量自动开启）
	meter := srv.quicServer.usageMeter.Load()
	if meter == nil {
		t.Fatal("metering not enabled for local user traffic limit")
	}
	userTok, _ := res["token"].(string)
	if err := srv.accounts.RefreshQuota(meter); err != nil {
		t.Fatal(err)
	}
	srv.quicServer.usageCell(userTok).Add(1024*1024*50, 0)
	if err := srv.accounts.RefreshQuota(meter); err != nil {
		t.Fatal(err)
	}
	listRec2 := httptest.NewRecorder()
	srv.ServeHTTP(listRec2, listReq.Clone(listReq.Context()))
	var list struct {
		Users []struct {
			Used   *int64 `json:"traffic_used_bytes"`
			Status string `json:"status"`
		} `json:"users"`
	}
	if err := json.Unmarshal(listRec2.Body.Bytes(), &list); err != nil || len(list.Users) != 1 || list.Users[0].Used == nil ||
		*list.Users[0].Used != 1024*1024*50 || list.Users[0].Status != "active" {
		t.Errorf("console list must show real usage: %s", listRec2.Body.String())
	}

	subReq2 := httptest.NewRequest(http.MethodGet, "/sub/"+slug, nil)
	subRec2 := httptest.NewRecorder()
	srv.ServeHTTP(subRec2, subReq2)
	if subRec2.Code != http.StatusOK {
		t.Fatalf("expected 200 OK fetching sub after traffic, got %d", subRec2.Code)
	}
	var doc2 SubDocument
	if err := json.Unmarshal(subRec2.Body.Bytes(), &doc2); err != nil {
		t.Fatalf("unmarshal sub doc2: %v", err)
	}
	if doc2.TrafficUsedBytes != 1024*1024*50 {
		t.Errorf("expected 50MB used traffic, got %d", doc2.TrafficUsedBytes)
	}
	assertSubConforms(t, subRec2.Body.Bytes())

	// 4. 用满 100GB：控制台状态为真实的 quota_exceeded，订阅 403
	srv.quicServer.usageCell(userTok).Add(100*1024*1024*1024, 0)
	if err := srv.accounts.RefreshQuota(meter); err != nil {
		t.Fatal(err)
	}
	listRec3 := httptest.NewRecorder()
	srv.ServeHTTP(listRec3, listReq.Clone(listReq.Context()))
	if !strings.Contains(listRec3.Body.String(), "quota_exceeded") {
		t.Errorf("console list must report quota_exceeded from metering: %s", listRec3.Body.String())
	}
	subRec3 := httptest.NewRecorder()
	srv.ServeHTTP(subRec3, httptest.NewRequest(http.MethodGet, "/sub/"+slug, nil))
	if subRec3.Code != http.StatusForbidden {
		t.Errorf("over-quota sub fetch: %d", subRec3.Code)
	}
}

// 新增：旧管理面鉴权加固（M6）。

func legacyReq(method, path, bearer, remote string) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if remote != "" {
		req.RemoteAddr = remote
	}
	return req
}

func TestLegacyAdminShortOrEmptyKeyDisabled(t *testing.T) {
	for _, tc := range []struct{ name, key string }{{"short", "short_key_123"}, {"empty-ephemeral", ""}} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := setupTestConsole(t, tc.key)
			defer srv.Close()
			key := tc.key
			if len(srv.cfg.AdminKey) >= minAdminKeyLen {
				// 空密钥会被自动生成；此时改写为空以覆盖“空即关闭”
				srv.cfg.AdminKey = ""
				key = "x"
			}
			for _, p := range []string{"/admin/subs", "/console", "/console/api/status", "/health"} {
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, legacyReq(http.MethodGet, p, key, "127.0.0.1:1234"))
				body := rec.Body.String()
				if rec.Code != http.StatusOK || strings.Contains(body, "AERO 节点控制台") || strings.Contains(body, "uptime_sec") || strings.Contains(body, "subs") {
					t.Fatalf("%s should serve cover page, got %d %.80s", p, rec.Code, body)
				}
			}
		})
	}
}

func TestLegacyAdminQueryKeyRejected(t *testing.T) {
	srv, _ := setupTestConsole(t, testConsoleKey)
	defer srv.Close()
	for _, p := range []string{"/console?key=", "/console?admin_key=", "/admin/subs?key=", "/admin/subs?admin_key=", "/health?admin_key=", "/console/api/status?key="} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, legacyReq(http.MethodGet, p+testConsoleKey, "", "198.51.100.7:1"))
		if strings.Contains(rec.Body.String(), "AERO 节点控制台") || strings.Contains(rec.Body.String(), "uptime_sec") || strings.Contains(rec.Body.String(), `"subs"`) {
			t.Fatalf("%s accepted query key", p)
		}
	}
}

func TestLegacyAdminBearerAccepted(t *testing.T) {
	srv, _ := setupTestConsole(t, testConsoleKey)
	defer srv.Close()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, legacyReq(http.MethodGet, "/console/api/status", testConsoleKey, "198.51.100.8:1"))
	if !isCover(rec) || strings.Contains(rec.Body.String(), `"ok"`) { // 与基线一致：未鉴权只见伪装站（BASELINE #9）
		t.Fatalf("admin_key must no longer open console API (cover page expected), got %d %.80s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, legacyReq(http.MethodGet, "/admin/subs", testConsoleKey, "198.51.100.8:1"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"count"`) {
		t.Fatalf("bearer should open /admin/subs, got %d %.80s", rec.Code, rec.Body.String())
	}
}

func TestLegacyAdminBadKeyJailBansSameIP(t *testing.T) {
	srv, _ := setupTestConsole(t, testConsoleKey)
	defer srv.Close()
	if srv.quicServer == nil {
		t.Fatal("quic server missing")
	}
	const ip = "198.51.100.9"
	for i := 0; i < 5; i++ {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, legacyReq(http.MethodGet, "/admin/subs", "wrong_key_xyz", ip+":4000"))
		if strings.Contains(rec.Body.String(), `"count"`) {
			t.Fatal("wrong key accepted")
		}
	}
	if !srv.quicServer.AuthJail().IsBanned(ip) {
		t.Fatal("ip not banned after 5 failures")
	}
	// 封禁期间正确密钥也被拒
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, legacyReq(http.MethodGet, "/admin/subs", testConsoleKey, ip+":4001"))
	if strings.Contains(rec.Body.String(), `"count"`) {
		t.Fatal("banned ip accepted correct key")
	}
	// 其他 IP 不受影响
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, legacyReq(http.MethodGet, "/admin/subs", testConsoleKey, "198.51.100.10:1"))
	if !strings.Contains(rec.Body.String(), `"count"`) {
		t.Fatal("other ip should not be banned")
	}
	// 无凭据的探测不计入失败
	for i := 0; i < 8; i++ {
		srv.ServeHTTP(httptest.NewRecorder(), legacyReq(http.MethodGet, "/console", "", "198.51.100.11:1"))
	}
	if srv.quicServer.AuthJail().IsBanned("198.51.100.11") {
		t.Fatal("credential-less probes must not be jailed")
	}
}

func TestConsoleShellHiddenPath(t *testing.T) {
	srv, _ := setupTestConsole(t, testConsoleKey)
	defer srv.Close()
	shell := ConsoleShellPath(testConsoleKey)
	if strings.Contains(shell, testConsoleKey) || len(shell) != len("/console/")+16+1 {
		t.Fatalf("unexpected shell path %q", shell)
	}
	// 合法路径：无需任何凭据，返回外壳与静态资源，且不下发 Cookie
	for p, want := range map[string]string{shell: "AERO 节点控制台", shell + "console.js": "fetch", shell + "qr.js": "AeroQR", shell + "users.js": "/admin/v1/users", shell + "console.css": "{", shell + "aero-ui.css": "--mint"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, legacyReq(http.MethodGet, p, "", "198.51.100.20:1"))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("%s: got %d %.60s", p, rec.Code, rec.Body.String())
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Fatalf("%s must not set cookies", p)
		}
		if strings.HasSuffix(p, ".css") {
			if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/css") {
				t.Fatalf("%s Content-Type = %q, want text/css", p, ct)
			}
			if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
				t.Fatalf("%s Cache-Control = %q, want no-store", p, cc)
			}
		}
	}
	// 外壳页面里的资源是相对路径，位于隐藏路径之下
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, legacyReq(http.MethodGet, shell, "", ""))
	if strings.Contains(rec.Body.String(), "/console/web/") {
		t.Fatal("shell still references absolute /console/web/ assets")
	}
	// 错误 h、旧路径、未知资源：伪装站
	for _, p := range []string{"/console/0123456789abcdef/", "/console/0123456789abcdef/aero-ui.css", "/console", "/console/", "/console/web/console.js", shell + "nope", "/console/" + shell[len("/console/"):len(shell)-1]} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, legacyReq(http.MethodGet, p, "", "198.51.100.21:1"))
		if strings.Contains(rec.Body.String(), "AERO 节点控制台") || strings.Contains(rec.Body.String(), "--mint:") {
			t.Fatalf("%s leaked console shell or css", p)
		}
	}
	// 非 GET 请求 aero-ui.css（含 POST）：伪装站，不返回样式
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		recM := httptest.NewRecorder()
		srv.ServeHTTP(recM, legacyReq(m, shell+"aero-ui.css", "", "198.51.100.23:1"))
		if strings.Contains(recM.Body.String(), "--mint:") {
			t.Fatalf("%s %saero-ui.css leaked the stylesheet", m, shell)
		}
	}
	// 已封禁 IP 请求 aero-ui.css：回落伪装站
	for i := 0; i < 6; i++ {
		srv.quicServer.AuthJail().RecordFailure("198.51.100.22")
	}
	if !srv.quicServer.AuthJail().IsBanned("198.51.100.22") {
		t.Fatal("expected test IP to be banned")
	}
	bannedRec := httptest.NewRecorder()
	srv.ServeHTTP(bannedRec, legacyReq(http.MethodGet, shell+"aero-ui.css", "", "198.51.100.22:1"))
	if strings.Contains(bannedRec.Body.String(), "--mint:") {
		t.Fatal("banned IP leaked aero-ui.css")
	}
}

func TestConsoleShellAbsentWithShortKey(t *testing.T) {
	srv, _ := setupTestConsole(t, "short_key_123")
	defer srv.Close()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, legacyReq(http.MethodGet, ConsoleShellPath("short_key_123"), "", ""))
	if strings.Contains(rec.Body.String(), "AERO 节点控制台") {
		t.Fatal("shell must not exist for short admin key")
	}
}

func TestConsoleURLFromConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(listen, key string) string {
		p := filepath.Join(dir, "c"+listen+".json")
		b, _ := json.Marshal(map[string]string{"domain": "n.example.com", "admin_key": key, "listen": listen})
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	prefix := "https://n.example.com"
	tail := ConsoleShellPath(testConsoleKey)
	for listen, want := range map[string]string{":443": prefix + tail, "": prefix + tail, ":8443": prefix + ":8443" + tail, "0.0.0.0:2083": prefix + ":2083" + tail} {
		got, err := ConsoleURLFromConfig(write(listen, testConsoleKey))
		if err != nil || got != want || strings.Contains(got, "#k=") || strings.Contains(got, testConsoleKey) {
			t.Fatalf("listen %q: got %q err %v, want %q", listen, got, err, want)
		}
	}
	// 带首尾空白的 admin_key 必须与服务端 trim 后派生出一致的 <h>
	gotSpace, err := ConsoleURLFromConfig(write("ws", "  "+testConsoleKey+"\n"))
	if err != nil || gotSpace != prefix+tail {
		t.Fatalf("whitespace admin_key: got %q err %v, want %q", gotSpace, err, prefix+tail)
	}
	short := filepath.Join(dir, "short.json")
	_ = os.WriteFile(short, []byte(`{"domain":"n.example.com","admin_key":"short"}`), 0o600)
	if _, err := ConsoleURLFromConfig(short); err == nil {
		t.Fatal("short key must error")
	}
}

func TestConsoleLoginRateLimitJailAndChangePassword(t *testing.T) {
	// 1. 未初始化时返回 401，且响应体与后续“用户名不存在/密码错误”完全一致
	srvUninit, _ := setupTestConsole(t, testConsoleKey)
	defer srvUninit.Close()
	loginPath := ConsoleShellPath(testConsoleKey) + "login"
	postLogin := func(srv *Server, path, body, ip string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = ip
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}
	recUninit := postLogin(srvUninit, loginPath, `{"username":"nouser","password":"badpassword1"}`, "198.51.100.41:1000")
	if recUninit.Code != http.StatusUnauthorized {
		t.Fatalf("uninit login = %d, want 401", recUninit.Code)
	}

	// 2. 初始化账号后的登录失败/成功/伪装站/限速/封禁/改密
	srv, _, user, pass, _ := setupTestConsoleWithSession(t, testConsoleKey)
	defer srv.Close()
	recBadUser := postLogin(srv, loginPath, `{"username":"nouser","password":"badpassword1"}`, "198.51.100.42:1000")
	recBadPass := postLogin(srv, loginPath, `{"username":"`+user+`","password":"badpassword1"}`, "198.51.100.43:1000")
	if recBadPass.Code != http.StatusUnauthorized || recBadUser.Body.String() != recUninit.Body.String() || recBadPass.Body.String() != recBadUser.Body.String() {
		t.Fatalf("error responses differ: %q / %q / %q", recUninit.Body.String(), recBadUser.Body.String(), recBadPass.Body.String())
	}

	// 错 <h> 或被封 IP 请求 login 返回伪装站
	recWrongSeg := postLogin(srv, "/console/0000000000000000/login", `{"username":"`+user+`","password":"`+pass+`"}`, "198.51.100.44:1000")
	if !strings.Contains(recWrongSeg.Body.String(), "CloudEdge") && !strings.Contains(recWrongSeg.Body.String(), "AERO Edge Cloud") {
		t.Fatalf("wrong segment login did not return cover: %d %s", recWrongSeg.Code, recWrongSeg.Body.String())
	}

	// 失败 5 次进入 AuthFailureJail
	for i := 0; i < 5; i++ {
		_ = postLogin(srv, loginPath, `{"username":"`+user+`","password":"wrong"}`, "198.51.100.45:1000")
	}
	if !srv.quicServer.AuthJail().IsBanned("198.51.100.45") {
		t.Fatal("5 failed logins did not ban IP")
	}
	recBanned := postLogin(srv, loginPath, `{"username":"`+user+`","password":"`+pass+`"}`, "198.51.100.45:1001")
	if recBanned.Code != http.StatusOK || !strings.Contains(recBanned.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("banned IP login did not fall back to cover: %d", recBanned.Code)
	}

	// 同一未封禁 IP 第 11 次登录返回 429 + Retry-After
	var tok string
	for i := 0; i < 10; i++ {
		r := postLogin(srv, loginPath, `{"username":"`+user+`","password":"`+pass+`"}`, "198.51.100.46:1000")
		if r.Code != http.StatusOK {
			t.Fatalf("valid login #%d = %d %s", i+1, r.Code, r.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(r.Body.Bytes(), &out)
		tok, _ = out["token"].(string)
	}
	r11 := postLogin(srv, loginPath, `{"username":"`+user+`","password":"`+pass+`"}`, "198.51.100.46:1000")
	if r11.Code != http.StatusTooManyRequests || r11.Header().Get("Retry-After") == "" {
		t.Fatalf("11th login = %d Retry-After=%q, want 429", r11.Code, r11.Header().Get("Retry-After"))
	}

	// GET /console/api/account 返回用户名
	recAcct := doReqWithRemote(srv, http.MethodGet, "/console/api/account", "Bearer "+tok, "198.51.100.47:1")
	if recAcct.Code != http.StatusOK || !strings.Contains(recAcct.Body.String(), user) {
		t.Fatalf("account = %d %s", recAcct.Code, recAcct.Body.String())
	}

	// 改密：旧密码错 403 且计失败（5 次封禁）；改密成功后旧 token 失效、新 token 有效
	for i := 0; i < 5; i++ {
		badOld := httptest.NewRequest(http.MethodPost, "/console/api/account/password", strings.NewReader(`{"old_password":"wrong","new_password":"NewStrongPassword!9"}`))
		badOld.Header.Set("Authorization", "Bearer "+tok)
		badOld.RemoteAddr = "198.51.100.48:1"
		recBadOld := httptest.NewRecorder()
		srv.ServeHTTP(recBadOld, badOld)
		if recBadOld.Code != http.StatusForbidden {
			t.Fatalf("bad old_password #%d = %d, want 403", i+1, recBadOld.Code)
		}
	}
	if !srv.quicServer.AuthJail().IsBanned("198.51.100.48") {
		t.Fatal("5 bad old_password attempts did not ban IP")
	}

	chgReq := httptest.NewRequest(http.MethodPost, "/console/api/account/password", strings.NewReader(`{"old_password":"`+pass+`","new_password":"NewStrongPassword!9"}`))
	chgReq.Header.Set("Authorization", "Bearer "+tok)
	chgReq.RemoteAddr = "198.51.100.49:1"
	recChg := httptest.NewRecorder()
	srv.ServeHTTP(recChg, chgReq)
	if recChg.Code != http.StatusOK {
		t.Fatalf("change password = %d %s", recChg.Code, recChg.Body.String())
	}
	var chgOut map[string]any
	_ = json.Unmarshal(recChg.Body.Bytes(), &chgOut)
	newTok, _ := chgOut["token"].(string)
	if newTok == "" {
		t.Fatal("missing new token after password change")
	}
	if recOld := doReqWithRemote(srv, http.MethodGet, "/console/api/status", "Bearer "+tok, "198.51.100.49:1"); recOld.Code != http.StatusUnauthorized {
		t.Fatalf("old token after password change = %d, want 401 (session expired)", recOld.Code)
	}
	if recNew := doReqWithRemote(srv, http.MethodGet, "/console/api/status", "Bearer "+newTok, "198.51.100.49:1"); recNew.Code != http.StatusOK {
		t.Fatalf("new token after password change = %d, want 200", recNew.Code)
	}

	// 改用户名：当前密码错 403；成功后旧会话失效、返回的新 token 可用、新名可登
	rename := func(body, ip string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/console/api/account/username", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+newTok)
		req.RemoteAddr = ip
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}
	if rec := rename(`{"password":"wrong","username":"boss01"}`, "198.51.100.50:1"); rec.Code != http.StatusForbidden {
		t.Fatalf("rename with wrong password = %d", rec.Code)
	}
	if rec := rename(`{"password":"NewStrongPassword!9","username":"Bad Name"}`, "198.51.100.51:1"); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid username = %d", rec.Code)
	}
	recName := rename(`{"password":"NewStrongPassword!9","username":"boss01"}`, "198.51.100.52:1")
	var nameOut map[string]any
	_ = json.Unmarshal(recName.Body.Bytes(), &nameOut)
	renamedTok, _ := nameOut["token"].(string)
	if recName.Code != http.StatusOK || renamedTok == "" {
		t.Fatalf("rename = %d %s", recName.Code, recName.Body.String())
	}
	if rec := doReqWithRemote(srv, http.MethodGet, "/console/api/account", "Bearer "+newTok, "198.51.100.53:1"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old token after rename = %d", rec.Code)
	}
	if rec := doReqWithRemote(srv, http.MethodGet, "/console/api/account", "Bearer "+renamedTok, "198.51.100.53:1"); !strings.Contains(rec.Body.String(), "boss01") {
		t.Fatalf("account after rename = %d %s", rec.Code, rec.Body.String())
	}
	if rec := postLogin(srv, loginPath, `{"username":"boss01","password":"NewStrongPassword!9"}`, "198.51.100.54:1"); rec.Code != http.StatusOK {
		t.Fatalf("login with new name = %d", rec.Code)
	}
	newTok = renamedTok

	// sessions == nil 拒绝
	chNil := NewConsoleHandler(testConsoleKey, nil, nil, nil, nil, nil, nil, nil)
	recNil := httptest.NewRecorder()
	chNil.TryServe(recNil, legacyReq(http.MethodGet, "/console/api/status", newTok, "127.0.0.1:1"))
	if recNil.Code != http.StatusForbidden {
		t.Fatalf("sessions==nil returned %d, want 403", recNil.Code)
	}
}

func TestConsoleAPI_MissingCertAndJSGuard(t *testing.T) {
	h := NewConsoleHandler(testConsoleKey, &Server{}, nil, nil, nil, nil, nil, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/console/api/status", nil)
	req.Header.Set("Authorization", "Bearer "+testConsoleKey)
	h.handleAPIStatus(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var res map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	certObj, ok := res["cert"].(map[string]any)
	if !ok {
		t.Fatalf("missing cert object")
	}
	if certObj["status"] != "none" || certObj["days_left"] != nil || certObj["days_remaining"] != nil {
		t.Fatalf("unexpected missing-cert payload: %+v", certObj)
	}
	// 控制台前端已改用 C13 /admin/v1/status（cert.not_after 为 0 表示没有证书）：总览与“需要注意”都要对无证书安全
	if !strings.Contains(string(consoleOverviewJS), "st.cert.not_after > 0 ? st.cert.days_left : null") || !strings.Contains(string(consoleLogicJS), "没有可用的 TLS 证书") {
		t.Fatal("console scripts missing null-safe cert guard")
	}

	// 证书字节存在但解析失败时状态应为 unknown（不能显示 none）
	hBad := NewConsoleHandler(testConsoleKey, &Server{tlsCert: &tls.Certificate{Certificate: [][]byte{{0x01, 0x02}}}}, nil, nil, nil, nil, nil, nil)
	recBad := httptest.NewRecorder()
	hBad.handleAPIStatus(recBad, req)
	var resBad map[string]any
	if err := json.Unmarshal(recBad.Body.Bytes(), &resBad); err != nil {
		t.Fatalf("unmarshal bad cert: %v", err)
	}
	if certBad, _ := resBad["cert"].(map[string]any); certBad["status"] != "unknown" {
		t.Fatalf("unparseable cert status = %v, want unknown", certBad["status"])
	}
}

// 按时间过期的会话（不是改密码）同样得到 401 session expired；封禁中的 IP 之后不再累计失败。
func TestConsoleAPI_ExpiredByTimeGets401AndBannedIPNotCounted(t *testing.T) {
	srv, _, _, _, tok := setupTestConsoleWithSession(t, testConsoleKey)
	defer srv.Close()

	realNow := srv.consoleHandler.sessions.now
	srv.consoleHandler.sessions.now = func() time.Time { return realNow().Add(consoleSessionTTL + time.Hour) }
	rec := doReqWithRemote(srv, http.MethodGet, "/console/api/account", "Bearer "+tok, "198.51.100.66:1234")
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "session expired") {
		t.Fatalf("time-expired session: %d %s, want 401 session expired", rec.Code, rec.Body.String())
	}
	srv.consoleHandler.sessions.now = realNow

	jail := srv.quicServer.AuthJail()
	for i := 0; i < 5; i++ {
		doReqWithRemote(srv, http.MethodGet, "/console/api/status", "Bearer forged-"+strconv.Itoa(i), "198.51.100.67:1234")
	}
	if !jail.IsBanned("198.51.100.67") {
		t.Fatal("setup: IP should be banned after 5 failures")
	}
	// 已封禁的 IP：即使带有效会话也只见伪装站（封禁优先）
	if rec := doReqWithRemote(srv, http.MethodGet, "/console/api/account", "Bearer "+tok, "198.51.100.67:1234"); !isCover(rec) {
		t.Fatalf("banned IP with a valid session must get the cover page, got %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
}
