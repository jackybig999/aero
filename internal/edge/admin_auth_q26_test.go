// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func doReqWithRemote(srv *Server, method, target, authHeader, remote string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	if remote != "" {
		req.RemoteAddr = remote
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func banIP(jail *AuthFailureJail, ip string) {
	for i := 0; i < 6; i++ {
		jail.RecordFailure(ip)
	}
}

func TestQ26_RemoteAdminJailAndTrimmedKey(t *testing.T) {
	f := newRemoteFixture(t, nil)
	jail := f.srv.quicServer.AuthJail()

	// (a) 错 Bearer 访问 /admin/v1/status 多次后入狱，同 IP 随后带正确密钥应被伪装站拦截
	for i := 0; i < 10; i++ {
		rec := doReqWithRemote(f.srv, http.MethodGet, "/admin/v1/status", "Bearer wrong", "198.51.100.11:1234")
		if !isCover(rec) {
			t.Fatalf("wrong key expected cover, got %d", rec.Code)
		}
	}
	if !jail.IsBanned("198.51.100.11") {
		t.Fatal("错密钥访问 /admin/v1/* 未计入 AuthFailureJail")
	}
	if rec := doReqWithRemote(f.srv, http.MethodGet, "/admin/v1/status", "Bearer "+testAdminKey, "198.51.100.11:1234"); !isCover(rec) {
		t.Fatalf("被封 IP 带正确密钥访问 /admin/v1/* 仍返回 %d，应返回伪装站", rec.Code)
	}

	// (b) 无凭据访问 /admin/v1/status 不应误封
	for i := 0; i < 10; i++ {
		_ = doReqWithRemote(f.srv, http.MethodGet, "/admin/v1/status", "", "198.51.100.12:1234")
	}
	if jail.IsBanned("198.51.100.12") {
		t.Fatal("无凭据请求不应计入 AuthFailureJail")
	}

	// (c) 手动入狱 IP 带正确密钥访问 /admin/v1/status 应被拦截
	banIP(jail, "198.51.100.13")
	if rec := doReqWithRemote(f.srv, http.MethodGet, "/admin/v1/status", "Bearer "+testAdminKey, "198.51.100.13:1234"); !isCover(rec) {
		t.Fatalf("手动入狱 IP 访问 /admin/v1/* 仍返回 %d", rec.Code)
	}

	// (d) 31+1 空白密钥不得启用 remoteAdmin；尾随空白长密钥应 trim 后可用
	dir := t.TempDir()
	cf, kf := writeTestCert(t, filepath.Join(dir, "c"), "fullchain.pem", "privkey.pem", time.Now().Add(24*time.Hour), "edge.example.com")
	srvShort, err := NewServer(ServerConfig{Listen: "127.0.0.1:0", Domain: "edge.example.com", DataDir: filepath.Join(dir, "d1"),
		AdminKey: strings.Repeat("a", 31) + " ", CertFile: cf, KeyFile: kf, AllowSelfSignedCertForTest: true})
	if err != nil {
		t.Fatal(err)
	}
	defer srvShort.Close()
	if srvShort.remoteAdmin != nil {
		t.Fatal("31 字符加空白的 AdminKey 不应开启 remoteAdmin")
	}
	srvSpace, err := NewServer(ServerConfig{Listen: "127.0.0.1:0", Domain: "edge.example.com", DataDir: filepath.Join(dir, "d2"),
		AdminKey: testAdminKey + " ", CertFile: cf, KeyFile: kf, AllowSelfSignedCertForTest: true})
	if err != nil {
		t.Fatal(err)
	}
	defer srvSpace.Close()
	if rec := doReqWithRemote(srvSpace, http.MethodGet, "/admin/v1/status", "Bearer "+testAdminKey, "127.0.0.1:1234"); rec.Code != http.StatusOK || isCover(rec) {
		t.Fatalf("带尾随空白的有效 AdminKey 经 Bearer 校验失败: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
}

func TestQ26_AdminSubsMultiSpaceBearerAndNoEmptyKeyLoopback(t *testing.T) {
	srv, _ := setupTestConsole(t, testConsoleKey)
	defer srv.Close()

	// (a) Bearer 后多空格应双侧 trim 后通过（修前返 403）
	rec := doReqWithRemote(srv, http.MethodGet, "/admin/subs", "Bearer  "+testConsoleKey, "127.0.0.1:1234")
	if rec.Code != http.StatusOK || isCover(rec) {
		t.Fatalf("Bearer 双空格访问 /admin/subs = %d, want 200", rec.Code)
	}

	// (b) 空 adminKey + 回环调用 AdminHandler 不应免密放行
	ah := NewAdminHandler("", nil, nil, nil)
	recA := httptest.NewRecorder()
	ah.TryServe(recA, legacyReq(http.MethodGet, "/admin/subs", "", "127.0.0.1:1234"))
	if recA.Code != http.StatusForbidden {
		t.Fatalf("空 adminKey 回环访问 AdminHandler = %d, want 403", recA.Code)
	}

	// (c) 空 adminKey + 回环调用 ConsoleHandler 不应免密放行
	ch := NewConsoleHandler("", nil, nil, nil, nil, nil, nil, nil)
	recC := httptest.NewRecorder()
	ch.TryServe(recC, legacyReq(http.MethodGet, "/console/api/status", "", "127.0.0.1:1234"))
	if recC.Code != http.StatusForbidden {
		t.Fatalf("空 adminKey 回环访问 ConsoleHandler = %d, want 403", recC.Code)
	}
}

func TestQ26_BannedIPBlockedOnServeShellAndUsageAPI_NoRecordFailure(t *testing.T) {
	f := newRemoteFixture(t, nil)
	recOn := f.do(http.MethodPut, "/admin/v1/usage-api", testAdminKey, map[string]bool{"enabled": true})
	if recOn.Code != http.StatusOK {
		t.Fatalf("enable usage-api: %d %s", recOn.Code, recOn.Body.String())
	}
	var uResp usageAPIState
	if err := json.Unmarshal(recOn.Body.Bytes(), &uResp); err != nil || uResp.MeteringKey == "" {
		t.Fatalf("usage state = %+v, err=%v", uResp, err)
	}
	jail := f.srv.quicServer.AuthJail()

	// (a) 被封 IP 请求隐藏壳应返回伪装站
	banIP(jail, "198.51.100.22")
	recShell := doReqWithRemote(f.srv, http.MethodGet, ConsoleShellPath(testAdminKey), "", "198.51.100.22:1234")
	if strings.Contains(recShell.Body.String(), "AERO Edge Console") {
		t.Fatal("被封 IP 仍拿到了控制台外壳")
	}

	// (b) 被封 IP 带正确 metering_key 请求 /v1/status 应返回伪装站
	banIP(jail, "198.51.100.23")
	recU := doReqWithRemote(f.srv, http.MethodGet, "/v1/status", "Bearer "+uResp.MeteringKey, "198.51.100.23:1234")
	if !isCover(recU) {
		t.Fatalf("被封 IP 仍可访问 /v1/status: %d %s", recU.Code, recU.Header().Get("Content-Type"))
	}

	// (c) /v1/status 错密钥与错外壳路径均不计入 AuthFailureJail
	for i := 0; i < 15; i++ {
		_ = doReqWithRemote(f.srv, http.MethodGet, "/v1/status", "Bearer wrong-meter", "198.51.100.24:1234")
		_ = doReqWithRemote(f.srv, http.MethodGet, "/console/0000000000000000/", "", "198.51.100.24:1234")
	}
	if jail.IsBanned("198.51.100.24") {
		t.Fatal("serveShell 或 usageAPI 错误请求误将 IP 计入了 AuthFailureJail")
	}
}
