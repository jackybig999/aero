// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 回归（E3 建议）：改密时账号文件读不出来是服务端故障，返回 500 且不计入封禁表（原先按“旧密码错误”计封禁）。
func TestConsoleChangePasswordStorageErrorIs500AndNotJailed(t *testing.T) {
	srv, _, _, _, tok := setupTestConsoleWithSession(t, testConsoleKey)
	defer srv.Close()
	srv.consoleHandler.accounts = &verifyHookStore{AdminAccountStore: srv.consoleHandler.accounts, verifyErr: errors.New("parse admin account: boom")}
	body, _ := json.Marshal(map[string]string{"old_password": "whatever-old", "new_password": "BrandNewPassword!42"})
	for i := 0; i < 8; i++ {
		req := httptest.NewRequest(http.MethodPost, "/console/api/account/password", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.RemoteAddr = "198.51.100.71:1"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("change password #%d with broken account store = %d %s, want 500", i, rec.Code, rec.Body.String())
		}
	}
	if srv.quicServer.AuthJail().IsBanned("198.51.100.71") {
		t.Fatal("account storage errors during password change were counted as authentication failures")
	}
}

// 回归（E3 建议）：console_session.key 损坏导致会话签名器缺失时，带 Bearer 的请求仍只看到伪装站，
// 但不计入封禁表；登录返回 500（BASELINE #9 不变：未鉴权的 /console/api/* 不暴露接口）。
func TestConsoleSessionsUnavailableNotJailed(t *testing.T) {
	srv, _, user, pass, tok := setupTestConsoleWithSession(t, testConsoleKey)
	defer srv.Close()
	srv.consoleHandler.sessions = nil
	for i := 0; i < 8; i++ {
		req := httptest.NewRequest(http.MethodGet, "/console/api/account", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.RemoteAddr = "198.51.100.72:1"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if strings.Contains(rec.Body.String(), `"username"`) {
			t.Fatal("console API served without a session signer")
		}
		if strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("unauthenticated console API must render the cover site, got %d %q", rec.Code, rec.Header().Get("Content-Type"))
		}
		// 每轮都查：修复前第 5 次即被封，要在这里而不是后面的登录断言上暴露原因。
		if srv.quicServer.AuthJail().IsBanned("198.51.100.72") {
			t.Fatalf("missing session signer (server fault) was counted as authentication failures (after %d requests)", i+1)
		}
	}
	if lrec := loginReq(srv, user, pass, "198.51.100.72:1"); lrec.Code != http.StatusInternalServerError {
		t.Fatalf("login without a session signer = %d, want 500", lrec.Code)
	}
}

// 控制台脚本只接受当前 token 的续期头（E3 建议：改密前的旧请求晚到时不能用旧 epoch 的续期覆盖新 token）。
// 静态守卫：只检查源码里的关键判断还在（没有 JS 运行环境）；改写法时同步更新这里。
func TestConsoleJSRenewalOnlyForCurrentToken(t *testing.T) {
	if !strings.Contains(string(consoleJS), "renewed && sentToken === sessionToken") {
		t.Fatal("X-Aero-Session renewal must only apply to the token that was actually sent")
	}
}
