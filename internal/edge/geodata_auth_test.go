// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

var geoDataPaths = []string{"/api/v1/geodata/direct", "/geodata/direct-list"}

func newGeoAuthServer(t *testing.T) *Server {
	t.Helper()
	srv, err := NewServer(ServerConfig{
		Listen:                     ":0",
		Domain:                     "localhost",
		DataDir:                    t.TempDir(),
		AdminKey:                   testConsoleKey,
		AllowSelfSignedCertForTest: true,
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	return srv
}

func geoGet(srv *Server, method, path, token, remote string) *http.Response {
	req := httptest.NewRequest(method, path, nil)
	if remote != "" {
		req.RemoteAddr = remote
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	return w.Result()
}

// 没有 token、token 错误、过期，都必须与随机路径同形（状态码、Content-Type、正文），
// 否则扫描器一次 GET 就能认出节点（仓库公开，路径已知）。
func TestGeoDataAuth_UnauthenticatedLooksLikeRandomPath(t *testing.T) {
	srv := newGeoAuthServer(t)
	srv.validator.AddToken("expired-opaque-token", "t", time.Millisecond)
	time.Sleep(10 * time.Millisecond)

	ref := geoGet(srv, http.MethodGet, "/zz-no-such-path", "", "")
	refBody, _ := io.ReadAll(ref.Body)

	cases := map[string]string{"无 token": "", "错误 token": "no-such-token", "已过期 token": "expired-opaque-token"}
	for _, path := range geoDataPaths {
		for name, tok := range cases {
			resp := geoGet(srv, http.MethodGet, path, tok, "")
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != ref.StatusCode || resp.Header.Get("Content-Type") != ref.Header.Get("Content-Type") || string(body) != string(refBody) {
				t.Fatalf("%s %s：应与随机路径同形，得到 %d %q（%d 字节），参照 %d %q（%d 字节）",
					path, name, resp.StatusCode, resp.Header.Get("Content-Type"), len(body), ref.StatusCode, ref.Header.Get("Content-Type"), len(refBody))
			}
			if resp.Header.Get("ETag") != "" {
				t.Fatalf("%s %s：不应带 ETag", path, name)
			}
		}
		// 未鉴权的 POST 也不能露出 405 与自有文本，同样是伪装页
		resp := geoGet(srv, http.MethodPost, path, "", "")
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != ref.StatusCode || string(body) != string(refBody) {
			t.Fatalf("%s 未鉴权 POST：应与随机路径同形，得到 %d", path, resp.StatusCode)
		}
	}
}

// 有效 token：200 + ETag，条件请求 304，HEAD 无正文，POST 仍是 405。
func TestGeoDataAuth_ValidTokenServes(t *testing.T) {
	srv := newGeoAuthServer(t)
	srv.validator.AddToken("valid-opaque-token", "t", time.Hour)

	for _, path := range geoDataPaths {
		resp := geoGet(srv, http.MethodGet, path, "valid-opaque-token", "")
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || len(body) == 0 {
			t.Fatalf("%s：有效 token 应得 200 与名单，得到 %d（%d 字节）", path, resp.StatusCode, len(body))
		}
		etag := resp.Header.Get("ETag")
		if etag == "" {
			t.Fatalf("%s：应带 ETag", path)
		}

		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer valid-opaque-token")
		req.Header.Set("If-None-Match", etag)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusNotModified {
			t.Fatalf("%s：If-None-Match 应得 304，得到 %d", path, w.Code)
		}

		if h := geoGet(srv, http.MethodHead, path, "valid-opaque-token", ""); h.StatusCode != http.StatusOK {
			t.Fatalf("%s：HEAD 应得 200，得到 %d", path, h.StatusCode)
		}
		if p := geoGet(srv, http.MethodPost, path, "valid-opaque-token", ""); p.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s：已鉴权的 POST 应得 405，得到 %d", path, p.StatusCode)
		}
	}
}

// 带了错误 token 计入认证失败封禁；被封的来源即使换成有效 token 也只看到伪装站。
// 已知 token 的过期不计入封禁（与数据面一致，客户端会刷新订阅）。
func TestGeoDataAuth_BadTokenCountsTowardBanButExpiredDoesNot(t *testing.T) {
	srv := newGeoAuthServer(t)
	srv.validator.AddToken("valid-opaque-token", "t", time.Hour)
	srv.validator.AddToken("expired-opaque-token", "t", time.Millisecond)
	time.Sleep(10 * time.Millisecond)
	jail := srv.quicServer.AuthJail()
	if jail == nil {
		t.Fatal("测试前提：服务端应有认证失败封禁表")
	}

	const expiredIP = "198.51.100.10"
	for i := 0; i < 50; i++ {
		geoGet(srv, http.MethodGet, geoDataPaths[0], "expired-opaque-token", expiredIP+":1000")
	}
	if jail.IsBanned(expiredIP) {
		t.Fatal("已知 token 过期不应计入封禁")
	}

	const badIP = "198.51.100.20"
	for i := 0; i < 50 && !jail.IsBanned(badIP); i++ {
		geoGet(srv, http.MethodGet, geoDataPaths[0], "no-such-token", badIP+":1000")
	}
	if !jail.IsBanned(badIP) {
		t.Fatal("反复带错误 token 应被封禁")
	}
	ref := geoGet(srv, http.MethodGet, "/zz-no-such-path", "", badIP+":1000")
	refBody, _ := io.ReadAll(ref.Body)
	resp := geoGet(srv, http.MethodGet, geoDataPaths[0], "valid-opaque-token", badIP+":1000")
	body, _ := io.ReadAll(resp.Body)
	if string(body) != string(refBody) {
		t.Fatal("被封来源即使带有效 token 也应只看到伪装站")
	}
}
