// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// 本系统源码公开，所有“只有本系统才有”的路径都是已知的：扫描器无需猜，直接逐个 GET/POST 就能认出节点。
// 所以未鉴权时，每条已知路径的响应（状态码、Content-Type、正文）都必须与随机路径完全一致。
// 新增面向外部的路径时把它加进下面的清单；清单里的路径一律“未鉴权看到伪装站”。
var knownUnauthPaths = []string{
	"/", "/robots.txt", "/metrics",
	// 直连名单（S2 起需要节点 token）
	"/api/v1/geodata/direct", "/api/v1/geodata/direct/", "/geodata/direct-list", "/geodata/direct-list/",
	// 计量与状态接口（只认计量密钥）
	"/v1/usage", "/v1/status",
	// 旧管理面与远程管理接口（只认 admin_key）
	"/admin", "/admin/", "/admin/status", "/admin/subs", "/admin/tokens", "/admin/version", "/admin/reload",
	"/admin/v1/status", "/admin/v1/restart", "/admin/v1/cert/reload", "/admin/v1/geodata/update",
	"/health", "/healthz", "/readyz",
	// 控制台（外壳在隐藏路径，API 认会话 token）
	"/console", "/console/", "/console/api/status", "/console/api/login", "/console/api/users",
	// DoH（GET 未鉴权同样是伪装站；POST 见下面的单独断言）
	"/dns-query",
}

// 已知且有意保留的例外：/sub/ 未命中返回 404（POST 返回 405），正文与 Content-Type 与伪装站一致，只有状态码不同。
// 客户端按状态码判断订阅是否存在（client/sub.go 对 404 的处理），1.0.7 起明确保留；若要抹掉这个差别，
// 需要让伪装站对所有未知路径也返回 404，并同步改客户端，属于产品取舍，须用户决定。
var knownSubPaths = []string{"/sub/", "/sub/zz-no-such-slug"}

type respShape struct {
	code int
	ct   string
	sum  [32]byte
	n    int
}

func shapeOf(srv *Server, method, path string) respShape {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = "198.51.100.77:4000" // 非回环：/healthz 只对本机开放
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	res := w.Result()
	body, _ := io.ReadAll(res.Body)
	return respShape{code: res.StatusCode, ct: res.Header.Get("Content-Type"), sum: sha256.Sum256(body), n: len(body)}
}

func TestUnauthenticatedKnownPathsLookLikeRandomPath(t *testing.T) {
	srv := newGeoAuthServer(t)
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodHead} {
		ref := shapeOf(srv, method, "/zz-random-"+method)
		for _, p := range knownUnauthPaths {
			// POST /dns-query 是 TCP/443 的固定 405（纯 HTTP/3 门禁），下面单独断言，不与随机路径比较
			if method == http.MethodPost && p == "/dns-query" {
				continue
			}
			got := shapeOf(srv, method, p)
			if got.code != ref.code || got.ct != ref.ct || got.sum != ref.sum {
				t.Errorf("%s %s 与随机路径不同形：得到 %d %q（%d 字节），随机路径 %d %q（%d 字节）",
					method, p, got.code, got.ct, got.n, ref.code, ref.ct, ref.n)
			}
		}
	}
	// /sub/：正文与 Content-Type 必须与伪装站一致，状态码固定（GET/HEAD 为 404，POST 为 405，无 slug 的 /sub/ 为 404）
	ref := shapeOf(srv, http.MethodGet, "/zz-random-sub")
	for _, p := range knownSubPaths {
		postCode := 405 // /sub/{slug} 的 POST；没有 slug 的 /sub/ 在路由前就未命中，是 404
		if p == "/sub/" {
			postCode = 404
		}
		for method, wantCode := range map[string]int{http.MethodGet: 404, http.MethodHead: 404, http.MethodPost: postCode} {
			got := shapeOf(srv, method, p)
			if method == http.MethodHead {
				if got.code != wantCode || got.ct != ref.ct {
					t.Errorf("HEAD %s：得到 %d %q，期望 %d %q", p, got.code, got.ct, wantCode, ref.ct)
				}
				continue
			}
			if got.code != wantCode || got.ct != ref.ct || got.sum != ref.sum {
				t.Errorf("%s %s：应为 %d 且正文与伪装站一致，得到 %d %q（%d 字节）", method, p, wantCode, got.code, got.ct, got.n)
			}
		}
	}
	if got := shapeOf(srv, http.MethodPost, "/dns-query"); got.code != http.StatusMethodNotAllowed {
		t.Errorf("TCP 上 POST /dns-query 应为固定 405，得到 %d", got.code)
	} else if fmt.Sprint(got.ct) != "text/html; charset=utf-8" {
		t.Errorf("TCP 上 POST /dns-query 的 405 应带伪装页，Content-Type=%q", got.ct)
	}
}
