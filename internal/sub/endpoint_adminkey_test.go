// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// 节点管理密钥只供中台后端调用 C13：管理接口的响应体（查询、刷新、安装接口）一律不得含密钥明文，
// has_admin 照常告知是否已登记（前端的“已登记”显示走诊断接口的 admin_key_set，不读本字段）。
func TestEndpointResponsesNeverContainAdminKey(t *testing.T) {
	const secret = "adm-0123456789abcdef0123456789abcdef-SECRET"
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"2.1.4"}`))
	})
	ep.AdminKey, ep.HasAdmin, ep.MeteringKey, ep.FeedKeyHash = secret, true, "mk-SECRET", "fk-SECRET"
	eps, err := NewEndpointStore(filepath.Join(t.TempDir(), "eps.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := eps.Upsert(ep); err != nil {
		t.Fatal(err)
	}
	svc := &VPSService{eps: eps}
	aero, vps := NewAeroHandler(svc), NewVPSHandler(svc)

	cases := []struct {
		name   string
		method string
		call   func(http.ResponseWriter, *http.Request)
	}{
		{"GET endpoint", http.MethodGet, aero.GetEndpoint},
		{"POST endpoint/refresh", http.MethodPost, aero.RefreshEndpoint},
		{"POST install-aero", http.MethodPost, vps.InstallAero},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(c.method, "/", nil)
			req.SetPathValue("id", "7")
			rec := httptest.NewRecorder()
			c.call(rec, req)
			body := rec.Body.String()
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, body)
			}
			for _, bad := range []string{secret, "mk-SECRET", "fk-SECRET"} {
				if strings.Contains(body, bad) {
					t.Fatalf("响应含 %q: %s", bad, body)
				}
			}
			// 字段保留（兼容旧前端）但必须为空；has_admin 照常告知是否已登记
			if !strings.Contains(body, `"admin_key":""`) || !strings.Contains(body, `"has_admin":true`) {
				t.Fatalf("admin_key 应为空串且保留 has_admin: %s", body)
			}
		})
	}
	// 后端仍持有密钥（刷新不得把库里的密钥清掉）
	if stored, _ := eps.Get(7); stored.AdminKey != secret {
		t.Fatalf("存储里的管理密钥被改动: %q", stored.AdminKey)
	}
}
