// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package ops

import (
	"net/http"
	"net/http/httptest"
	"os"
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
	ep.AdminKey, ep.HasAdmin, ep.FeedKeyHash = secret, true, "fk-SECRET"
	eps, err := NewEndpointStore(filepath.Join(t.TempDir(), "eps.json"), testBox(t))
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
			for _, bad := range []string{secret, "fk-SECRET"} {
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

// testBox 给节点登记测试用的主密钥。
func testBox(t *testing.T) *SecretBox {
	t.Helper()
	box, err := NewSecretBox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return box
}

// TestEndpointStoreEncryptsAdminKey：旧明文文件启动即改写为密文，重启能解回；主密钥不对时启动失败且文件不被改动。
func TestEndpointStoreEncryptsAdminKey(t *testing.T) {
	const key = "plaintext-admin-key-0123456789abcdef"
	path := filepath.Join(t.TempDir(), "eps.json")
	if err := os.WriteFile(path, []byte(`{"items":[{"vps_id":1,"admin_key":"`+key+`","has_admin":true}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	box := testBox(t)
	for _, step := range []string{"migrate", "reload"} {
		eps, err := NewEndpointStore(path, box)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if ep, ok := eps.Get(1); !ok || ep.AdminKey != key || ep.AdminKeyEnc != "" {
			t.Fatalf("%s: in-memory key wrong: %v", step, ok)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), key) || !strings.Contains(string(raw), "admin_key_enc") {
			t.Fatalf("%s: key must be stored encrypted: %s", step, raw)
		}
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewEndpointStore(path, testBox(t)); err == nil {
		t.Fatal("wrong master key must fail to load")
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
		t.Fatalf("file changed after failed load: %v", err)
	}
}
