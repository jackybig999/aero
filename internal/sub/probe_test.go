// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
package sub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// 归属查询用本地假服务（不联网）：区域由国家/城市/AS 拼成，且返回里的标记被净化；接口失败时回落到固定文案。
func TestResolveIPRegionAndASN(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "198.51.100.9") {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","country":"Hong Kong","countryCode":"HK","city":"<b>Central</b>","as":"AS13335 Cloudflare"}`))
	}))
	defer srv.Close()
	prev := geoAPIBase
	geoAPIBase = srv.URL + "/json/"
	t.Cleanup(func() { geoAPIBase = prev })

	region := ResolveIPRegion("198.51.100.7")
	if !strings.Contains(region, "AS13335") || strings.ContainsAny(region, "<>") || !strings.Contains(region, "Central") {
		t.Fatalf("region = %q，应含 AS 号、城市，且不含 HTML 标记", region)
	}
	if fb := ResolveIPRegion("198.51.100.9"); fb != "全球骨干接入点 (AS-Direct)" {
		t.Fatalf("接口失败应回落到固定文案，got %q", fb)
	}
}

func TestNodeLifecycleSyncOnUninstall(t *testing.T) {
	nodeSvc := NewNodeService()
	n, err := nodeSvc.CreateNode("edge-test", "edge", "1.2.3.4", "aero-quic", 443, 500, false, 100, 99)
	if err != nil {
		t.Fatalf("failed to create node: %v", err)
	}
	if n == nil {
		t.Fatalf("expected non-nil node")
	}

	// Verify node exists
	list, _ := nodeSvc.ListAll()
	if len(list) != 1 {
		t.Fatalf("expected 1 node, got %d", len(list))
	}

	// Simulate AERO Edge uninstall: DeleteMatching
	deleted, err := nodeSvc.DeleteMatching(99, "1.2.3.4")
	if err != nil {
		t.Fatalf("DeleteMatching failed: %v", err)
	}
	if len(deleted) != 1 {
		t.Errorf("expected 1 deleted node, got %d", len(deleted))
	}

	// Verify node is completely removed
	listAfter, _ := nodeSvc.ListAll()
	if len(listAfter) != 0 {
		t.Errorf("expected 0 nodes after uninstall, got %d", len(listAfter))
	}
	availAfter, _ := nodeSvc.ListAvailable()
	if len(availAfter) != 0 {
		t.Errorf("expected 0 available nodes after uninstall, got %d", len(availAfter))
	}
}

// 回归：/sub/superadmin 与 /sub/{管理员用户名} 曾无鉴权返回全节点管理员订阅。
// 管理员只能通过自身随机 slug 取订阅，且该订阅不限期、标记 unrestricted。
func TestSubAdminOnlyViaOwnSlug(t *testing.T) {
	uDB := NewMemoryUserStore()
	adminTok, err := GenerateUserToken()
	if err != nil {
		t.Fatal(err)
	}
	adminSlug := "admin" + adminTok
	if _, err := uDB.CreateUser(&User{ID: 1, Username: "admin", SubSlug: adminSlug, SubToken: "token-admin", Status: true, IsStaff: true}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewSubBuilder(uDB, nil, nil, nil).RegisterRoutes(mux)

	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec
	}
	for _, path := range []string{"/sub/superadmin", "/sub/admin"} {
		if rec := get(path); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, rec.Code)
		}
	}
	rec := get("/sub/" + adminSlug)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET own admin slug = %d, want 200", rec.Code)
	}
	var doc struct {
		Unrestricted bool   `json:"unrestricted"`
		SubURL       string `json:"sub_url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if !doc.Unrestricted {
		t.Error("admin subscription is not marked unrestricted")
	}
	if doc.SubURL != "" && !strings.HasSuffix(doc.SubURL, "/sub/"+adminSlug) {
		t.Errorf("sub_url %q does not use the admin's own slug", doc.SubURL)
	}
}

func TestDiagCache_Concurrency(t *testing.T) {
	vpsID := uint64(9999)
	InvalidateDiagCache(vpsID)

	baseDiag := map[string]any{
		"domain": "test.aero",
		"online": true,
		"nodes":  []any{"node1", "node2"},
	}
	diagCacheMu.Lock()
	diagCache[vpsID] = diagCacheEntry{
		diag:      cloneDiagMap(baseDiag),
		createdAt: time.Now(),
	}
	diagCacheMu.Unlock()

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			diagCacheMu.RLock()
			cached, ok := diagCache[vpsID]
			var res map[string]any
			if ok && time.Since(cached.createdAt) < 3*time.Second {
				res = cloneDiagMap(cached.diag)
			}
			diagCacheMu.RUnlock()

			if res != nil {
				res["purity"] = map[string]any{"worker": workerID}
				if res["domain"] != "test.aero" {
					t.Errorf("expected domain test.aero, got %v", res["domain"])
				}
			}
		}(i)
	}
	wg.Wait()
	InvalidateDiagCache(vpsID)
}
