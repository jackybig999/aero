// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// 清理推送副本：只删 center_managed 的；删前归档、归档可推回；节点没在拉 feed 时不动。
func TestPushedCleanup(t *testing.T) {
	resetEdgeAuthBreaker(t)
	var mu sync.Mutex
	subs := map[string]string{ // slug → 节点上的记录
		"alice111111": `{"username":"alice","slug":"alice111111","token":"tok_a","max_devices":2}`,
		"local222222": `{"username":"local","slug":"local222222","token":"tok_l"}`,
	}
	managed := map[string]bool{"alice111111": true}
	feedOK := time.Now().Unix()
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/admin/v1/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"feed_enabled": true, "feed_last_ok": feedOK})
		case r.URL.Path == "/admin/v1/users":
			items := []map[string]any{}
			for slug := range subs {
				items = append(items, map[string]any{"uid": nodeLocalUID(slug), "username": strings.TrimRight(slug, "12"), "center_managed": managed[slug]})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items, "total": len(items)})
		case r.Method == http.MethodGet:
			list := []json.RawMessage{}
			for _, rec := range subs {
				list = append(list, json.RawMessage(rec))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"subs": list})
		case r.Method == http.MethodDelete:
			delete(subs, r.URL.Query().Get("slug"))
			_, _ = io.WriteString(w, `{"ok":true}`)
		case r.Method == http.MethodPost:
			var req struct {
				Subs []json.RawMessage `json:"subs"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			for _, raw := range req.Subs {
				var rec struct {
					Slug string `json:"slug"`
				}
				_ = json.Unmarshal(raw, &rec)
				var compact bytes.Buffer
				_ = json.Compact(&compact, raw)
				subs[rec.Slug] = compact.String()
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "synced_count": len(req.Subs)})
		}
	})
	dir := t.TempDir()
	eps, err := NewEndpointStore(filepath.Join(dir, "aero_endpoints.json"))
	if err != nil {
		t.Fatal(err)
	}
	ep.Installed = true
	if err := eps.Upsert(ep); err != nil {
		t.Fatal(err)
	}
	run := func(mode, restore string) (string, error) {
		var out bytes.Buffer
		err := RunPushedCleanup(context.Background(), dir, mode, restore, &out)
		if strings.Contains(out.String(), "tok_") || strings.Contains(out.String(), "111111") {
			t.Fatalf("输出含凭据: %s", out.String())
		}
		return out.String(), err
	}
	before := subs["alice111111"]

	if out, err := run("list", ""); err != nil || !strings.Contains(out, "1 pushed users") || len(subs) != 2 {
		t.Fatalf("list: %v %s", err, out)
	}
	feedOK = 0 // 节点没在拉 feed：删了在用账户就断了
	if _, err := run("apply", ""); err == nil || len(subs) != 2 {
		t.Fatalf("apply on a node without feed must be refused: %v, %d left", err, len(subs))
	}
	feedOK = time.Now().Unix()
	if out, err := run("apply", ""); err != nil {
		t.Fatalf("apply: %v %s", err, out)
	}
	if _, ok := subs["alice111111"]; ok || subs["local222222"] == "" {
		t.Fatalf("应只删推送副本: %v", subs)
	}
	archives, err := filepath.Glob(filepath.Join(dir, "pushed-cleanup-*.json"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("archives %v %v", archives, err)
	}
	if st, err := os.Stat(archives[0]); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("归档权限: %v %v", st.Mode(), err)
	}
	if out, err := run("", archives[0]); err != nil || subs["alice111111"] != before {
		t.Fatalf("restore: %v %s %s", err, out, subs["alice111111"])
	}
}
