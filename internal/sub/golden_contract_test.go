// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// 跨组件黄金样本（api/testdata）：文件内容必须等于中台的实际输出；节点与客户端的测试读同一份文件。
// AERO_WRITE_GOLDEN=1 时重新生成（只在有意改变线上格式时使用，并同步改契约）。
func checkGolden(t *testing.T, name string, got any) {
	t.Helper()
	b, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("..", "..", "api", "testdata", name)
	if os.Getenv("AERO_WRITE_GOLDEN") == "1" {
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wantBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want, have any
	if err := json.Unmarshal(wantBytes, &want); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if err := json.Unmarshal(b, &have); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(want, have) {
		t.Fatalf("中台输出与黄金样本 %s 不一致：\n%s", name, b)
	}
}

// C5：中台订阅接口的实际线上输出（两个节点：一个在 443，一个在表内的 2083 且带 ECH）。
func TestGoldenMidSubscription(t *testing.T) {
	users := NewMemoryUserStore()
	u := &User{Username: "alice", UUID: "u_alice", Status: true, SubSlug: "aliceabc123", SubToken: "aero_tok_alice", AssignMode: AssignAll, // 样本要覆盖两种端口
		ExpireAt: time.Unix(1893456000, 0)}
	if _, err := users.CreateUser(u); err != nil {
		t.Fatal(err)
	}
	u.CreatedAt = time.Unix(1800000000, 0) // 内存库保存的是同一指针：固定时间让输出可复现

	eps, err := NewEndpointStore(filepath.Join(t.TempDir(), "eps.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ep := range []EndpointInfo{
		{VPSID: 1, Name: "us-1", Host: "us.example.net", IP: "198.51.100.7", Port: 443, Installed: true},
		{VPSID: 2, Name: "jp-1", Host: "jp.example.net", IP: "203.0.113.9", Port: 2083, Installed: true, ECHConfig: "AEXAMPLE"},
	} {
		if err := eps.Upsert(ep); err != nil {
			t.Fatal(err)
		}
	}
	vps := NewMemoryVPSStore()
	// 负载不同，节点顺序固定（EndpointStore.List 的顺序是随机的）
	vps.hosts[1] = &VPSHost{ID: 1, Name: "us-1", IP: "198.51.100.7", Status: "online", PurityScore: 95, Metrics: &HostMetrics{ProbeOK: true, CPUPercent: 10}}
	vps.hosts[2] = &VPSHost{ID: 2, Name: "jp-1", IP: "203.0.113.9", Status: "online", PurityScore: 80, Metrics: &HostMetrics{ProbeOK: true, CPUPercent: 50}}

	mux := http.NewServeMux()
	NewSubBuilder(users, eps, vps, nil).RegisterRoutes(mux)
	req := httptest.NewRequest(http.MethodGet, "https://mid.example.com/sub/aliceabc123", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body.String())
	}
	var doc any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "subscription-mid.json", doc)
}

// C4：中台 feed 接口的实际输出。四个账户：正常、停用（保留 token 哈希）、已到期、有效但没分到请求节点。
func TestGoldenMidFeed(t *testing.T) {
	const at = 1800000000 // 固定的“现在”
	fx := newFeedFixture(t)
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	issuer := &TokenIssuer{kid: "sub-golden", priv: ed25519.NewKeyFromSeed(seed), now: time.Now}
	fx.issuer, fx.feed.issuer = issuer, issuer
	fx.feed.now = func() time.Time { return time.Unix(at, 0) }

	for _, u := range []*User{
		{Username: "alice", UUID: "u_alice", Status: true, SubToken: "aero_tok_alice", ExpireAt: time.Unix(1893456000, 0), AssignMode: AssignAll},
		{Username: "bobby", UUID: "u_bobby", Status: false, SubToken: "aero_tok_bobby", ExpireAt: time.Unix(1893456000, 0), AssignMode: AssignAll},
		{Username: "carol", UUID: "u_carol", Status: true, SubToken: "aero_tok_carol", ExpireAt: time.Unix(at-3600, 0), AssignMode: AssignAll},
		{Username: "david", UUID: "u_david", Status: true, SubToken: "aero_tok_david", ExpireAt: time.Unix(1893456000, 0), AssignMode: AssignManual, NodeID: 99},
	} {
		if _, err := fx.store.CreateUser(u); err != nil {
			t.Fatal(err)
		}
		u.CreatedAt = time.Unix(at-86400, 0)
		fx.sync() // 逐个同步：rev 顺序固定
	}
	rec := fx.get(context.Background(), fx.key, "", "198.51.100.20:1000")
	payload := fx.verify(rec)
	checkGolden(t, "feed-mid.json", map[string]any{
		"description": "C4 黄金样本：sub 的实际 feed 输出；edge 用 public_key 与 feed_key 校验 envelope 并应用。payload 是 envelope 内容的可读副本。不要手改。",
		"kid":         issuer.kid,
		"public_key":  base64.StdEncoding.EncodeToString(issuer.priv.Public().(ed25519.PublicKey)),
		"feed_key":    fx.key,
		"envelope":    rec.Body.String(),
		"payload":     payload,
	})
}
