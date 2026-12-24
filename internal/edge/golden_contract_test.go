// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// C4 黄金样本（api/testdata/feed-mid.json，中台的实际输出）：节点走真实的验签、应用、鉴权路径。
// 重点是 ADR-0034 依赖的行为：停用或没分到本节点、且保留 token 哈希的账户回
// EDGE_AUTH_TOKEN_REVOKED（已知 token，不计封禁），而不是“未知 token”。
func TestGoldenMidFeedApplies(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "api", "testdata", "feed-mid.json"))
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Kid       string `json:"kid"`
		PublicKey string `json:"public_key"`
		FeedKey   string `json:"feed_key"`
		Envelope  string `json:"envelope"`
	}
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	keys, err := parseTokenIssuers(map[string]string{g.Kid: g.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	table, err := NewAccountTable("")
	if err != nil {
		t.Fatal(err)
	}
	table.now = func() time.Time { return time.Unix(1800000000, 0) }
	p, err := NewFeedPuller("https://mid.example.com/v1/edge/feed", g.FeedKey, keys, table)
	if err != nil {
		t.Fatal(err)
	}
	page, err := p.verify([]byte(g.Envelope), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := table.Apply(page); err != nil {
		t.Fatal(err)
	}
	srv := NewQUICServer(NewValidator(), nil, nil, nil, nil)
	t.Cleanup(srv.Close)
	srv.SetAccountTable(table)
	for token, want := range map[string]error{
		"aero_tok_alice":  nil,
		"aero_tok_bobby":  ErrTokenRevoked,
		"aero_tok_carol":  ErrTokenExpired,
		"aero_tok_david":  ErrTokenRevoked, // 账户有效，但分到了别的节点
		"aero_tok_nobody": ErrTokenInvalid,
	} {
		if _, err := srv.checkToken(token); !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", token, err, want)
		}
	}
	// 1.1.0 追加的 max_devices：节点按它限设备数
	const aliceUID = "a11ce000000000000000000000000001"
	if uid, max := srv.deviceIdentity("aero_tok_alice", nil); uid != aliceUID || max != 3 {
		t.Errorf("device identity = %q %d, want %s 3", uid, max, aliceUID)
	}
	if e := table.entries[aliceUID]; e == nil || e.MaxDevices != 3 {
		t.Errorf("max_devices not read from the feed: %+v", e)
	} else if e.Slug != "aliceabc123" || e.Token != "aero_tok_alice" || e.PaidUntil != 1893456000 ||
		!slices.Equal(e.Hosts, []string{"n1.example.com", "n2.example.com"}) { // 节点代中台回订阅用
		t.Errorf("subscription fields not read from the feed: %+v", e)
	}
}

// C5：节点订阅的实际输出。AERO_WRITE_GOLDEN=1 时重新生成；客户端测试与 tests/contract 读同一批文件。
// 两个样本：443 与表内的 2083；节点监听在哪个端口，订阅里都不带端口（ADR-0034）。
func TestGoldenNodeSubscription(t *testing.T) {
	checkNodeGolden(t, "subscription-node.json", "us.example.net:443")
	checkNodeGolden(t, "subscription-node-altport.json", "us.example.net:2083")
}

func checkNodeGolden(t *testing.T, name, address string) {
	t.Helper()
	store, err := newSubStoreT(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure(EnsureSubParams{Name: "us-1", Host: "us.example.net", SNI: "us.example.net", IP: "198.51.100.7",
		Token: "tok_main", Address: address}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertUserSub(UserSub{Username: "alice", Slug: "alice123456", Token: "tok_alice", ExpireAt: 1893456000}); err != nil {
		t.Fatal(err)
	}
	us, _ := store.GetUserSub("alice123456")
	body, err := store.UserDocumentJSON(us, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["createdAt"]; ok {
		got["createdAt"] = float64(1800000000) // 生成时刻，固定后比较
	}
	path := filepath.Join("..", "..", "api", "testdata", name)
	if os.Getenv("AERO_WRITE_GOLDEN") == "1" {
		out, _ := json.MarshalIndent(got, "", "  ")
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wantBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]any
	if err := json.Unmarshal(wantBytes, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("节点订阅与黄金样本 %s 不一致：\n%s", name, body)
	}
}

// 落盘的旧用户订阅（中台推送过的多节点条目）带端口与 alt_ports，输出时一样去掉（ADR-0034）。
func TestUserSubscriptionStripsStoredPorts(t *testing.T) {
	store, err := newSubStoreT(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertUserSub(UserSub{Username: "old", Slug: "old123456", Token: "tok_old",
		Servers: []SubServer{{Name: "jp", Host: "jp.example.net:2083", Address: "jp.example.net:2083", SNI: "jp.example.net", Token: "x", Protocol: "connect-ip"}}}); err != nil {
		t.Fatal(err)
	}
	us, _ := store.GetUserSub("old123456")
	body, err := store.UserDocumentJSON(us, 0)
	if err != nil {
		t.Fatal(err)
	}
	var doc SubDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Servers) != 1 || doc.Servers[0].Address != "jp.example.net" || doc.Servers[0].Host != "jp.example.net" {
		t.Fatalf("servers = %+v", doc.Servers)
	}
	if strings.Contains(string(body), "2083") || strings.Contains(string(body), "alt_ports") {
		t.Fatalf("订阅里不应有端口: %s", body)
	}
}
