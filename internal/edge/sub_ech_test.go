// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const subECHOwnHost = "n1.example.com"

func writeStaleSubMeta(t *testing.T, dir string) {
	t.Helper()
	// 旧版本留下的 sub_meta.json：本节点条目带着已失效的 ech（含旧字段名 ech_config / echConfig），另有一个别的节点的条目。
	raw := `{
  "document": {"version":"aero/3.0","servers":[{"name":"default","host":"n1.example.com","address":"n1.example.com","token":"t","sni":"n1.example.com","protocol":"connect-ip","ech":"STALE_DOC"}]},
  "user_subs": {
    "alice123456": {"username":"alice","slug":"alice123456","token":"tok_alice","expireAt":0,"createdAt":1,"servers":[
      {"name":"own","host":"n1.example.com","address":"n1.example.com","token":"x","sni":"n1.example.com","protocol":"connect-ip","ech_config":"STALE_SNAKE"},
      {"name":"own2","host":"N1.Example.com:443","token":"x","sni":"n1.example.com","protocol":"connect-ip","echConfig":"STALE_CAMEL"},
      {"name":"other","host":"n2.example.com","address":"n2.example.com","token":"x","sni":"n2.example.com","protocol":"connect-ip","ech":"OTHER_NODE_ECH"}
    ]}
  }
}`
	if err := os.WriteFile(filepath.Join(dir, "sub_meta.json"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
}

func userServers(t *testing.T, s *SubStore, slug string) map[string]SubServer {
	t.Helper()
	sub, ok := s.GetUserSub(slug)
	if !ok {
		t.Fatalf("没有用户订阅 %s", slug)
	}
	raw, err := s.UserDocumentJSON(sub, 0)
	if err != nil {
		t.Fatal(err)
	}
	var doc SubDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]SubServer{}
	for _, sv := range doc.Servers {
		out[sv.Name] = sv
	}
	return out
}

// 没有私钥：本节点条目的 ech 一律为空（配置字符串、旧文档、旧用户订阅里的值都不再下发），别的节点的条目原样保留；
// 磁盘上本节点条目的旧值（含旧字段名）被改写掉，回滚到旧二进制也不会再读到。
func TestSubECH_NoKeysClearsStaleOwnECHButKeepsOtherNodes(t *testing.T) {
	dir := t.TempDir()
	writeStaleSubMeta(t, dir)
	s, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetOwnECH([]string{subECHOwnHost}, ""); err != nil {
		t.Fatalf("SetOwnECH: %v", err)
	}
	if err := s.Ensure(EnsureSubParams{Name: "default", Host: subECHOwnHost, Address: subECHOwnHost, SNI: subECHOwnHost, Token: "t", ECH: "STALE_CONFIG_STRING", ECHConfig: "STALE_CONFIG_STRING2"}); err != nil {
		t.Fatal(err)
	}

	if got := s.meta.Document.Servers[0].ECH; got != "" {
		t.Fatalf("默认条目的 ech = %q，没有私钥时必须为空", got)
	}
	us := userServers(t, s, "alice123456")
	if us["own"].ECH != "" || us["own2"].ECH != "" {
		t.Fatalf("本节点的用户订阅条目应清空 ech: own=%q own2=%q", us["own"].ECH, us["own2"].ECH)
	}
	if us["other"].ECH != "OTHER_NODE_ECH" {
		t.Fatalf("别的节点的条目不能碰: %q", us["other"].ECH)
	}
	for _, f := range []string{"sub_meta.json", "client-sub.json"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		for _, stale := range []string{"STALE_DOC", "STALE_SNAKE", "STALE_CAMEL", "STALE_CONFIG_STRING"} {
			if strings.Contains(string(b), stale) {
				t.Fatalf("%s 里还留着旧的 ech 值 %s", f, stale)
			}
		}
	}
	// 用户订阅已迁入 users.db：纠正必须落库——重新打开后本节点条目仍是清空的，别的节点的条目原样保留。
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	re, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer re.Close()
	persisted := userServers(t, re, "alice123456")
	if persisted["own"].ECH != "" || persisted["own2"].ECH != "" {
		t.Fatalf("纠正没有落库: own=%q own2=%q", persisted["own"].ECH, persisted["own2"].ECH)
	}
	if persisted["other"].ECH != "OTHER_NODE_ECH" {
		t.Fatalf("别的节点的 ech 在库里被改了: %q", persisted["other"].ECH)
	}
}

// 有私钥：本节点条目的 ech 取服务端当前配置，覆盖配置字符串与旧值；别的节点不碰。
func TestSubECH_WithKeysPublishesCurrentConfigForOwnEntriesOnly(t *testing.T) {
	dir := t.TempDir()
	writeStaleSubMeta(t, dir)
	s, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	const current = "CURRENT_CONFIG_LIST"
	if err := s.SetOwnECH([]string{subECHOwnHost}, current); err != nil {
		t.Fatal(err)
	}
	if err := s.Ensure(EnsureSubParams{Name: "default", Host: subECHOwnHost, Address: subECHOwnHost, SNI: subECHOwnHost, Token: "t", ECH: "STALE_CONFIG_STRING"}); err != nil {
		t.Fatal(err)
	}
	if got := s.meta.Document.Servers[0].ECH; got != current {
		t.Fatalf("默认条目的 ech = %q，应为当前配置", got)
	}
	us := userServers(t, s, "alice123456")
	if us["own"].ECH != current || us["own2"].ECH != current {
		t.Fatalf("本节点的用户订阅条目应是当前配置: own=%q own2=%q", us["own"].ECH, us["own2"].ECH)
	}
	if us["other"].ECH != "OTHER_NODE_ECH" {
		t.Fatalf("别的节点的条目不能碰: %q", us["other"].ECH)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "client-sub.json"))
	if !strings.Contains(string(b), current) || strings.Contains(string(b), "STALE") {
		t.Fatalf("client-sub.json 应只含当前配置:\n%s", b)
	}
}

// 服务端配置里写了 ech 字符串但没有开 ECH（或开了但私钥是另外生成的）：订阅里下发的只能是私钥对应的配置。
func TestSubECH_ServerWiringIgnoresConfigStringWithoutKeys(t *testing.T) {
	isolateECHCertDirs(t)
	cfg, _, _, _, _ := echSrvConfig(t)
	cfg.ECHEnabled, cfg.ECHPublicName, cfg.ECHPublicCertFile, cfg.ECHPublicKeyFile = false, "", "", ""
	cfg.ECH = "STALE_CONFIG_STRING"
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	b, _ := os.ReadFile(filepath.Join(cfg.DataDir, "client-sub.json"))
	if strings.Contains(string(b), "STALE_CONFIG_STRING") || strings.Contains(string(b), `"ech"`) {
		t.Fatalf("没有开启 ECH 时订阅不能带 ech:\n%s", b)
	}

	// 开启 ECH：订阅里是私钥对应的配置，不是配置字符串
	cfg2, _, _, _, _ := echSrvConfig(t)
	cfg2.ECH = "STALE_CONFIG_STRING"
	srv2, err := NewServer(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	b2, _ := os.ReadFile(filepath.Join(cfg2.DataDir, "client-sub.json"))
	var doc SubDocument
	if err := json.Unmarshal(b2, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Servers) == 0 || doc.Servers[0].ECH != srv2.ech.keys.ConfigListBase64() {
		t.Fatalf("开启 ECH 时订阅里应是私钥对应的配置，得到 %+v", doc.Servers)
	}
	if strings.Contains(string(b2), "STALE_CONFIG_STRING") {
		t.Fatal("配置里的旧字符串不应出现在订阅里")
	}
}

// 中台在 SetOwnECH 之后推送带失效 ech 的本节点条目（含只写 IP 的条目）：落盘原值不动，但所有面向客户端的输出都被纠正；
// 管理员订阅输出同样被纠正；别的节点的条目不碰。
func TestSubECH_PushedUserSubAndAdminDocumentAreCorrectedOnOutput(t *testing.T) {
	s, err := newSubStoreT(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const current = "CURRENT_CONFIG_LIST"
	if err := s.SetOwnECH([]string{subECHOwnHost, "203.0.113.7"}, current); err != nil {
		t.Fatal(err)
	}
	if err := s.Ensure(EnsureSubParams{Name: "default", Host: subECHOwnHost, Address: subECHOwnHost, SNI: subECHOwnHost, Token: "t"}); err != nil {
		t.Fatal(err)
	}
	pushed := UserSub{Username: "bob", Slug: "bob123456", Token: "tok_bob", Servers: []SubServer{
		{Name: "own-by-name", Host: subECHOwnHost, Address: subECHOwnHost, SNI: subECHOwnHost, Protocol: "connect-ip", ECH: "STALE_PUSHED"},
		{Name: "own-by-ip", Host: "203.0.113.7", Address: "203.0.113.7:443", SNI: subECHOwnHost, Protocol: "connect-ip", ECH: "STALE_PUSHED_IP"},
		{Name: "other", Host: "n2.example.com", Address: "n2.example.com", SNI: "n2.example.com", Protocol: "connect-ip", ECH: "OTHER_NODE_ECH"},
	}}
	if err := s.UpsertUserSub(pushed); err != nil {
		t.Fatal(err)
	}
	us := userServers(t, s, "bob123456")
	if us["own-by-name"].ECH != current || us["own-by-ip"].ECH != current {
		t.Fatalf("推送的本节点条目输出应被纠正: name=%q ip=%q", us["own-by-name"].ECH, us["own-by-ip"].ECH)
	}
	if us["other"].ECH != "OTHER_NODE_ECH" {
		t.Fatalf("别的节点的条目不能碰: %q", us["other"].ECH)
	}
	// 管理员订阅输出
	s.mu.Lock()
	s.meta.Document.Servers[0].ECH = "STALE_ADMIN_DOC" // 模拟落盘值被别的路径写回
	s.mu.Unlock()
	if got := s.AdminDocument().Servers[0].ECH; got != current {
		t.Fatalf("管理员订阅输出应被纠正，得到 %q", got)
	}
}
