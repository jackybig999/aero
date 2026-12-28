// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// 所有订阅输出（管理员、用户、client-sub.json）的每个节点都声明 tcp_proxy（C5），不再带已删除的
// transports、r_sessions；声明由程序决定，不写入 sub_meta.json，旧版本留下的元数据升级后也会带上。
func TestSubscriptionOutputsDeclareCapabilities(t *testing.T) {
	dir := t.TempDir()
	store, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ensure(EnsureSubParams{Name: "n1", Host: "n1.example.com", SNI: "n1.example.com", Token: "tok_main", Address: "n1.example.com:443"}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertUserSub(UserSub{Username: "bob", Slug: "bob1234567", Token: "tok_bob", ExpireAt: 1893456000}); err != nil {
		t.Fatal(err)
	}

	check := func(name string, body []byte) {
		t.Helper()
		var d SubDocument
		if err := json.Unmarshal(body, &d); err != nil {
			t.Fatal(err)
		}
		if len(d.Servers) == 0 {
			t.Fatalf("%s: no servers", name)
		}
		for i, s := range d.Servers {
			if !reflect.DeepEqual(s.TCPProxy, supportedTCPProxy()) {
				t.Errorf("%s: server %d tcp_proxy = %v, want %v", name, i, s.TCPProxy, supportedTCPProxy())
			}
		}
		for _, gone := range []string{`"transports"`, `"r_sessions"`} {
			if strings.Contains(string(body), gone) {
				t.Errorf("%s: still emits %s", name, gone)
			}
		}
	}

	admin, err := store.AdminDocumentJSON()
	if err != nil {
		t.Fatal(err)
	}
	us, _ := store.GetUserSub("bob1234567")
	user, err := store.UserDocumentJSON(us, 0)
	if err != nil {
		t.Fatal(err)
	}
	clientSub, err := os.ReadFile(filepath.Join(dir, "client-sub.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"admin": admin, "user": user, "client-sub.json": clientSub} {
		assertSubConforms(t, body) // 字段必须在 api/subscription.schema.json 里
		check(name, body)
	}

	// 不持久化：元数据文件里没有 tcp_proxy，内存里的文档也没被改写。
	meta, err := os.ReadFile(filepath.Join(dir, "sub_meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(meta), "tcp_proxy") {
		t.Fatalf("tcp_proxy persisted in sub_meta.json: %s", meta)
	}
	if d := store.Document(); d.Servers[0].TCPProxy != nil {
		t.Fatalf("in-memory document was modified: %v", d.Servers[0].TCPProxy)
	}

	store2, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	def2, err := store2.AdminDocumentJSON()
	if err != nil {
		t.Fatal(err)
	}
	check("after reload", def2)
}
