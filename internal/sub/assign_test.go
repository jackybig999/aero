// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// useAllNodes 给只关心订阅内容的测试夹具：账户可用全部节点。
func useAllNodes(t *testing.T, store UserStore, users ...*User) {
	t.Helper()
	for _, u := range users {
		if applied, err := store.SetAssignment(u.ID, Assignment{u.AssignMode, u.NodeID}, Assignment{Mode: AssignAll}); err != nil || !applied {
			t.Fatalf("assign all nodes to %d: applied=%v err=%v", u.ID, applied, err)
		}
		u.AssignMode, u.NodeID = AssignAll, 0
	}
}

func assignEndpoints(t *testing.T, ids ...uint64) *EndpointStore {
	t.Helper()
	eps, err := NewEndpointStore(filepath.Join(t.TempDir(), "eps.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		name := "node-" + string(rune('0'+id))
		if err := eps.Upsert(EndpointInfo{VPSID: id, Name: name, Host: name + ".example.com", Port: 443, Installed: true, FeedKeyHash: sha256Hex(name)}); err != nil {
			t.Fatal(err)
		}
	}
	return eps
}

func paidUser(t *testing.T, store UserStore, name string) *User {
	t.Helper()
	id, err := store.CreateUser(&User{Username: name, UUID: "u_" + name, SubSlug: name + "slug", Status: true, ExpireAt: time.Now().Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	u, err := store.GetUser(id)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestEnsureBalancesAndKeeps(t *testing.T) {
	store := NewMemoryUserStore()
	a := NewNodeAssigner(store, assignEndpoints(t, 1, 2), nil)
	var users []*User
	for _, n := range []string{"a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8"} {
		users = append(users, paidUser(t, store, n))
	}
	var wg sync.WaitGroup
	for _, u := range users { // 并发开通：两台节点各一半
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := a.Ensure(u); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	load := map[uint64]int{}
	for _, u := range users {
		got, err := store.GetUser(u.ID)
		if err != nil || got.AssignMode != AssignAuto {
			t.Fatalf("user %s: %+v %v", u.Username, got, err)
		}
		load[got.NodeID]++
		again, err := a.Ensure(got)
		if err != nil || again.NodeID != got.NodeID {
			t.Fatalf("重复分配换了节点: %d -> %d %v", got.NodeID, again.NodeID, err)
		}
	}
	if load[1] != 4 || load[2] != 4 {
		t.Fatalf("分配不均: %v", load)
	}
}

func TestEnsureReassignsDeletedNodeOnly(t *testing.T) {
	store := NewMemoryUserStore()
	eps := assignEndpoints(t, 1, 2)
	a := NewNodeAssigner(store, eps, nil)
	u := paidUser(t, store, "alice")
	if err := a.Choose(u.ID, 2); err != nil {
		t.Fatal(err)
	}
	u, err := store.GetUser(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := a.Ensure(u); err != nil || got.NodeID != 2 || got.AssignMode != AssignManual {
		t.Fatalf("手选的节点被改了: %+v %v", got, err)
	}
	if err := eps.Delete(2); err != nil {
		t.Fatal(err)
	}
	got, err := a.Ensure(u)
	if err != nil || got.NodeID != 1 || got.AssignMode != AssignAuto {
		t.Fatalf("节点删除后应改自动分到节点 1: %+v %v", got, err)
	}
	if err := eps.Delete(1); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Ensure(got); !errors.Is(err, errNoAssignableNode) {
		t.Fatalf("没有节点时应返回 errNoAssignableNode，得到 %v", err)
	}
}

func TestMigrateLegacyAccounts(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "aero.db")
	db, err := NewAeroDB(dbPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	// 模拟升级前写入的行：不给 assign_mode，取列默认值
	insert := func(name, nodes, expire string, staff int) {
		t.Helper()
		if _, err := db.db.Exec(`INSERT INTO user (uuid, username, password_hash, status, is_staff, sub_slug, assigned_nodes_json, expire_at, created_at, updated_at)
			VALUES (?, ?, 'x', 1, ?, ?, ?, ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
			"u_"+name, name, staff, name, nodes, expire); err != nil {
			t.Fatal(err)
		}
	}
	const paid, never = "2030-01-01T00:00:00Z", "0001-01-01T00:00:00Z"
	insert("root", "[]", never, 1)
	insert("allpaid", "[]", paid, 0)
	insert("fresh", "[]", never, 0)
	insert("byname", `["node-2"]`, paid, 0)
	insert("byhost", `["node-1.example.com"]`, paid, 0)
	insert("two", `["node-1","node-2"]`, paid, 0)
	insert("gone", `["no-such-node"]`, paid, 0)

	a := NewNodeAssigner(db, assignEndpoints(t, 1, 2), nil)
	for range 2 { // 可重复执行
		if err := a.MigrateLegacy(); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]Assignment{
		"root": {Mode: AssignAll}, "allpaid": {Mode: AssignAll}, "fresh": {},
		"byname": {AssignManual, 2}, "byhost": {AssignManual, 1},
		"two": {Mode: assignLegacy}, "gone": {Mode: assignLegacy},
	} {
		u, err := db.GetUserByUsername(name)
		if err != nil {
			t.Fatal(err)
		}
		if got := (Assignment{u.AssignMode, u.NodeID}); got != want {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	// 可回退：旧名单原样保留
	var nodes string
	if err := db.db.QueryRow(`SELECT assigned_nodes_json FROM user WHERE username = 'byname'`).Scan(&nodes); err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	if nodes != `["node-2"]` {
		t.Fatalf("旧名单被改: %s", nodes)
	}
	// 新建账户不是 legacy
	id := paidUser(t, db, "newbie").ID
	u, err := db.GetUser(id)
	if err != nil || u.AssignMode != "" {
		t.Fatalf("new user mode %q %v", u.AssignMode, err)
	}
	// 管理接口显式给名单：回到按名单执行
	list := []string{"node-1"}
	if _, err := db.SetAssignment(id, Assignment{}, Assignment{AssignAuto, 2}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateUser(id, UpdateUserParams{AssignedNodes: &list}); err != nil {
		t.Fatal(err)
	}
	if u, err = db.GetUser(id); err != nil || u.AssignMode != assignLegacy || u.NodeID != 0 {
		t.Fatalf("after admin list: %+v %v", u, err)
	}
}
