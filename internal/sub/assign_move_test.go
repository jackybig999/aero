// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// moveFixture：三台节点，auto 与 manual 账户各一个在节点 1 上。
func moveFixture(t *testing.T) (a *NodeAssigner, store UserStore, auto, manual *User) {
	t.Helper()
	store = NewMemoryUserStore()
	a = NewNodeAssigner(store, assignEndpoints(t, 1, 2, 3), nil)
	auto, manual = paidUser(t, store, "autouser"), paidUser(t, store, "manualuser")
	if _, err := store.SetAssignment(auto.ID, Assignment{}, Assignment{AssignAuto, 1}); err != nil {
		t.Fatal(err)
	}
	if err := a.Choose(manual.ID, 1); err != nil {
		t.Fatal(err)
	}
	return a, store, auto, manual
}

func nodeOf(t *testing.T, store UserStore, u *User) uint64 {
	t.Helper()
	got, err := store.GetUser(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	return got.NodeID
}

func TestMigrateDownMovesOnlyAutoAccountsAfterDelay(t *testing.T) {
	a, store, auto, manual := moveFixture(t)
	since := time.Now()
	clock := since.Add(migrateAfter - time.Second)
	a.now = func() time.Time { return clock }
	down := []DownNode{{VPSID: 1, Since: since}}

	if moved, stranded, err := a.MigrateDown(down, 3); err != nil || moved != 0 || stranded != 0 {
		t.Fatalf("moved too early: %d %d %v", moved, stranded, err)
	}
	clock = since.Add(migrateAfter)
	// 超过一半故障：多半是中台自己的网络，一个都不迁
	if moved, _, err := a.MigrateDown(append([]DownNode{{VPSID: 2, Since: since}}, down...), 3); err != nil || moved != 0 {
		t.Fatalf("moved although most nodes are down: %d %v", moved, err)
	}
	// 刚从“多数故障”恢复：重新计时，晚一轮恢复的节点上的账户不会被迁走
	if moved, _, err := a.MigrateDown(down, 3); err != nil || moved != 0 {
		t.Fatalf("moved right after most nodes recovered: %d %v", moved, err)
	}
	clock = clock.Add(migrateAfter)
	moved, stranded, err := a.MigrateDown(down, 3)
	if err != nil || moved != 1 || stranded != 0 {
		t.Fatalf("moved=%d stranded=%d err=%v", moved, stranded, err)
	}
	if got := nodeOf(t, store, auto); got == 1 {
		t.Fatal("auto account stayed on the failed node")
	}
	if got := nodeOf(t, store, manual); got != 1 {
		t.Fatalf("manual account was moved to %d", got)
	}
}

// 刚确认故障、还没到迁移时间的节点也不能当目标；没有目标时如实报告。
func TestMigrateDownNeverTargetsFailedNodes(t *testing.T) {
	a, store, auto, _ := moveFixture(t)
	now := time.Now()
	down := []DownNode{{VPSID: 1, Since: now.Add(-migrateAfter)}, {VPSID: 2, Since: now}}
	if moved, _, err := a.MigrateDown(down, 4); err != nil || moved != 1 || nodeOf(t, store, auto) != 3 {
		t.Fatalf("moved=%d node=%d err=%v", moved, nodeOf(t, store, auto), err)
	}
	if _, err := store.SetAssignment(auto.ID, Assignment{AssignAuto, 3}, Assignment{AssignAuto, 1}); err != nil {
		t.Fatal(err)
	}
	a.pulledAt = func(uint64) time.Time { return time.Time{} } // 没有节点在拉账户数据
	if moved, stranded, err := a.MigrateDown(down, 4); err != nil || moved != 0 || stranded != 1 {
		t.Fatalf("moved=%d stranded=%d err=%v", moved, stranded, err)
	}
}

func TestSwitchNode(t *testing.T) {
	a, store, auto, manual := moveFixture(t)
	clock := time.Now()
	a.now = func() time.Time { return clock }

	to, err := a.SwitchNode(auto.ID, 0)
	if err != nil || to == 1 || nodeOf(t, store, auto) != to {
		t.Fatalf("automatic switch: %d %v", to, err)
	}
	var soon switchTooSoon
	if _, err := a.SwitchNode(auto.ID, 0); !errors.As(err, &soon) || soon.Wait != switchEvery {
		t.Fatalf("second switch: %v", err)
	}
	if _, err := a.SwitchNode(manual.ID, 1); !errors.Is(err, errSwitchSameNode) {
		t.Fatalf("same node: %v", err)
	}
	if _, err := a.SwitchNode(manual.ID, 9); !errors.Is(err, errNoAssignableNode) {
		t.Fatalf("unknown node: %v", err)
	}
	if to, err := a.SwitchNode(manual.ID, 2); err != nil || to != 2 {
		t.Fatalf("chosen node (failed attempts must not count): %d %v", to, err)
	}
	got, _ := store.GetUser(manual.ID)
	if got.AssignMode != AssignManual {
		t.Fatalf("mode = %q", got.AssignMode)
	}
	clock = clock.Add(switchEvery)
	if _, err := a.SwitchNode(auto.ID, 0); err != nil {
		t.Fatalf("after the interval: %v", err)
	}
	everywhere := paidUser(t, store, "allnodes")
	useAllNodes(t, store, everywhere)
	if _, err := a.SwitchNode(everywhere.ID, 2); !errors.Is(err, errSwitchNotPinned) {
		t.Fatalf("all-nodes account: %v", err)
	}
}

// 接口只换调用者自己的节点，限频时给 Retry-After。
func TestSwitchMyNodeHandler(t *testing.T) {
	a, store, auto, _ := moveFixture(t)
	h := &UserHandler{sb: &SubBuilder{assigner: a}}
	call := func(uid uint64, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/user/node/", strings.NewReader(body))
		if uid != 0 {
			r = r.WithContext(context.WithValue(r.Context(), CtxUserID, uid))
		}
		w := httptest.NewRecorder()
		h.SwitchMyNode(w, r)
		return w
	}
	if w := call(0, `{}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", w.Code)
	}
	if w := call(auto.ID, `not json`); w.Code != http.StatusBadRequest {
		t.Fatalf("bad body: %d", w.Code)
	}
	if w := call(auto.ID, `{"node_id":2}`); w.Code != http.StatusOK || nodeOf(t, store, auto) != 2 {
		t.Fatalf("switch: %d %s", w.Code, w.Body)
	}
	if w := call(auto.ID, `{"node_id":3}`); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("rate limit: %d %v", w.Code, w.Header())
	}
}

// 换节点接口对登录用户开放，只限这一个方法和路径。
func TestSwitchNodeIsUserOpen(t *testing.T) {
	if !isUserOpenAPI(http.MethodPost, "/api/v1/user/node/") || isPublicAPI(http.MethodPost, "/api/v1/user/node/") {
		t.Fatal("POST /api/v1/user/node/ must require login and be open to users")
	}
	if isUserOpenAPI(http.MethodPost, "/api/v1/aero/upgrade-all/") {
		t.Fatal("upgrade-all must be staff only")
	}
}
