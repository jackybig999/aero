// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fastRevoke(t *testing.T) {
	t.Helper()
	prev := revokeRetryWait
	revokeRetryWait = []time.Duration{0, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { revokeRetryWait = prev })
}

func epsWith(t *testing.T, eps ...EndpointInfo) *VPSService {
	t.Helper()
	store, err := NewEndpointStore(filepath.Join(t.TempDir(), "eps.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ep := range eps {
		if err := store.Upsert(ep); err != nil {
			t.Fatal(err)
		}
	}
	return &VPSService{eps: store}
}

// 中台删除/停用用户后，对每个已安装节点的每个订阅码发 DELETE /admin/subs?slug=（带管理密钥）；节点上不存在（404）算成功、不重试。
func TestRemoveUsersFromEdgesSendsDeletePerSlug(t *testing.T) {
	resetEdgeAuthBreaker(t)
	fastRevoke(t)
	var mu sync.Mutex
	var got []string
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery+" auth="+r.Header.Get("Authorization"))
		mu.Unlock()
		if r.URL.Query().Get("slug") == "gone000" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	svc := epsWith(t, ep, EndpointInfo{VPSID: 8, Host: "no-key.example.com", Port: 443, Installed: true}, EndpointInfo{VPSID: 9, Host: "not-installed.example.com", Port: 443, AdminKey: "k", Installed: false})
	svc.RemoveUsersFromEdges([]string{"alice123456", "gone000", "", "bob 7/x"})
	sort.Strings(got)
	want := []string{
		"DELETE /admin/subs?slug=alice123456 auth=Bearer adm",
		"DELETE /admin/subs?slug=bob+7%2Fx auth=Bearer adm", // 订阅码被正确转义
		"DELETE /admin/subs?slug=gone000 auth=Bearer adm",   // 404 算成功，不重试
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	svc.RemoveUsersFromEdges(nil) // 空列表不发请求
	if len(got) != 3 {
		t.Fatal("empty slug list must not hit the node")
	}
	var nilSvc *VPSService
	nilSvc.RemoveUsersFromEdges([]string{"x"}) // nil 接收者安全
}

// 节点暂时失败（500）时按退避重试，最多 3 次；成功即停。
func TestRemoveUsersFromEdgesRetriesThenGivesUp(t *testing.T) {
	resetEdgeAuthBreaker(t)
	fastRevoke(t)
	var hits atomic.Int32
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) < 3 {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	epsWith(t, ep).RemoveUsersFromEdges([]string{"carol000"})
	if hits.Load() != 3 {
		t.Fatalf("expected 3 attempts (2 failures then success), got %d", hits.Load())
	}
	hits.Store(0)
	resetEdgeAuthBreaker(t)
	ep2 := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	epsWith(t, ep2).RemoveUsersFromEdges([]string{"dave0000"})
	if hits.Load() != int32(len(revokeRetryWait)) {
		t.Fatalf("must give up after %d attempts, got %d", len(revokeRetryWait), hits.Load())
	}
}

// 管理密钥被节点拒绝（伪装站 = 200 + text/html）：不能当成撤销成功，不重试，也不再逐个订阅码发（每个都会被拒）；熔断后不再触达节点。
func TestRemoveUsersFromEdgesStopsOnAuthBreaker(t *testing.T) {
	resetEdgeAuthBreaker(t)
	fastRevoke(t)
	var hits atomic.Int32
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html></html>"))
	})
	svc := epsWith(t, ep)
	if err := svc.removeUserFromEdge(ep, "erin0000"); !errors.Is(err, errEdgeKeyRejected) {
		t.Fatalf("cover page must be an error (key rejected), got %v", err)
	}
	resetEdgeAuthBreaker(t)
	hits.Store(0)
	svc.RemoveUsersFromEdges([]string{"erin0000", "fred0000"})
	if hits.Load() != 1 {
		t.Fatalf("rejected key must stop after 1 request (no retry, no next slug), got %d", hits.Load())
	}
	for i := 0; i < 5; i++ {
		svc.RemoveUsersFromEdges([]string{"erin0000", "fred0000"})
	}
	if hits.Load() > int32(edgeAuthMaxFails) {
		t.Fatalf("node was hit %d times, breaker allows %d", hits.Load(), edgeAuthMaxFails)
	}
}

// 日志不得带订阅码：net/http 的错误文字含完整请求地址（?slug=...）。
func TestRevokeFailureLogDoesNotLeakSlug(t *testing.T) {
	resetEdgeAuthBreaker(t)
	fastRevoke(t)
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {})
	edgeDial = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	epsWith(t, ep).RemoveUsersFromEdges([]string{"secretslug9876"})
	out := buf.String()
	if !strings.Contains(out, "revoke user on vps") {
		t.Fatalf("expected a failure log, got %q", out)
	}
	if strings.Contains(out, "secretslug9876") || strings.Contains(out, "slug=") {
		t.Fatalf("log leaks the slug: %q", out)
	}
}

// 队列：批量入队只用一个 worker 串行发出（不并发、不爆 goroutine）；每个任务处理后补发一次（复撤）。
func TestEnqueueRevokeSerialAndRecheck(t *testing.T) {
	resetEdgeAuthBreaker(t)
	fastRevoke(t)
	prev := revokeRecheckDelay
	revokeRecheckDelay = 20 * time.Millisecond
	t.Cleanup(func() { revokeRecheckDelay = prev })
	var cur, maxCur, total atomic.Int32
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		n := cur.Add(1)
		for {
			m := maxCur.Load()
			if n <= m || maxCur.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(2 * time.Millisecond)
		cur.Add(-1)
		total.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	svc := epsWith(t, ep)
	for i := 0; i < 10; i++ {
		svc.EnqueueRevoke([]string{"q" + strconv.Itoa(i)})
	}
	svc.EnqueueRevoke(nil) // 空任务忽略
	deadline := time.Now().Add(5 * time.Second)
	for total.Load() < 20 && time.Now().Before(deadline) { // 10 次首发 + 10 次复撤
		time.Sleep(10 * time.Millisecond)
	}
	if total.Load() != 20 {
		t.Fatalf("expected 10 revocations + 10 rechecks, got %d", total.Load())
	}
	if maxCur.Load() != 1 {
		t.Fatalf("revocations must be serial, max concurrency %d", maxCur.Load())
	}
}

// ---- 处理器：删除/停用用户触发撤销，且撤销的是该用户的全部订阅码 ----

type revokeRecorder struct {
	mu    sync.Mutex
	calls [][]string
	ch    chan struct{}
}

func newRevokeRecorder() *revokeRecorder { return &revokeRecorder{ch: make(chan struct{}, 8)} }
func (r *revokeRecorder) hook(slugs []string) {
	r.mu.Lock()
	r.calls = append(r.calls, append([]string(nil), slugs...))
	r.mu.Unlock()
	r.ch <- struct{}{}
}
func (r *revokeRecorder) wait(t *testing.T) []string {
	t.Helper()
	select {
	case <-r.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("revoke hook was not called")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[len(r.calls)-1]
}
func (r *revokeRecorder) assertNone(t *testing.T) {
	t.Helper()
	select {
	case <-r.ch:
		t.Fatal("revoke hook must not be called")
	case <-time.After(150 * time.Millisecond):
	}
}

func revokeFixture(t *testing.T) (*http.ServeMux, *UserService, *revokeRecorder) {
	t.Helper()
	store := NewMemoryUserStore()
	svc := NewUserService(store, "hmac-test")
	h := NewUserHandler(svc)
	rec := newRevokeRecorder()
	h.SetRevokeHook(rec.hook)
	mux := http.NewServeMux()
	mux.HandleFunc("DELETE /api/v1/users/{id}/", h.DeleteUser)
	mux.HandleFunc("PUT /api/v1/users/{id}/", h.UpdateUser)
	mux.HandleFunc("POST /api/v1/users/{id}/reset-slug/", h.ResetSlug)
	mux.HandleFunc("DELETE /api/v1/subscriptions/{id}/", h.DeleteSubscription)
	return mux, svc, rec
}

func mkUser(t *testing.T, svc *UserService, name string) *User {
	t.Helper()
	u, err := svc.Register(CreateUserParams{Username: name, Password: "Test-Pass-12345", Email: name + "@example.invalid", PlanName: "p", PlanMonths: 1})
	if err != nil {
		t.Fatal(err)
	}
	if u.SubSlug == "" {
		t.Fatal("test user has no slug")
	}
	return u
}

func TestUserDeleteAndDisableTriggerEdgeRevocation(t *testing.T) {
	mux, svc, rec := revokeFixture(t)
	do := func(method, path string, body any) int {
		var rd *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		} else {
			rd = bytes.NewReader(nil)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, path, rd))
		return w.Code
	}

	// 停用：撤销；之后其他字段修改不触发
	a := mkUser(t, svc, "revoke_a")
	if code := do(http.MethodPut, "/api/v1/users/"+itoa(a.ID)+"/", map[string]any{"status": false}); code != 200 {
		t.Fatalf("disable: %d", code)
	}
	if got := rec.wait(t); len(got) == 0 || got[0] != a.SubSlug {
		t.Fatalf("disable must revoke the user slug, got %v want %q", got, a.SubSlug)
	}
	if code := do(http.MethodPut, "/api/v1/users/"+itoa(a.ID)+"/", map[string]any{"status": true}); code != 200 {
		t.Fatalf("enable: %d", code)
	}
	rec.assertNone(t) // 重新启用不撤销（下一次中台同步会把用户重新推上去）
	if code := do(http.MethodPut, "/api/v1/users/"+itoa(a.ID)+"/", map[string]any{"phone": "123"}); code != 200 {
		t.Fatalf("update: %d", code)
	}
	rec.assertNone(t)

	// 删除：撤销用户订阅码 + 其全部订阅的订阅码（删除后查不到，必须先取）
	b := mkUser(t, svc, "revoke_b")
	if err := svc.store.CreateSubscription(&Subscription{SubID: "sub_x1", UserID: b.ID, SubSlug: "revokeb-sub1", SubToken: "t1", Status: true}); err != nil {
		t.Fatal(err)
	}
	if code := do(http.MethodDelete, "/api/v1/users/"+itoa(b.ID)+"/", nil); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	got := rec.wait(t)
	sort.Strings(got)
	want := []string{b.SubSlug, "revokeb-sub1"}
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("delete must revoke all slugs: got %v want %v", got, want)
	}

	// 删除失败（内置管理员不可删）：不撤销
	if code := do(http.MethodDelete, "/api/v1/users/1/", nil); code == 200 {
		t.Skip("user 1 is deletable in this fixture")
	}
	rec.assertNone(t)

	// 没接节点（hook 为 nil）：不 panic
	h := NewUserHandler(svc)
	c := mkUser(t, svc, "revoke_c")
	mux2 := http.NewServeMux()
	mux2.HandleFunc("DELETE /api/v1/users/{id}/", h.DeleteUser)
	w := httptest.NewRecorder()
	mux2.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/v1/users/"+itoa(c.ID)+"/", nil))
	if w.Code != 200 {
		t.Fatalf("nil hook delete: %d", w.Code)
	}
}

// 重置订阅码：旧订阅码必须从节点撤掉（新订阅码不撤）。
func TestResetSlugRevokesOldSlug(t *testing.T) {
	mux, svc, rec := revokeFixture(t)
	a := mkUser(t, svc, "revoke_r")
	old := a.SubSlug
	// 注册时的默认订阅沿用用户级订阅码；只要订阅还带着旧码，中台自己仍认它（也会继续推送），不属于“失效”。这里只留用户级订阅码。
	subs, _ := svc.ListSubscriptions(a.ID)
	for _, sb := range subs {
		if err := svc.store.DeleteSubscription(sb.SubID); err != nil {
			t.Fatal(err)
		}
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/users/"+itoa(a.ID)+"/reset-slug/", nil))
	if w.Code != 200 {
		t.Fatalf("reset-slug: %d %s", w.Code, w.Body.String())
	}
	got := rec.wait(t)
	if len(got) != 1 || got[0] != old {
		t.Fatalf("must revoke exactly the old slug %q, got %v", old, got)
	}
}

// 删除单个订阅：撤销该订阅的订阅码（与用户级订阅码相同的情形由 revokeStale 单测覆盖）。
func TestDeleteSubscriptionRevokesItsSlug(t *testing.T) {
	mux, svc, rec := revokeFixture(t)
	a := mkUser(t, svc, "revoke_s")
	if err := svc.store.CreateSubscription(&Subscription{SubID: "sub_s1", UserID: a.ID, SubSlug: "revokes-sub1", SubToken: "t1", Status: true}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/v1/subscriptions/sub_s1/", nil))
	if w.Code != 200 {
		t.Fatalf("delete subscription: %d %s", w.Code, w.Body.String())
	}
	if got := rec.wait(t); len(got) != 1 || got[0] != "revokes-sub1" {
		t.Fatalf("got %v", got)
	}
}

func TestRevokeStaleOnlyOldSlugs(t *testing.T) {
	rec := newRevokeRecorder()
	h := NewUserHandler(nil)
	h.SetRevokeHook(rec.hook)
	h.revokeStale([]string{"a", "b", "c"}, []string{"b", "d"})
	if got := rec.wait(t); strings.Join(got, ",") != "a,c" {
		t.Fatalf("got %v", got)
	}
	h.revokeStale([]string{"a"}, []string{"a"})
	rec.assertNone(t)
}

func itoa(n uint64) string { return strconv.FormatUint(n, 10) }

// 接线守卫：cmd/sub 必须把撤销回调接到 VPSService.EnqueueRevoke（忘了接线则中台删除用户后节点上的副本仍可用）。
func TestMainWiresRevokeHook(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "cmd", "sub", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if !strings.Contains(src, "userHandler.SetRevokeHook(vpsSvc.EnqueueRevoke)") {
		t.Fatal("cmd/sub/main.go must wire userHandler.SetRevokeHook(vpsSvc.EnqueueRevoke)")
	}
}
