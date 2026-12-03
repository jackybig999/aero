// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// resetEdgeAuthBreaker 清空熔断状态并让测试控制时钟。
func resetEdgeAuthBreaker(t *testing.T) *time.Time {
	t.Helper()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	b := &edgeAuthBreaker
	b.mu.Lock()
	prevM, prevNow := b.m, b.now
	b.m, b.now = map[string]*edgeAuthState{}, func() time.Time { return now }
	b.mu.Unlock()
	t.Cleanup(func() {
		b.mu.Lock()
		b.m, b.now = prevM, prevNow
		b.mu.Unlock()
	})
	return &now
}

// 管理密钥被节点拒绝（伪装站）连续 3 次后暂停：第 4 次起不再发请求；换密钥立即恢复；暂停到期只放行一次探测。
func TestEdgeAPI_AuthBreaker(t *testing.T) {
	now := resetEdgeAuthBreaker(t)
	var hits atomic.Int32
	good := false
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if good {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html></html>"))
	})
	ctx := context.Background()
	var st edgeRemoteStatus
	call := func(e EndpointInfo) error { return edgeAPI(ctx, e, http.MethodGet, "/admin/v1/status", nil, &st) }

	for i := 0; i < edgeAuthMaxFails; i++ {
		if err := call(ep); !errors.Is(err, errEdgeAPIUnavailable) {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if err := call(ep); !errors.Is(err, errEdgeAuthSuspended) {
		t.Fatalf("after %d rejections want suspended, got %v", edgeAuthMaxFails, err)
	}
	if got := hits.Load(); got != edgeAuthMaxFails {
		t.Fatalf("suspended call reached the node: hits=%d want %d", got, edgeAuthMaxFails)
	}

	// 换了密钥：不受旧密钥的暂停影响。
	other := ep
	other.AdminKey = "adm-new"
	if err := call(other); !errors.Is(err, errEdgeAPIUnavailable) {
		t.Fatalf("new key must be tried: %v", err)
	}

	// 暂停到期：只放行一次探测，仍被拒则立即重新暂停。
	*now = now.Add(edgeAuthPause + time.Second)
	if err := call(ep); !errors.Is(err, errEdgeAPIUnavailable) {
		t.Fatalf("probe after pause: %v", err)
	}
	if err := call(ep); !errors.Is(err, errEdgeAuthSuspended) {
		t.Fatalf("re-suspend after failed probe: %v", err)
	}

	// 再次到期且节点接受了密钥：成功一次即清除失败记录。
	*now = now.Add(edgeAuthPause + time.Second)
	good = true
	if err := call(ep); err != nil {
		t.Fatalf("recovered call: %v", err)
	}
	good = false
	for i := 0; i < edgeAuthMaxFails-1; i++ { // 记录已清零：再失败 2 次仍不暂停
		_ = call(ep)
	}
	if err := call(ep); !errors.Is(err, errEdgeAPIUnavailable) {
		t.Fatalf("counter must restart after success: %v", err)
	}
}

// 401/403 同样计入；网络错误（连不上）不计入，免得节点短暂离线就把密钥判为失效。
func TestEdgeAPI_AuthBreaker_Statuses(t *testing.T) {
	resetEdgeAuthBreaker(t)
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
	})
	ctx := context.Background()
	for i := 0; i < edgeAuthMaxFails; i++ {
		if err := edgeAPI(ctx, ep, http.MethodGet, "/admin/v1/status", nil, nil); err == nil || errors.Is(err, errEdgeAuthSuspended) {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if err := edgeAPI(ctx, ep, http.MethodGet, "/admin/v1/status", nil, nil); !errors.Is(err, errEdgeAuthSuspended) {
		t.Fatalf("401 must trip the breaker: %v", err)
	}

	resetEdgeAuthBreaker(t)
	dead := EndpointInfo{VPSID: 9, Host: "example.com", Port: 1, AdminKey: "adm", Installed: true}
	edgeDialPrev := edgeDial
	edgeDial = func(context.Context, string, string, time.Duration) (net.Conn, error) { return nil, errors.New("down") }
	t.Cleanup(func() { edgeDial = edgeDialPrev })
	for i := 0; i < edgeAuthMaxFails+2; i++ {
		if err := edgeAPI(ctx, dead, http.MethodGet, "/admin/v1/status", nil, nil); errors.Is(err, errEdgeAuthSuspended) {
			t.Fatalf("network errors must not trip the breaker (call %d)", i)
		}
	}
}

// 同步用户走 edgeDo 直连，也必须受熔断约束（每次建用户都会触发，最容易把错误密钥打到 5 次）。
func TestSyncUsersToEdge_AuthBreaker(t *testing.T) {
	resetEdgeAuthBreaker(t)
	var hits atomic.Int32
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html></html>"))
	})
	eps, _ := NewEndpointStore(filepath.Join(t.TempDir(), "eps.json"))
	_ = eps.Upsert(ep)
	svc := &VPSService{eps: eps}
	users := []*User{{Username: "u", Status: true, SubSlug: "u000000", SubToken: "t"}}
	for i := 0; i < 6; i++ {
		_ = svc.SyncUsersToEdge(7, users)
	}
	if got := hits.Load(); got != edgeAuthMaxFails {
		t.Fatalf("node was hit %d times, want %d", got, edgeAuthMaxFails)
	}
	if err := svc.SyncUsersToEdge(7, users); !errors.Is(err, errEdgeAuthSuspended) {
		t.Fatalf("want suspended, got %v", err)
	}
}

// 并发：在途请求也计入额度，已有 2 次失败时只能再放行 1 个请求；暂停到期后只放行 1 个探测。
func TestEdgeAuthBreaker_Concurrency(t *testing.T) {
	now := resetEdgeAuthBreaker(t)
	const id, port, key = 3, 443, "k"
	acquire := func() error { return edgeAuthAcquire(id, port, key) }
	for i := 0; i < edgeAuthMaxFails-1; i++ {
		if err := acquire(); err != nil {
			t.Fatal(err)
		}
		edgeAuthRelease(id, port, key, edgeAuthRejected)
	}
	if err := acquire(); err != nil { // 第 3 个在途请求名额
		t.Fatalf("first in-flight: %v", err)
	}
	if err := acquire(); !errors.Is(err, errEdgeAuthSuspended) {
		t.Fatalf("second in-flight must be refused while one may still fail: %v", err)
	}
	edgeAuthRelease(id, port, key, edgeAuthRejected) // 第 3 次失败：进入暂停
	if err := acquire(); !errors.Is(err, errEdgeAuthSuspended) {
		t.Fatalf("paused: %v", err)
	}
	*now = now.Add(edgeAuthPause + time.Second)
	if err := acquire(); err != nil {
		t.Fatalf("probe after pause: %v", err)
	}
	if err := acquire(); !errors.Is(err, errEdgeAuthSuspended) {
		t.Fatalf("only one probe allowed: %v", err)
	}
	edgeAuthRelease(id, port, key, edgeAuthNeutral) // 探测遇网络错误：不放行更多，也不清零
	if err := acquire(); err != nil {
		t.Fatalf("next probe after neutral: %v", err)
	}
	edgeAuthRelease(id, port, key, edgeAuthAccepted)
	b := &edgeAuthBreaker
	b.mu.Lock()
	n := len(b.m)
	b.mu.Unlock()
	if n != 0 {
		t.Fatalf("state must be cleaned after success, have %d entries", n)
	}
}

// 密钥正确时，节点对不认识的 /admin/v1/* 路径也返回伪装站：不得计入失败（否则点几次“纯度”就把整个节点暂停）。
// 另外：不同端口互不影响。
func TestEdgeAPI_AuthBreaker_UnknownRouteCoverNotCounted(t *testing.T) {
	resetEdgeAuthBreaker(t)
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/v1/status" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html></html>"))
	})
	ctx := context.Background()
	for i := 0; i < edgeAuthMaxFails*3; i++ {
		if err := edgeAPI(ctx, ep, http.MethodGet, "/admin/v1/purity", nil, nil); !errors.Is(err, errEdgeAPIUnavailable) {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	var st edgeRemoteStatus
	if err := edgeAPI(ctx, ep, http.MethodGet, "/admin/v1/status", nil, &st); err != nil {
		t.Fatalf("status must still work: %v", err)
	}
	if edgeAuthKey(7, 443, "k") == edgeAuthKey(7, 2083, "k") {
		t.Fatal("port must be part of the breaker key")
	}
}

// 密钥尚无失败记录时也限制在途数，避免失效密钥的并发请求一次越过节点的封禁阈值。
func TestEdgeAuthBreaker_InflightCapWithoutFailures(t *testing.T) {
	resetEdgeAuthBreaker(t)
	for i := 0; i < edgeAuthMaxFails; i++ {
		if err := edgeAuthAcquire(5, 0, "k"); err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
	}
	if err := edgeAuthAcquire(5, 443, "k"); !errors.Is(err, errEdgeAuthBusy) { // 端口 0 与 443 是同一个键
		t.Fatalf("over the in-flight cap: %v", err)
	}
	edgeAuthRelease(5, 443, "k", edgeAuthAccepted)
	if err := edgeAuthAcquire(5, 0, "k"); err != nil {
		t.Fatalf("slot must be free again: %v", err)
	}
}

// 密钥错误时，非 status 路径（usage-api 等）收到伪装站也要计入熔断：用 status 预检区分“密钥错误”和“旧版节点没有该接口”。
func TestEdgeAPI_AuthBreaker_NonStatusPathWrongKeyIsCounted(t *testing.T) {
	resetEdgeAuthBreaker(t)
	var hits atomic.Int32
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) { // 一律伪装站：等价于密钥错误
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html></html>"))
	})
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := edgeAPI(ctx, ep, http.MethodGet, "/admin/v1/usage-api", nil, nil); !errors.Is(err, errEdgeAPIUnavailable) {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if err := edgeAPI(ctx, ep, http.MethodGet, "/admin/v1/usage-api", nil, nil); !errors.Is(err, errEdgeAuthSuspended) {
		t.Fatalf("wrong key on usage-api must trip the breaker, got %v", err)
	}
	if got := hits.Load(); got != 4 { // 每次调用 = 原请求 + status 预检；第 3 次被熔断不发请求
		t.Fatalf("node hit %d times, want 4 (节点侧封禁阈值 5 次/分钟，必须停在阈值之下)", got)
	}
}

func TestEdgeAPI_AuthBreaker_ValidKeyOldNodeMissingRouteNeverTrips(t *testing.T) {
	resetEdgeAuthBreaker(t)
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/v1/status" { // 密钥有效：status 正常
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8") // 旧版节点没有 purity：伪装站
		_, _ = w.Write([]byte("<html></html>"))
	})
	for i := 0; i < 10; i++ {
		if err := edgeAPI(context.Background(), ep, http.MethodGet, "/admin/v1/purity", nil, nil); errors.Is(err, errEdgeAuthSuspended) {
			t.Fatalf("valid key must never be suspended (call %d)", i)
		}
	}
}

// 登记文件损坏时启动必须失败，不能当空表（否则下一次 Upsert 覆盖掉全部节点的管理密钥）。
func TestNewEndpointStore_CorruptFileFailsStartup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eps.json")
	if err := os.WriteFile(path, []byte(`{"items": [{"vps_id": 1, "admin_ke`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEndpointStore(path); err == nil {
		t.Fatal("corrupt endpoint file must fail startup")
	}
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), "admin_ke") {
		t.Fatal("corrupt file must not be overwritten")
	}
	if _, err := NewEndpointStore(filepath.Join(t.TempDir(), "absent.json")); err != nil {
		t.Fatalf("missing file is a fresh store: %v", err)
	}
}
