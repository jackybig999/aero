// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package ops

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func vpsStatus(t *testing.T, m *HealthMonitor, id uint64) string {
	t.Helper()
	h, err := m.svc.store.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	return h.Status
}

func assignEndpoints(t *testing.T, ids ...uint64) *EndpointStore {
	t.Helper()
	eps, err := NewEndpointStore(filepath.Join(t.TempDir(), "eps.json"), testBox(t))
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

// healthFixture 是一台假节点：down 置位时连不上，cover 置位时只回伪装站。
func healthFixture(t *testing.T) (m *HealthMonitor, id uint64, down, cover *atomic.Bool) {
	t.Helper()
	down, cover = new(atomic.Bool), new(atomic.Bool)
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		if cover.Load() {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html></html>"))
			return
		}
		statusOK(w, r)
	})
	up := edgeDial
	edgeDial = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
		if down.Load() {
			return nil, errors.New("node is down")
		}
		return up(ctx, network, addr, timeout)
	}
	t.Cleanup(func() { edgeDial = up })

	store := NewMemoryVPSStore()
	h, err := store.Create(CreateVPSParams{Name: "n1", Domain: "example.com", IP: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	ep.VPSID = h.ID
	eps := assignEndpoints(t)
	if err := eps.Upsert(ep); err != nil {
		t.Fatal(err)
	}
	return NewHealthMonitor(&VPSService{eps: eps, store: store}, nil), h.ID, down, cover
}

// 单次失败不改状态；连续 3 次记故障，连续 2 次成功才恢复。
func TestHealthNeedsConsecutiveResults(t *testing.T) {
	m, id, down, _ := healthFixture(t)
	ctx := context.Background()
	check := func(wantStatus string, wantDown bool) {
		t.Helper()
		m.Check(ctx)
		list, total := m.Down()
		if got := vpsStatus(t, m, id); got != wantStatus || (len(list) == 1) != wantDown || total != 1 {
			t.Fatalf("status=%q down=%v total=%d, want %q down=%v", got, list, total, wantStatus, wantDown)
		}
	}
	check("registered", false) // 第一次成功还不改状态
	check("online", false)

	down.Store(true)
	check("online", false)
	check("online", false)
	check("offline", true)
	first, _ := m.Down()

	check("offline", true)
	if again, _ := m.Down(); !again[0].Since.Equal(first[0].Since) {
		t.Fatal("down time moved while the node stayed down")
	}

	down.Store(false)
	check("offline", true)
	check("online", false)

	down.Store(true) // 中间成功一次，失败重新计数
	check("online", false)
	check("online", false)
	down.Store(false)
	check("online", false)
	down.Store(true)
	check("online", false)
}

// 管理接口用不了（密钥失效、接口未开）但节点还在拉账户数据：节点是活的，不记故障；不再拉取后才记。
func TestHealthIgnoresUnusableAPIWhileNodePulls(t *testing.T) {
	m, id, _, cover := healthFixture(t)
	pulled := time.Now()
	m.pulledAt = func(uint64) time.Time { return pulled }
	cover.Store(true)
	for range healthFailAfter + 1 {
		m.Check(context.Background())
	}
	if list, _ := m.Down(); len(list) != 0 || vpsStatus(t, m, id) != "registered" {
		t.Fatalf("node that still pulls accounts was marked down: %v", list)
	}
	pulled = time.Now().Add(-feedFresh - time.Minute)
	for range healthFailAfter {
		m.Check(context.Background())
	}
	if list, _ := m.Down(); len(list) != 1 {
		t.Fatalf("down = %v, want the silent node", list)
	}
}

// 先不可达记了故障，之后管理接口报错但节点在拉账户：按活着处理，恢复在线。
func TestHealthRecoversDownNodeThatPullsAccounts(t *testing.T) {
	m, id, down, cover := healthFixture(t)
	m.pulledAt = func(uint64) time.Time { return time.Now() }
	down.Store(true)
	for range healthFailAfter {
		m.Check(context.Background())
	}
	if list, _ := m.Down(); len(list) != 1 {
		t.Fatalf("down = %v", list)
	}
	down.Store(false)
	cover.Store(true)
	for range healthOKAfter {
		m.Check(context.Background())
	}
	if list, _ := m.Down(); len(list) != 0 || vpsStatus(t, m, id) != "online" {
		t.Fatalf("down=%v status=%q", list, vpsStatus(t, m, id))
	}
}

// 卸载的节点不再记着。
func TestHealthForgetsRemovedNodes(t *testing.T) {
	m, id, down, _ := healthFixture(t)
	down.Store(true)
	for range healthFailAfter {
		m.Check(context.Background())
	}
	if _, _, err := m.svc.eps.Modify(id, func(ep *EndpointInfo) { ep.Installed = false }); err != nil {
		t.Fatal(err)
	}
	m.Check(context.Background())
	if list, total := m.Down(); len(list) != 0 || total != 0 {
		t.Fatalf("down=%v total=%d after uninstall", list, total)
	}
}
