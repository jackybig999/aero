// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// dialLog 记录拨过的端口（扫描是并发的）。
type dialLog struct {
	mu    sync.Mutex
	ports []string
}

func (d *dialLog) add(p string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ports = append(d.ports, p)
}

func (d *dialLog) len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.ports)
}

// listenOnTablePort 让登记端口和其他端口都连不上，只有 open 端口通到假节点。
func listenOnTablePort(t *testing.T, open string) *dialLog {
	t.Helper()
	d := &dialLog{}
	inner := edgeDial
	t.Cleanup(func() { edgeDial = inner })
	edgeDial = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
		_, p, _ := net.SplitHostPort(addr)
		d.add(p)
		if p != open {
			return nil, errors.New("connection refused")
		}
		return inner(ctx, network, addr, timeout) // fakeEdge 的拨号器总是连到假节点
	}
	return d
}

// relocateFixture 起一个假节点，登记端口记为 443。
func relocateFixture(t *testing.T, h http.HandlerFunc) (*EndpointStore, EndpointInfo) {
	t.Helper()
	reg := fakeEdge(t, h)
	eps, err := NewEndpointStore(filepath.Join(t.TempDir(), "eps.json"))
	if err != nil {
		t.Fatal(err)
	}
	reg.Port = 443
	if err := eps.Upsert(reg); err != nil {
		t.Fatal(err)
	}
	return eps, reg
}

func statusOK(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"version":"2.2.5","ready":true}`))
}

// 节点换了主端口：按端口表找到并写回登记，调用本身成功（ADR-0034）。
func TestCallRelocatesAlongPortTable(t *testing.T) {
	eps, ep := relocateFixture(t, statusOK)
	dials := listenOnTablePort(t, "2087")
	var st edgeRemoteStatus
	if err := eps.call(context.Background(), &ep, http.MethodGet, "/admin/v1/status", nil, &st); err != nil {
		t.Fatalf("call: %v (dials %v)", err, dials.ports)
	}
	got, _ := eps.Get(7)
	if ep.Port != 2087 || got.Port != 2087 || st.Version != "2.2.5" {
		t.Fatalf("port = %d / %d, version %q, dials %v", ep.Port, got.Port, st.Version, dials.ports)
	}
}

// 节点整机不可达时，间隔内不重复扫描端口表。
func TestRelocateIsRateLimited(t *testing.T) {
	eps, ep := relocateFixture(t, statusOK)
	dials := listenOnTablePort(t, "none")
	call := func() error {
		return eps.call(context.Background(), &ep, http.MethodGet, "/admin/v1/status", nil, nil)
	}
	if err := call(); !errors.Is(err, errEdgeUnreachable) {
		t.Fatalf("err = %v", err)
	}
	first := dials.len()
	if err := call(); !errors.Is(err, errEdgeUnreachable) {
		t.Fatalf("err = %v", err)
	}
	if second := dials.len() - first; second >= first {
		t.Errorf("second call scanned again: %d then %d dials", first, second)
	}
}

// 密钥被拒（节点回伪装站）：会按端口表找一轮，但别的端口没有节点，登记端口不变。
func TestRelocateKeepsPortOnRejectedKey(t *testing.T) {
	eps, ep := relocateFixture(t, decoy)
	listenOnTablePort(t, "443")
	if err := eps.call(context.Background(), &ep, http.MethodGet, "/admin/v1/status", nil, nil); !errors.Is(err, errEdgeAPIUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if got, _ := eps.Get(7); got.Port != 443 || ep.Port != 443 {
		t.Fatalf("moved to %d / %d on rejected key", got.Port, ep.Port)
	}
}

func decoy(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	_, _ = w.Write([]byte("<html></html>"))
}

// 443 被同域名证书的别的网站占用、节点轮换到 2083：按端口表找到它。
func TestRelocateWhenOtherSiteHoldsOldPort(t *testing.T) {
	eps, ep := relocateFixture(t, statusOK)
	node := edgeDial
	site := httptest.NewTLSServer(http.HandlerFunc(decoy)) // httptest 的证书相同，已被信任
	t.Cleanup(site.Close)
	edgeDial = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
		switch _, p, _ := net.SplitHostPort(addr); p {
		case "443":
			return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, site.Listener.Addr().String())
		case "2083":
			return node(ctx, network, addr, timeout)
		}
		return nil, errors.New("connection refused")
	}
	t.Cleanup(func() { edgeDial = node })
	if err := eps.call(context.Background(), &ep, http.MethodGet, "/admin/v1/status", nil, nil); err != nil {
		t.Fatalf("call: %v", err)
	}
	if got, _ := eps.Get(7); got.Port != 2083 {
		t.Fatalf("port = %d, want 2083", got.Port)
	}
}

// 登记端口被丢包（不是拒绝）时，调用方的时限里仍要留出扫描与重试的时间。
func TestCallReservesTimeToRelocate(t *testing.T) {
	eps, ep := relocateFixture(t, statusOK)
	inner := edgeDial
	t.Cleanup(func() { edgeDial = inner })
	edgeDial = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
		if _, p, _ := net.SplitHostPort(addr); p != "44443" { // 表尾端口；其余一律丢包
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return inner(ctx, network, addr, timeout)
	}
	ctx, cancel := context.WithTimeout(context.Background(), relocateReserve+time.Second)
	defer cancel()
	if err := eps.call(ctx, &ep, http.MethodGet, "/admin/v1/status", nil, nil); err != nil {
		t.Fatalf("call: %v", err)
	}
	if ep.Port != 44443 {
		t.Fatalf("port = %d", ep.Port)
	}
}

// 调用方中途取消、没扫完时不占间隔，下一次仍可扫描。
func TestRelocateCancelledScanIsNotCounted(t *testing.T) {
	eps, ep := relocateFixture(t, statusOK)
	ctx, cancel := context.WithCancel(context.Background())
	inner := edgeDial
	t.Cleanup(func() { edgeDial = inner })
	edgeDial = func(c context.Context, _, _ string, _ time.Duration) (net.Conn, error) {
		cancel()
		return nil, errors.New("connection refused")
	}
	if eps.relocate(ctx, &ep) {
		t.Fatal("moved")
	}
	if !eps.claimRelocate(7, time.Now()) {
		t.Error("cancelled scan must not consume the interval")
	}
}

// 扫描期间节点被卸载、或端口已被别处改过时不写回。
func TestSetPortDoesNotOverwrite(t *testing.T) {
	eps, ep := relocateFixture(t, statusOK)
	if moved, err := eps.SetPort(7, 2053, 2083); err != nil || moved {
		t.Fatalf("stale from-port: moved=%v err=%v", moved, err)
	}
	gone := ep
	gone.Installed = false
	if err := eps.Upsert(gone); err != nil {
		t.Fatal(err)
	}
	if moved, err := eps.SetPort(7, 443, 2083); err != nil || moved {
		t.Fatalf("uninstalled: moved=%v err=%v", moved, err)
	}
	if got, _ := eps.Get(7); got.Installed || got.Port != 443 {
		t.Fatalf("entry changed: %+v", got)
	}
}

// 计量轮询在登记端口上连不上、或拿到别的网站的页面时找回节点，本轮就把用量拉到。
func TestUsagePollRelocates(t *testing.T) {
	for name, oldPortHasSite := range map[string]bool{"连不上": false, "被别的网站占用": true} {
		t.Run(name, func(t *testing.T) { testUsagePollRelocates(t, oldPortHasSite) })
	}
}

func testUsagePollRelocates(t *testing.T, oldPortHasSite bool) {
	var polled atomic.Int32
	fake := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/usage" {
			polled.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"node_id":"n","records":[],"next_cursor":"0"}`))
			return
		}
		statusOK(w, r)
	})
	site := httptest.NewTLSServer(http.HandlerFunc(decoy))
	t.Cleanup(site.Close)
	node := edgeDial
	t.Cleanup(func() { edgeDial = node })
	edgeDial = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
		switch _, p, _ := net.SplitHostPort(addr); {
		case p == "2083":
			return node(ctx, network, addr, timeout)
		case p == "443" && oldPortHasSite:
			return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, site.Listener.Addr().String())
		}
		return nil, errors.New("connection refused")
	}
	dir := t.TempDir()
	eps, err := NewEndpointStore(filepath.Join(dir, "eps.json"))
	if err != nil {
		t.Fatal(err)
	}
	fake.Port, fake.MeteringKey = 443, "mk"
	if err := eps.Upsert(fake); err != nil {
		t.Fatal(err)
	}
	c, err := OpenUsageCollector(filepath.Join(dir, "usage.db"), eps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	tlsCfg := edgeTLSConfig.Clone()
	tlsCfg.ServerName = "example.com"
	c.client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return edgeDial(ctx, network, addr, time.Second)
		}}}
	c.PollOnce(context.Background())
	if got, _ := eps.Get(7); got.Port != 2083 || polled.Load() != 1 {
		t.Fatalf("port = %d, polled = %d", got.Port, polled.Load())
	}
}
