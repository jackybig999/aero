// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func kdlTestBlob(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// rangeServer 支持 Range；http.ServeContent 已处理 206 与 Content-Range。
func rangeServer(t *testing.T, blob []byte) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "k.zip", time.Time{}, bytes.NewReader(blob))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func withRoutes(t *testing.T, routes ...*kdlRoute) {
	old := kdlRoutesFn
	kdlRoutesFn = func() []*kdlRoute { return routes }
	t.Cleanup(func() { kdlRoutesFn = old })
}

func TestDownloadParallelAssemblesFileAndReportsProgress(t *testing.T) {
	blob := kdlTestBlob(t, 3*kdlChunk+12345) // 不是块大小的整数倍
	srv := rangeServer(t, blob)
	withRoutes(t, &kdlRoute{label: "a", client: srv.Client()})
	dest := filepath.Join(t.TempDir(), "k.zip")
	var last atomic.Int64
	err := downloadParallelLazy(context.Background(), srv.URL, dest, func(p int) {
		if p < 1 || p > 70 {
			t.Errorf("进度越界: %d", p)
		}
		last.Store(int64(p))
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if !bytes.Equal(got, blob) {
		t.Fatalf("内容不一致: %d vs %d 字节", len(got), len(blob))
	}
	if last.Load() != 70 {
		t.Errorf("最终进度应为 70，得到 %d", last.Load())
	}
}

// stallTransport 返回响应头后永远不给数据，模拟“慢但没断”的线路。
type stallTransport struct{ inner http.RoundTripper }

type stallBody struct{ ctx context.Context }

func (b stallBody) Read([]byte) (int, error) { <-b.ctx.Done(); return 0, b.ctx.Err() }
func (b stallBody) Close() error             { return nil }

func (s stallTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := s.inner.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(r.Header.Get("Range"), "bytes=0-") && strings.HasSuffix(r.Header.Get("Range"), strconv.Itoa(kdlProbeBytes-1)) {
		return resp, nil // 试读正常（让它排在前面被选为首选线路），之后的块全部卡住
	}
	_ = resp.Body.Close()
	resp.Body = stallBody{ctx: r.Context()}
	return resp, nil
}

func TestDownloadParallelFailsOverFromStalledRoute(t *testing.T) {
	blob := kdlTestBlob(t, 2*kdlChunk+777)
	srv := rangeServer(t, blob)
	oldIdle := kdlIdleTimeout
	kdlIdleTimeout = 300 * time.Millisecond
	t.Cleanup(func() { kdlIdleTimeout = oldIdle })

	stalled := &http.Client{Transport: stallTransport{inner: srv.Client().Transport}}
	good := srv.Client()
	// 停滞线路试读更快，所以排在前面：所有块先走它、卡住、20 秒（此处 0.3 秒）后换到正常线路。
	rs := []*kdlRoute{{label: "stalled", client: stalled}, {label: "good", client: good}}
	withRoutes(t, rs...)
	dest := filepath.Join(t.TempDir(), "k.zip")
	start := time.Now()
	if err := downloadParallelLazy(context.Background(), srv.URL, dest, nil, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if !bytes.Equal(got, blob) {
		t.Fatal("故障转移后内容不一致")
	}
	if time.Since(start) > 20*time.Second {
		t.Errorf("故障转移过慢: %v", time.Since(start))
	}
}

func TestDownloadParallelRejectsServerWithoutRange(t *testing.T) {
	blob := kdlTestBlob(t, 1<<20+5)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(blob) // 忽略 Range，总是 200
	}))
	defer srv.Close()
	withRoutes(t, &kdlRoute{label: "a", client: srv.Client()})
	if err := downloadParallelLazy(context.Background(), srv.URL, filepath.Join(t.TempDir(), "k.zip"), nil, nil); err == nil {
		t.Fatal("不支持 Range 时应返回错误，由调用方退回单流")
	}
}

func TestDownloadParallelHonorsCancel(t *testing.T) {
	blob := kdlTestBlob(t, 4*kdlChunk)
	srv := rangeServer(t, blob)
	withRoutes(t, &kdlRoute{label: "a", client: srv.Client()})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := downloadParallelLazy(ctx, srv.URL, filepath.Join(t.TempDir(), "k.zip"), nil, nil); err == nil {
		t.Fatal("已取消的上下文应返回错误")
	}
}

func TestOfficialKernelListIsRecentTwoOfEach(t *testing.T) {
	list := fallbackOfficialKernels()
	counts := map[string]int{}
	for _, k := range list {
		counts[k.Type]++
		if k.DownloadURL == "" || k.Milestone == "" {
			t.Errorf("条目不完整: %+v", k)
		}
	}
	if counts["chrome"] != 2 || counts["firefox"] != 2 {
		t.Errorf("每种内核应恰好两个: %v", counts)
	}
	if !versionLess("159.0", "160.0") || versionLess("160.0", "160.0") || !versionLess("9.1", "10.0") {
		t.Error("versionLess 比较错误")
	}
	noteFirefoxBuild("999.0", "9999")
	defer func() { // 还原，避免影响其他测试
		firefoxBuildsMu.Lock()
		firefoxBuilds = firefoxBuilds[1:]
		firefoxBuildsMu.Unlock()
	}()
	if r := recentFirefoxBuilds(1); r[0].Version != "999.0" {
		t.Errorf("更新的版本应排在最前: %v", r)
	}
	if !strings.Contains(getFirefoxDownloadURL("999.0"), "/9999/") {
		t.Error("登记的构建号应用于下载地址")
	}
}

// 镜像线路用自己的地址；大小与官方不一致时该线路被丢弃，不参与下载。
func TestDownloadParallelWithMirrorRoute(t *testing.T) {
	blob := kdlTestBlob(t, 2*kdlChunk+7)
	var officialHits, mirrorHits atomic.Int64
	official := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		officialHits.Add(1)
		http.ServeContent(w, r, "k.zip", time.Time{}, bytes.NewReader(blob))
	}))
	defer official.Close()
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirrorHits.Add(1)
		if r.URL.Path != "/mirror/k.zip" {
			http.NotFound(w, r)
			return
		}
		http.ServeContent(w, r, "k.zip", time.Time{}, bytes.NewReader(blob))
	}))
	defer mirror.Close()
	withRoutes(t, &kdlRoute{label: "official", client: official.Client()})
	oldRatio := kdlSlowRatio
	kdlSlowRatio = 1e12 // 回环上的试读速度噪声很大：让两条线路都算“够快”，只验证镜像确实参与取块
	t.Cleanup(func() { kdlSlowRatio = oldRatio })

	// 大小不符：镜像不被使用。
	bad := &kdlRoute{label: "mirror", client: mirror.Client(), url: mirror.URL + "/mirror/k.zip", wantSize: int64(len(blob)) + 1}
	dest := filepath.Join(t.TempDir(), "a.zip")
	if err := downloadParallelLazy(context.Background(), official.URL+"/k.zip", dest, nil, func() []*kdlRoute { return []*kdlRoute{bad} }); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, blob) {
		t.Fatal("内容不一致")
	}
	if n := mirrorHits.Load(); n != 1 { // 只有一次试读，没有取块
		t.Errorf("大小不符的镜像只应被试读一次，实际请求 %d 次", n)
	}

	// 大小相符：镜像参与取块，用的是自己的路径（官方路径在镜像上是 404）。
	mirrorHits.Store(0)
	good := &kdlRoute{label: "mirror", client: mirror.Client(), url: mirror.URL + "/mirror/k.zip", wantSize: int64(len(blob))}
	dest2 := filepath.Join(t.TempDir(), "b.zip")
	if err := downloadParallelLazy(context.Background(), official.URL+"/k.zip", dest2, nil, func() []*kdlRoute { return []*kdlRoute{good} }); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dest2); !bytes.Equal(got, blob) {
		t.Fatal("内容不一致")
	}
	if mirrorHits.Load() < 2 {
		t.Errorf("大小相符的镜像应参与取块，实际请求 %d 次", mirrorHits.Load())
	}
}

func TestFastRoutesAndPickRoute(t *testing.T) {
	a, b, c := &kdlRoute{label: "a", speed: 900}, &kdlRoute{label: "b", speed: 400}, &kdlRoute{label: "c", speed: 100}
	ok := []*kdlRoute{a, b, c}
	fast := fastRoutes(ok)
	if len(fast) != 2 || fast[0] != a || fast[1] != b { // c 低于 900/3
		t.Fatalf("fastRoutes = %v", fast)
	}
	for w := 0; w < 12; w++ {
		if r := pickRoute(ok, fast, w, 0); r == c {
			t.Fatalf("第一次尝试不应走慢线路（worker %d）", w)
		}
	}
	seen := map[*kdlRoute]bool{}
	for try := 0; try < kdlChunkTries; try++ {
		seen[pickRoute(ok, fast, 0, try)] = true
	}
	if len(seen) != 3 {
		t.Errorf("反复重试应轮到全部线路，实际 %d 条", len(seen))
	}
	if got := fastRoutes([]*kdlRoute{{speed: 0}}); len(got) != 1 {
		t.Errorf("只有一条线路（速度为 0）也要可用: %v", got)
	}
}

// 额外线路由后台协程提供且可以阻塞：直连线路的试读与它同时进行，两者都完成后才开始取块。
func TestDownloadParallelLazyExtraRunsConcurrently(t *testing.T) {
	blob := kdlTestBlob(t, kdlChunk+9)
	srv := rangeServer(t, blob)
	withRoutes(t, &kdlRoute{label: "official", client: srv.Client()})
	called := make(chan struct{})
	dest := filepath.Join(t.TempDir(), "k.zip")
	err := downloadParallelLazy(context.Background(), srv.URL+"/k.zip", dest, nil, func() []*kdlRoute {
		close(called)
		time.Sleep(50 * time.Millisecond) // 模拟取官方 MD5 的耗时
		return []*kdlRoute{{label: "extra", client: srv.Client(), url: srv.URL + "/k.zip", wantSize: int64(len(blob))}}
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-called:
	default:
		t.Fatal("extraFn 应被调用")
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, blob) {
		t.Fatal("内容不一致")
	}
}
