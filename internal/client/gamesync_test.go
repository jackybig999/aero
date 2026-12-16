// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// gameHandler 按路径提供游戏名单（也提供直连名单，免得其他同步失败）；body/ct/etag 可调。
type gameServer struct {
	body, ct, etag string
	calls          atomic.Int32
}

func (g *gameServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != gameDataAPIPath {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("example.com\n"))
		return
	}
	g.calls.Add(1)
	w.Header().Set("Content-Type", g.ct)
	w.Header().Set("ETag", g.etag)
	if r.Header.Get("If-None-Match") == g.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write([]byte(g.body))
}

func TestGameSources(t *testing.T) {
	in := []geoSource{
		{url: "https://a.example:443" + geoDataAPIPath, token: "t"},
		{url: "https://b.example/other"},
	}
	out := gameSources(in)
	if len(out) != 1 || out[0].url != "https://a.example:443"+gameDataAPIPath || out[0].token != "t" {
		t.Fatalf("gameSources = %+v", out)
	}
	if in[0].url != "https://a.example:443"+geoDataAPIPath {
		t.Fatal("不应修改传入的来源")
	}
}

func TestSyncGameRulesPersistsAndConditional(t *testing.T) {
	dir := geoTestEnv(t)
	srv := &gameServer{body: "udp 3074\nudp 27000-27100\n", ct: "text/plain; charset=utf-8", etag: `"g1"`}
	eng := newGeoEngine(t, srv)

	updated, err := eng.SyncGameRules(context.Background())
	if err != nil || !updated {
		t.Fatalf("首次同步 = (%v,%v)", updated, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, gameRulesFileName)); !strings.Contains(string(b), "3074") {
		t.Fatal("名单应落盘")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, gameETagFileName)); strings.TrimSpace(string(b)) != `"g1"` {
		t.Fatalf("etag 文件 = %q", b)
	}
	if !eng.gameMatch(mkUDPFlow(1, 1000, 3074, 100, 'a')) {
		t.Fatal("同步后命中的包应被识别")
	}

	if updated, err := eng.SyncGameRules(context.Background()); err != nil || updated {
		t.Fatalf("第二次应为 304（updated=false），得到 (%v,%v)", updated, err)
	}

	// 本地补充合并：写 game_local.txt 后下一次重载生效，同步不丢它
	if err := os.WriteFile(filepath.Join(dir, gameLocalFileName), []byte("udp 9000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := eng.reloadGameRules(); err != nil || n != 3 {
		t.Fatalf("重载 = (%d,%v)，期望 3 条（下发 2 + 本地 1）", n, err)
	}
	srv.body, srv.etag = "udp 3074\nudp 4000\n", `"g2"`
	if updated, err := eng.SyncGameRules(context.Background()); err != nil || !updated {
		t.Fatalf("名单变化应更新，得到 (%v,%v)", updated, err)
	}
	if !eng.gameMatch(mkUDPFlow(1, 1, 9000, 100, 'a')) || !eng.gameMatch(mkUDPFlow(1, 1, 4000, 100, 'a')) || eng.gameMatch(mkUDPFlow(1, 1, 27050, 100, 'a')) {
		t.Fatal("更新后应是新下发名单 + 本地补充，旧下发规则应消失")
	}
}

// 坏响应都不能动现有名单与落盘文件。
func TestSyncGameRulesRejectsBadResponses(t *testing.T) {
	dir := geoTestEnv(t)
	srv := &gameServer{body: "udp 3074\n", ct: "text/plain", etag: `"g1"`}
	eng := newGeoEngine(t, srv)
	if _, err := eng.SyncGameRules(context.Background()); err != nil {
		t.Fatal(err)
	}
	good, _ := os.ReadFile(filepath.Join(dir, gameRulesFileName))

	type resp struct{ body, ct, etag string }
	bad := map[string]resp{
		"伪装站 HTML": {"<html>cover</html>", "text/html", `"b1"`},
		"没有有效规则":   {"garbage\nudp 0\n", "text/plain", `"b2"`},
		"超过大小上限":   {strings.Repeat("udp 1\n", gameRulesMaxBytes/6+100), "text/plain", `"b3"`},
		"空响应":      {"", "text/plain", `"b4"`},
	}
	for name, b := range bad {
		srv.body, srv.ct, srv.etag = b.body, b.ct, b.etag
		if updated, err := eng.SyncGameRules(context.Background()); err == nil || updated {
			t.Errorf("%s：应失败且不更新，得到 (%v,%v)", name, updated, err)
		}
		if now, _ := os.ReadFile(filepath.Join(dir, gameRulesFileName)); string(now) != string(good) {
			t.Fatalf("%s：落盘文件被改动", name)
		}
		if !eng.gameMatch(mkUDPFlow(1, 1, 3074, 100, 'a')) {
			t.Fatalf("%s：内存名单被改动", name)
		}
	}
}

func TestSyncGameRulesNoSourceAndBusy(t *testing.T) {
	geoTestEnv(t)
	eng := NewEngine()
	t.Cleanup(func() { _ = eng.Close() })
	if _, err := eng.SyncGameRules(context.Background()); !errors.Is(err, errNoGeoSource) {
		t.Fatalf("没有来源应返回 errNoGeoSource，得到 %v", err)
	}
	eng.gameSyncMu.Lock()
	defer eng.gameSyncMu.Unlock()
	if _, err := eng.SyncGameRules(context.Background()); !errors.Is(err, errGameSyncBusy) {
		t.Fatalf("同步进行中应返回 errGameSyncBusy，得到 %v", err)
	}
}

// 磁盘上有 etag 但下发文件不在：不能带 If-None-Match，否则 304 后永远拿不到名单。
func TestSyncGameRulesIgnoresETagWithoutFile(t *testing.T) {
	dir := geoTestEnv(t)
	if err := os.WriteFile(filepath.Join(dir, gameETagFileName), []byte(`"g1"`), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := &gameServer{body: "udp 3074\n", ct: "text/plain", etag: `"g1"`}
	eng := newGeoEngine(t, srv)
	if updated, err := eng.SyncGameRules(context.Background()); err != nil || !updated {
		t.Fatalf("应无条件拉取并更新，得到 (%v,%v)", updated, err)
	}
}

// 游戏名单有自己的同步循环：失败不影响直连名单，成功后落盘并生效。
func TestStartGameRulesAutoSync(t *testing.T) {
	geoTestEnv(t)
	prevFirst, prevInterval := geoFirstDelay, geoSyncInterval
	geoFirstDelay, geoSyncInterval = 10*time.Millisecond, time.Hour
	t.Cleanup(func() { geoFirstDelay, geoSyncInterval = prevFirst, prevInterval })

	srv := &gameServer{body: "udp 3074\n", ct: "text/plain", etag: `"g1"`}
	eng := newGeoEngine(t, srv)
	ctx, cancel := context.WithCancel(context.Background())
	eng.startGameRulesAutoSync(ctx)
	deadline := time.Now().Add(3 * time.Second)
	for !eng.gameMatch(mkUDPFlow(1, 1, 3074, 100, 'a')) {
		if time.Now().After(deadline) {
			t.Fatal("后台同步应在数秒内拉到名单并生效")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-eng.gameLoopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("ctx 取消后同步协程应退出")
	}
}
