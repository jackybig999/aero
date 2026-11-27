// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

// ---- 假 CDP 服务端 ----

type fakeCDPCmd struct {
	Method    string
	SessionID string
	Params    map[string]any
}

type fakeCDP struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	conns    []*websocket.Conn
	cmds     []fakeCDPCmd
	targets  []browserCDPTargetInfo
	fail     map[string]bool // 方法 → 返回错误
	silent   map[string]bool // 方法 → 不回复
	eventOnA bool            // attachToTarget 时先发事件再回复（模拟真实顺序）
	changed  chan struct{}
	wmu      sync.Mutex
}

func newFakeCDP(t *testing.T) *fakeCDP {
	f := &fakeCDP{t: t, fail: map[string]bool{}, silent: map[string]bool{}, changed: make(chan struct{}), eventOnA: true}
	f.srv = httptest.NewServer(websocket.Server{
		Handshake: func(*websocket.Config, *http.Request) error { return nil }, // 不校验 Origin
		Handler:   f.handle,
	})
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCDP) wsURL() string {
	return "ws" + strings.TrimPrefix(f.srv.URL, "http") + "/devtools/browser/x"
}

func (f *fakeCDP) send(ws *websocket.Conn, v any) {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	_ = websocket.JSON.Send(ws, v) // 连接已关闭时忽略
}

func (f *fakeCDP) handle(ws *websocket.Conn) {
	f.mu.Lock()
	f.conns = append(f.conns, ws)
	f.mu.Unlock()
	for {
		var m struct {
			ID        int64          `json:"id"`
			Method    string         `json:"method"`
			SessionID string         `json:"sessionId"`
			Params    map[string]any `json:"params"`
		}
		if err := websocket.JSON.Receive(ws, &m); err != nil {
			return
		}
		f.mu.Lock()
		f.cmds = append(f.cmds, fakeCDPCmd{m.Method, m.SessionID, m.Params})
		old := f.changed
		f.changed = make(chan struct{})
		fail, silent := f.fail[m.Method], f.silent[m.Method]
		targets := append([]browserCDPTargetInfo(nil), f.targets...)
		f.mu.Unlock()
		close(old)

		if silent {
			continue
		}
		if fail {
			f.send(ws, map[string]any{"id": m.ID, "error": map[string]any{"code": -32000, "message": "boom"}})
			continue
		}
		result := map[string]any{}
		switch m.Method {
		case "Target.getTargets":
			result["targetInfos"] = targets
		case "Target.attachToTarget":
			tid, _ := m.Params["targetId"].(string)
			sid := "S-" + tid
			result["sessionId"] = sid
			if f.eventOnA {
				for _, ti := range targets {
					if ti.TargetID == tid {
						f.emit(ws, sid, ti, false)
					}
				}
			}
		}
		f.send(ws, map[string]any{"id": m.ID, "result": result})
	}
}

func (f *fakeCDP) emit(ws *websocket.Conn, sid string, ti browserCDPTargetInfo, waiting bool) {
	f.send(ws, map[string]any{"method": "Target.attachedToTarget", "params": map[string]any{
		"sessionId": sid, "targetInfo": ti, "waitingForDebugger": waiting,
	}})
}

// emitAll 向当前所有连接发出接管事件（最近一条连接为准）。
func (f *fakeCDP) emitLast(sid string, ti browserCDPTargetInfo, waiting bool) {
	f.mu.Lock()
	ws := f.conns[len(f.conns)-1]
	f.mu.Unlock()
	f.emit(ws, sid, ti, waiting)
}

func (f *fakeCDP) dropAll() {
	f.mu.Lock()
	conns := append([]*websocket.Conn(nil), f.conns...)
	f.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (f *fakeCDP) snapshot() []fakeCDPCmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeCDPCmd(nil), f.cmds...)
}

// await 等到 pred 对命令日志成立（事件驱动，不轮询），超时返回 false。
func (f *fakeCDP) await(pred func([]fakeCDPCmd) bool) bool {
	deadline := time.After(5 * time.Second)
	for {
		f.mu.Lock()
		ok := pred(f.cmds)
		ch := f.changed
		f.mu.Unlock()
		if ok {
			return true
		}
		select {
		case <-ch:
		case <-deadline:
			return false
		}
	}
}

func fakeMethods(cmds []fakeCDPCmd, sid string) []string {
	var out []string
	for _, c := range cmds {
		if c.SessionID == sid {
			out = append(out, c.Method)
		}
	}
	return out
}

func hasCmd(cmds []fakeCDPCmd, sid, method string) bool {
	for _, c := range cmds {
		if c.SessionID == sid && c.Method == method {
			return true
		}
	}
	return false
}

func cdpTestConfig(f *fakeCDP) browserCDPConfig {
	return browserCDPConfig{
		WSURL:          func() (string, error) { return f.wsURL(), nil },
		Script:         "/*page-script*/",
		WorkerScript:   "/*worker-script*/",
		Timezone:       "Asia/Tokyo",
		Locale:         "ja-JP",
		AcceptLanguage: "ja-JP,ja;q=0.9",
		UserAgent:      "Mozilla/5.0 test Chrome/133.0.0.0",
		Platform:       "Win32",
		UAMeta:         &browserUAMetadata{Platform: "Windows", Brands: []browserUABrand{{"Chromium", "133"}}},
		cmdTimeout:     2 * time.Second,
		startTimeout:   5 * time.Second,
	}
}

func cdpTestStart(t *testing.T, cfg browserCDPConfig) *browserCDP {
	t.Helper()
	c, err := startBrowserCDP(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

// ---- 测试 ----

func TestCDPConfiguresExistingBlankPageAndNavigates(t *testing.T) {
	f := newFakeCDP(t)
	f.targets = []browserCDPTargetInfo{{TargetID: "P1", Type: "page", URL: "about:blank"}}
	cfg := cdpTestConfig(f)
	cfg.StartURL = "https://example.org/"
	cdpTestStart(t, cfg)

	cmds := f.snapshot()
	got := fakeMethods(cmds, "S-P1")
	want := []string{"Page.enable", "Page.addScriptToEvaluateOnNewDocument", "Emulation.setTimezoneOverride", "Emulation.setLocaleOverride",
		"Emulation.setUserAgentOverride", "Target.setAutoAttach", "Page.navigate"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("页面命令序列 = %v\n期望 %v", got, want)
	}
	for _, c := range cmds {
		switch c.Method {
		case "Page.addScriptToEvaluateOnNewDocument":
			if c.Params["source"] != "/*page-script*/" || c.Params["runImmediately"] != nil {
				t.Errorf("addScript 参数 = %v", c.Params)
			}
		case "Emulation.setUserAgentOverride":
			md, _ := c.Params["userAgentMetadata"].(map[string]any)
			if md == nil || md["platform"] != "Windows" || c.Params["acceptLanguage"] != "ja-JP,ja;q=0.9" || c.Params["platform"] != "Win32" {
				t.Errorf("UA 覆写参数 = %v", c.Params)
			}
		case "Page.navigate":
			if c.Params["url"] != "https://example.org/" {
				t.Errorf("导航参数 = %v", c.Params)
			}
		case "Target.setAutoAttach":
			if c.Params["waitForDebuggerOnStart"] != true || c.Params["flatten"] != true {
				t.Errorf("setAutoAttach 参数 = %v", c.Params)
			}
		}
	}
	if hasCmd(cmds, "S-P1", "Page.reload") || hasCmd(cmds, "S-P1", "Runtime.runIfWaitingForDebugger") {
		t.Error("空白页既不应重载，也不应 runIfWaitingForDebugger（它没在等调试器）")
	}
	// 事件与 setup 同时认领同一页面：只配置一次。
	n := 0
	for _, c := range cmds {
		if c.Method == "Page.addScriptToEvaluateOnNewDocument" && c.SessionID == "S-P1" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("同一页面被配置了 %d 次", n)
	}
}

func TestCDPNewTargetsConfiguredBeforeResume(t *testing.T) {
	f := newFakeCDP(t)
	cdpTestStart(t, cdpTestConfig(f))

	f.emitLast("S-new", browserCDPTargetInfo{TargetID: "N1", Type: "page", URL: ""}, true)
	f.emitLast("S-w", browserCDPTargetInfo{TargetID: "W1", Type: "dedicated_worker"}, true)
	f.emitLast("S-o", browserCDPTargetInfo{TargetID: "O1", Type: "other"}, true)
	ok := f.await(func(c []fakeCDPCmd) bool {
		return hasCmd(c, "S-new", "Runtime.runIfWaitingForDebugger") && hasCmd(c, "S-w", "Runtime.runIfWaitingForDebugger") && hasCmd(c, "S-o", "Runtime.runIfWaitingForDebugger")
	})
	if !ok {
		t.Fatal("三个 target 都应被恢复")
	}
	cmds := f.snapshot()
	page := fakeMethods(cmds, "S-new")
	if page[len(page)-1] != "Runtime.runIfWaitingForDebugger" || len(page) != 7 {
		t.Errorf("页面：恢复必须是最后一步，且前面配置齐全: %v", page)
	}
	worker := fakeMethods(cmds, "S-w")
	if strings.Join(worker, ",") != "Runtime.evaluate,Emulation.setUserAgentOverride,Runtime.runIfWaitingForDebugger" {
		t.Errorf("Worker 序列 = %v", worker)
	}
	if other := fakeMethods(cmds, "S-o"); strings.Join(other, ",") != "Runtime.runIfWaitingForDebugger" {
		t.Errorf("未知类型只应恢复: %v", other)
	}
	for _, c := range cmds {
		if c.SessionID == "S-w" && c.Method == "Runtime.evaluate" && c.Params["expression"] != "/*worker-script*/" {
			t.Errorf("Worker 脚本 = %v", c.Params)
		}
	}
}

func TestCDPResumesEvenWhenConfigFails(t *testing.T) {
	f := newFakeCDP(t)
	f.fail["Page.addScriptToEvaluateOnNewDocument"] = true
	c := cdpTestStart(t, cdpTestConfig(f))
	f.emitLast("S-x", browserCDPTargetInfo{TargetID: "X", Type: "page"}, true)
	if !f.await(func(c []fakeCDPCmd) bool { return hasCmd(c, "S-x", "Runtime.runIfWaitingForDebugger") }) {
		t.Fatal("配置失败也必须恢复，否则页面永久挂起")
	}
	waitHealth(t, c, func(h browserCDPHealth) bool { return h.Failed == 1 })
	if h := c.Health(); !strings.Contains(h.LastError, "addScriptToEvaluateOnNewDocument") {
		t.Errorf("Health = %+v", h)
	}
}

func TestCDPResumesEvenWhenCommandTimesOut(t *testing.T) {
	f := newFakeCDP(t)
	f.silent["Emulation.setTimezoneOverride"] = true
	cfg := cdpTestConfig(f)
	cfg.cmdTimeout = 150 * time.Millisecond
	c := cdpTestStart(t, cfg)
	start := time.Now()
	f.emitLast("S-t", browserCDPTargetInfo{TargetID: "T", Type: "page"}, true)
	if !f.await(func(c []fakeCDPCmd) bool { return hasCmd(c, "S-t", "Runtime.runIfWaitingForDebugger") }) {
		t.Fatal("命令无响应时也必须恢复")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("超时处理过慢: %v", d)
	}
	waitHealth(t, c, func(h browserCDPHealth) bool { return h.Failed == 1 })
}

func waitHealth(t *testing.T, c *browserCDP, pred func(browserCDPHealth) bool) {
	t.Helper()
	// Health 变化没有事件通道，这里在截止时间内按固定间隔检查（仅用于断言状态已落地，不用于同步其它行为）。
	deadline := time.Now().Add(5 * time.Second)
	for !pred(c.Health()) {
		if time.Now().After(deadline) {
			t.Fatalf("Health 未达预期: %+v", c.Health())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestCDPReloadsRestoredPagesOnlyOnFirstConnect(t *testing.T) {
	f := newFakeCDP(t)
	f.targets = []browserCDPTargetInfo{{TargetID: "R1", Type: "page", URL: "https://restored.example/"}}
	c := cdpTestStart(t, cdpTestConfig(f))
	if !hasCmd(f.snapshot(), "S-R1", "Page.reload") {
		t.Fatal("恢复的页面首次连接时应重载")
	}

	f.dropAll()
	if !f.await(func(cmds []fakeCDPCmd) bool { // 重连后再次 setAutoAttach
		n := 0
		for _, c := range cmds {
			if c.Method == "Target.setAutoAttach" && c.SessionID == "" {
				n++
			}
		}
		return n >= 2
	}) {
		t.Fatal("断线后未重连并重放")
	}
	waitHealth(t, c, func(h browserCDPHealth) bool { return h.Reconnects >= 1 && h.Connected })
	// 重连后重放了对现有页面的配置（配置在连接建立之后异步完成，等它出现）。
	if !f.await(func(cmds []fakeCDPCmd) bool {
		adds := 0
		for _, cm := range cmds {
			if cm.Method == "Page.addScriptToEvaluateOnNewDocument" {
				adds++
			}
		}
		return adds >= 2
	}) {
		t.Error("重连后应对现有页面重放脚本")
	}
	reloads := 0
	for _, cm := range f.snapshot() {
		if cm.Method == "Page.reload" {
			reloads++
		}
	}
	if reloads != 1 {
		t.Errorf("重连后不应再次重载页面，reload 共 %d 次", reloads)
	}
}

func TestCDPNavigatesOnlyOnce(t *testing.T) {
	f := newFakeCDP(t)
	f.targets = []browserCDPTargetInfo{{TargetID: "P1", Type: "page", URL: "about:blank"}}
	cfg := cdpTestConfig(f)
	cfg.StartURL = "https://example.org/"
	c := cdpTestStart(t, cfg)
	f.dropAll()
	waitHealth(t, c, func(h browserCDPHealth) bool { return h.Reconnects >= 1 && h.Connected })
	if !f.await(func(cmds []fakeCDPCmd) bool {
		n := 0
		for _, cm := range cmds {
			if cm.Method == "Page.addScriptToEvaluateOnNewDocument" {
				n++
			}
		}
		return n >= 2
	}) {
		t.Fatal("未重放")
	}
	navs := 0
	for _, cm := range f.snapshot() {
		if cm.Method == "Page.navigate" {
			navs++
		}
	}
	if navs != 1 {
		t.Errorf("重连后不应再次导航，Page.navigate 共 %d 次", navs)
	}
}

func TestCDPStartFailsWhenUnreachable(t *testing.T) {
	cfg := browserCDPConfig{
		WSURL:        func() (string, error) { return "", fmt.Errorf("还没就绪") },
		startTimeout: 400 * time.Millisecond,
	}
	_, err := startBrowserCDP(cfg)
	if err == nil || !strings.Contains(err.Error(), "DESK_CDP_NOT_READY") || !strings.Contains(err.Error(), "还没就绪") {
		t.Fatalf("err = %v", err)
	}
}

func TestCDPCloseStopsEverything(t *testing.T) {
	f := newFakeCDP(t)
	f.targets = []browserCDPTargetInfo{{TargetID: "P1", Type: "page", URL: "about:blank"}}
	c, err := startBrowserCDP(cdpTestConfig(f))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { c.Close(); c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close 未返回")
	}
	if h := c.Health(); h.Connected {
		t.Errorf("Close 后仍显示已连接: %+v", h)
	}
	n := len(f.snapshot())
	f.dropAll()
	time.Sleep(300 * time.Millisecond) // 给“误重连”留出机会暴露；Close 后不应再有新命令
	if len(f.snapshot()) != n {
		t.Error("Close 后不应再重连")
	}
}

func TestCDPUAMetadataJSONShape(t *testing.T) {
	b, _ := json.Marshal(&browserUAMetadata{Brands: []browserUABrand{{"Chromium", "133"}}, FullVersionList: []browserUABrand{{"Chromium", "133.0.6943.98"}}, Platform: "Windows", PlatformVersion: "10.0.0", Architecture: "x86", Bitness: "64"})
	for _, k := range []string{`"brands"`, `"fullVersionList"`, `"platform"`, `"platformVersion"`, `"architecture"`, `"model"`, `"mobile"`, `"bitness"`, `"wow64"`} {
		if !strings.Contains(string(b), k) {
			t.Errorf("缺少字段 %s: %s", k, b)
		}
	}
}

// 调试端口被占用或浏览器卡住（接受 TCP 却不握手）时，启动要在超时内失败，Close 不能被卡住。
func TestCDPStartDoesNotHangOnSilentPort(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range held {
			_ = c.Close()
		}
		mu.Unlock()
	})
	done := make(chan error, 1)
	go func() {
		_, err := startBrowserCDP(browserCDPConfig{
			WSURL:        func() (string, error) { return "ws://" + ln.Addr().String() + "/devtools/browser/x", nil },
			startTimeout: 300 * time.Millisecond,
		})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "DESK_CDP_NOT_READY") {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("握手不应答时 startBrowserCDP 被卡住")
	}
}

func TestCDPOriginIsNotLocalhost(t *testing.T) {
	if strings.Contains(browserCDPOrigin, "127.0.0.1") || strings.Contains(browserCDPOrigin, "localhost") {
		t.Fatalf("专用 Origin 不应是本机地址（本机端口上的网页会与之同源）: %s", browserCDPOrigin)
	}
	found := false
	for _, f := range BrowserCDPFlags(1234) {
		if f == "--remote-allow-origins="+browserCDPOrigin {
			found = true
		}
	}
	if !found {
		t.Fatal("启动参数里缺少 --remote-allow-origins")
	}
}
