// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestBrowserCheckServiceTokensAndReports(t *testing.T) {
	svc, err := StartBrowserCheckIn(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	url1, tok1 := svc.Register(BrowserCheckExpect{Timezone: "Asia/Tokyo"})
	url2, tok2 := svc.Register(BrowserCheckExpect{Timezone: "Europe/Berlin"})
	if tok1 == tok2 || len(tok1) < 32 {
		t.Fatalf("令牌应随机且足够长: %q %q", tok1, tok2)
	}
	base := url1[:strings.Index(url1, "/check/")]

	get := func(path string) (int, string) {
		resp, err := http.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/expected/" + tok1); code != 200 || !strings.Contains(body, "Asia/Tokyo") || strings.Contains(body, "Berlin") {
		t.Errorf("期望值: %d %s", code, body)
	}
	if code, _ := get("/expected/deadbeef"); code != 404 {
		t.Errorf("未知令牌应 404，得到 %d", code)
	}
	if code, _ := get("/check/"); code != 404 {
		t.Errorf("无令牌应 404，得到 %d", code)
	}
	if code, body := get("/check/" + tok2); code != 200 || !strings.Contains(body, "Aero 环境自检") {
		t.Errorf("检测页: %d", code)
	}
	if _, ok := svc.Wait(tok1, 50*time.Millisecond); ok {
		t.Error("还没有报告时 Wait 应超时")
	}
	resp, err := http.Post(url2[:strings.Index(url2, "/check/")]+"/report/"+tok1, "application/json", strings.NewReader(`{"passed":true}`))
	if err != nil || resp.StatusCode != 204 {
		t.Fatalf("上报: %v %v", resp, err)
	}
	resp.Body.Close()
	if raw, ok := svc.Wait(tok1, time.Second); !ok || !strings.Contains(string(raw), "passed") {
		t.Errorf("报告 = %s %v", raw, ok)
	}
	if _, ok := svc.Wait(tok2, 50*time.Millisecond); ok {
		t.Error("另一个令牌不应看到这份报告")
	}
	// 上报到未知令牌被拒绝；GET 上报被拒绝。
	if resp, _ := http.Post(base+"/report/nope", "application/json", strings.NewReader(`{}`)); resp == nil || resp.StatusCode != 404 {
		t.Error("未知令牌的上报应 404")
	}
	if code, _ := get("/report/" + tok1); code != 404 {
		t.Errorf("GET 上报应 404，得到 %d", code)
	}
}

func TestBrowserCheckKeepsOnlyRecentEnvironments(t *testing.T) {
	svc, err := StartBrowserCheckIn(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	_, first := svc.Register(BrowserCheckExpect{Timezone: "A/B"})
	for i := 0; i < browserCheckMaxEnvs+5; i++ {
		svc.Register(BrowserCheckExpect{})
	}
	svc.c.mu.Lock()
	n, _ := svc.c.expect[first]
	got := len(svc.c.expect)
	svc.c.mu.Unlock()
	if got > browserCheckMaxEnvs || n.Timezone != "" {
		t.Errorf("登记数量应有上限且最旧的被丢弃: %d", got)
	}
}

func TestBrowserCheckStablePortTokenAndStatus(t *testing.T) {
	dir := t.TempDir()
	svc, err := StartBrowserCheckIn(dir)
	if err != nil {
		t.Fatal(err)
	}
	url1 := svc.RegisterStable(dir, 5, BrowserCheckExpect{Timezone: "Asia/Tokyo"})
	// 同一环境再次登记：令牌不变（浏览器恢复出来的旧标签仍然有效），期望值被更新。
	url1b := svc.RegisterStable(dir, 5, BrowserCheckExpect{Timezone: "Europe/Paris"})
	if url1 != url1b {
		t.Errorf("同一环境两次登记的地址应相同: %s %s", url1, url1b)
	}
	if other := svc.RegisterStable(dir, 6, BrowserCheckExpect{}); other == url1 {
		t.Error("不同环境的令牌不应相同")
	}
	body := func(u string) (int, string) {
		resp, err := http.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, b := body(strings.Replace(url1, "/check/", "/expected/", 1)); code != 200 || !strings.Contains(b, "Europe/Paris") || strings.Contains(b, "Tokyo") {
		t.Errorf("期望值应被更新: %d %s", code, b)
	}
	// 状态来源：没挂时返回空对象；挂上后页面轮询到出站中继计数；未知令牌 404。
	statusURL := strings.Replace(url1, "/check/", "/status/", 1)
	if code, b := body(statusURL); code != 200 || strings.TrimSpace(b) != "{}" {
		t.Errorf("没有状态来源时应返回空对象: %d %q", code, b)
	}
	svc.SetStableStatus(dir, 5, func() any {
		return BrowserEgressStats{Via: "socks5://h:1", Accepted: 3, Failed: 1, LastError: "握手超时"}
	})
	if code, b := body(statusURL); code != 200 || !strings.Contains(b, `"accepted":3`) || !strings.Contains(b, "握手超时") {
		t.Errorf("应返回出站计数: %d %q", code, b)
	}
	if code, _ := body(statusURL[:strings.Index(statusURL, "/status/")] + "/status/deadbeef"); code != 404 {
		t.Errorf("未知令牌应 404，得到 %d", code)
	}

	// 重启后沿用同一端口与同一令牌：恢复会话时还原出来的起始页标签仍能打开。
	svc.Close()
	svc2, err := StartBrowserCheckIn(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer svc2.Close()
	if again := svc2.RegisterStable(dir, 5, BrowserCheckExpect{}); again != url1 {
		t.Errorf("重启后地址应不变: %s -> %s", url1, again)
	}
}
