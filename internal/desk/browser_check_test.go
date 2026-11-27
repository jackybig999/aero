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
	svc, err := StartBrowserCheck()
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
	svc, err := StartBrowserCheck()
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
