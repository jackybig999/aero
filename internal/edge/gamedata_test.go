// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidGameRuleLine(t *testing.T) {
	cases := []struct {
		line string
		want bool
	}{
		{"udp 3074", true},
		{"tcp 25565", true},
		{"udp 27000-27100", true},
		{"UDP 3074", false},       // 关键字区分大小写
		{"udp 0", false},          // 端口从 1 开始
		{"udp 65536", false},      // 超范围
		{"udp 100-50", false},     // 倒置
		{"udp 1-2000", false},     // 段宽超过 1000
		{"udp 1-1000", true},      // 恰好 1000
		{"udp 3074 extra", false}, // 字段数不对
		{"cidr 203.0.113.0/24", true},
		{"cidr 203.0.113.0/11", false}, // 前缀太短
		{"cidr 203.0.113.0/12", true},  // 恰好下限
		{"cidr 2001:db8::/32", false},  // 只接受 IPv4
		{"cidr nonsense", false},
		{"proc ExampleGame.exe", true},
		{"proc bad name.exe", false}, // 含空格（字段数不对）
		{"proc ..\\evil.exe", false}, // 路径字符
		{"proc " + strings.Repeat("a", 65), false},
		{"# udp 3074", false},
		{"", false},
		{"udp 3074\r", true}, // 行尾 CR 容忍
		{"foo 1", false},
	}
	for _, c := range cases {
		if got := validGameRuleLine(c.line); got != c.want {
			t.Errorf("validGameRuleLine(%q) = %v，期望 %v", c.line, got, c.want)
		}
	}
}

// 契约样例与内置默认名单必须都能通过校验（防格式漂移）。
func TestGameRulesSampleAndDefaultAreValid(t *testing.T) {
	sample, err := os.ReadFile("../../api/gamedata.sample.txt")
	if err != nil {
		t.Fatal(err)
	}
	if n := validGameRuleCount(sample); n != 5 {
		t.Fatalf("契约样例有效规则 = %d，期望 5", n)
	}
	if validGameRuleCount(defaultGameRules) == 0 {
		t.Fatal("内置默认名单没有有效规则")
	}
	for _, line := range strings.Split(string(defaultGameRules), "\n") {
		l := strings.TrimSpace(line)
		if l != "" && !strings.HasPrefix(l, "#") && !validGameRuleLine(l) {
			t.Errorf("内置默认名单有无效行 %q", l)
		}
	}
}

func TestGameDataHandlerOverride(t *testing.T) {
	dir := t.TempDir()
	h := NewGameDataHandler(dir)
	defaultTag := h.ETag()
	if string(h.data) != string(defaultGameRules) {
		t.Fatal("没有覆盖文件时应使用内置名单")
	}

	path := filepath.Join(dir, gameDataFileName)
	if err := os.WriteFile(path, []byte("udp 9999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.reload(true)
	if h.ETag() == defaultTag || !strings.Contains(string(h.data), "9999") {
		t.Fatal("有效覆盖文件应被采用")
	}

	// 覆盖文件变成无效（没有任何有效规则）：回退内置，不采用坏文件
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(path, []byte("garbage\n# nothing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.reload(true)
	if h.ETag() != defaultTag {
		t.Fatal("无效覆盖文件应回退到内置名单")
	}

	// 覆盖文件被删除：仍是内置
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	h.reload(true)
	if h.ETag() != defaultTag {
		t.Fatal("覆盖文件删除后应是内置名单")
	}
}

// 非强制的重载受 gameReloadEvery 限制：间隔内不会重新读盘。
func TestGameDataHandlerReloadThrottled(t *testing.T) {
	dir := t.TempDir()
	h := NewGameDataHandler(dir)
	cur := time.Now()
	h.now = func() time.Time { return cur }
	h.reload(true) // 记下检查时间
	if err := os.WriteFile(filepath.Join(dir, gameDataFileName), []byte("udp 9999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cur = cur.Add(gameReloadEvery - time.Second)
	h.reload(false)
	if strings.Contains(string(h.data), "9999") {
		t.Fatal("间隔内不应重新检查覆盖文件")
	}
	cur = cur.Add(2 * time.Second)
	h.reload(false)
	if !strings.Contains(string(h.data), "9999") {
		t.Fatal("超过间隔后应采用覆盖文件")
	}
}

// 鉴权与直连名单完全相同：无 token、错误 token 看到的页面与随机路径同形；有效 token 200/304/HEAD/POST 405。
func TestGameDataAuthAndServing(t *testing.T) {
	srv := newGeoAuthServer(t)
	srv.validator.AddToken("valid-opaque-token", "t", time.Hour)

	ref := geoGet(srv, http.MethodGet, "/zz-no-such-path", "", "")
	refBody, _ := io.ReadAll(ref.Body)
	for name, tok := range map[string]string{"无 token": "", "错误 token": "no-such-token"} {
		resp := geoGet(srv, http.MethodGet, gameDataPath, tok, "")
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != ref.StatusCode || string(body) != string(refBody) || resp.Header.Get("ETag") != "" {
			t.Fatalf("%s：应与随机路径同形且无 ETag，得到 %d", name, resp.StatusCode)
		}
	}

	resp := geoGet(srv, http.MethodGet, gameDataPath, "valid-opaque-token", "")
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != string(defaultGameRules) {
		t.Fatalf("有效 token 应得 200 与内置名单，得到 %d（%d 字节）", resp.StatusCode, len(body))
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type = %q", ct)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("应带 ETag")
	}
	req := httptest.NewRequest(http.MethodGet, gameDataPath, nil)
	req.Header.Set("Authorization", "Bearer valid-opaque-token")
	req.Header.Set("If-None-Match", etag)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusNotModified {
		t.Fatalf("If-None-Match 应得 304，得到 %d", w.Code)
	}
	if h := geoGet(srv, http.MethodHead, gameDataPath, "valid-opaque-token", ""); h.StatusCode != http.StatusOK {
		t.Fatalf("HEAD 应得 200，得到 %d", h.StatusCode)
	}
	if p := geoGet(srv, http.MethodPost, gameDataPath, "valid-opaque-token", ""); p.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("已鉴权的 POST 应得 405，得到 %d", p.StatusCode)
	}
}

// 覆盖总量上限（契约 C15，与客户端一致）：只含超限规则的部分不计，全部超限则整个覆盖文件无效。
func TestValidGameRuleCountBudgets(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 5; i++ {
		lo := 1000 + i*1000
		fmt.Fprintf(&sb, "udp %d-%d\n", lo, lo+999)
	}
	sb.WriteString("udp 60000-60095\nudp 61000\n")
	if n := validGameRuleCount([]byte(sb.String())); n != 5 { // 4 条 1000 宽 + 1 条 96 宽；第 5 条宽的与 61000 超限
		t.Fatalf("udp 预算下有效规则 = %d，期望 5", n)
	}
	sb.Reset()
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&sb, "cidr 10.%d.0.0/24\n", i%256)
	}
	if n := validGameRuleCount([]byte(sb.String())); n != gameMaxCIDRs {
		t.Fatalf("cidr 条数上限：得到 %d，期望 %d", n, gameMaxCIDRs)
	}
	sb.Reset()
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&sb, "cidr %d.0.0.0/12\n", 16+i*16)
	}
	if n := validGameRuleCount([]byte(sb.String())); n != 4 {
		t.Fatalf("5 个 /12 应只计 4 个，得到 %d", n)
	}
}

// 覆盖文件内容变化但修改时间不变（cp -p、1 秒精度文件系统）时，靠大小也能发现。
func TestGameDataHandlerDetectsSizeChangeWithSameMTime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, gameDataFileName)
	if err := os.WriteFile(path, []byte("udp 9999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mt := time.Unix(1_700_000_000, 0)
	if err := os.Chtimes(path, mt, mt); err != nil {
		t.Fatal(err)
	}
	h := NewGameDataHandler(dir)
	if !strings.Contains(string(h.data), "9999") {
		t.Fatal("初始覆盖文件应被采用")
	}
	if err := os.WriteFile(path, []byte("udp 9999\nudp 8888\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mt, mt); err != nil {
		t.Fatal(err)
	}
	h.reload(true)
	if !strings.Contains(string(h.data), "8888") {
		t.Fatal("修改时间相同但大小变了，也应重新读取")
	}
}

// 超过大小上限的覆盖文件不被整个读进内存，回退内置。
func TestGameDataHandlerRejectsOversizeOverride(t *testing.T) {
	dir := t.TempDir()
	big := strings.Repeat("udp 1\n", gameDataMaxBytes/6+100)
	if err := os.WriteFile(filepath.Join(dir, gameDataFileName), []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	h := NewGameDataHandler(dir)
	if string(h.data) != string(defaultGameRules) {
		t.Fatal("超限覆盖文件应回退到内置名单")
	}
}
