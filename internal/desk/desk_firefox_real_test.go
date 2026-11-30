// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// 真实 Firefox 集成测试：用环境变量 AERO_FIREFOX_PATH 指定本程序使用的 Playwright Firefox 可执行文件。
// 没有时默认跳过；AERO_REQUIRE_FIREFOX=1 则失败（CI 用它保证不被悄悄跳过）。浏览器无头运行，只访问本测试的回环服务。
func realFirefoxPath(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("该测试用符号链接模拟内核目录，只在类 Unix 系统运行")
	}
	if p := os.Getenv("AERO_FIREFOX_PATH"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if os.Getenv("AERO_REQUIRE_FIREFOX") == "1" {
		t.Fatal("AERO_REQUIRE_FIREFOX=1 但没有找到可用的 Firefox（用 AERO_FIREFOX_PATH 指定）")
	}
	t.Skip("没有可用的 Firefox；设置 AERO_FIREFOX_PATH 或 AERO_REQUIRE_FIREFOX=1 以要求它")
	return ""
}

// 两个 Firefox 环境同时运行：各自的本地自检页全部项目一致（屏幕、Canvas 噪声、原生外观等由 autoconfig+Actor 注入），互不串。
// WebGL 渲染器在没有 GPU 的机器上取不到，只在“取不到”时放过。
func TestRealFirefoxInjectionPerEnvironment(t *testing.T) {
	ff := realFirefoxPath(t)
	t.Setenv("MOZ_HEADLESS", "1")
	dataDir := t.TempDir()
	kernels := filepath.Join(dataDir, "kernels")
	if err := os.MkdirAll(kernels, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(kernels, "firefox_real")
	if err := os.Symlink(filepath.Dir(ff), link); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(link, filepath.Base(ff))

	svc, err := StartBrowserCheckIn(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)

	type env struct {
		id     int64
		preset string
		tz     string
	}
	envs := []env{{31, PresetWin, "Asia/Tokyo"}, {32, PresetMac, "Europe/Berlin"}}
	tokens := map[int64]string{}
	for _, e := range envs {
		fp := GenerateFingerprintForPreset("ff-real-"+e.preset, "JP", "firefox", "", e.preset)
		fp.Timezone = e.tz
		fp.limitHardwareToHost()
		fp.UserAgent = strings.Replace(fp.UserAgent, "Chrome", "Firefox", 1)
		url, token := svc.Register(fp.checkExpectFor("firefox"))
		tokens[e.id] = token
		inst, err := LaunchFirefox(path, dataDir, e.id, nil, fp, url)
		if err != nil {
			t.Fatalf("LaunchFirefox #%d: %v", e.id, err)
		}
		t.Cleanup(func() { _ = inst.Stop() })
	}
	for _, e := range envs {
		raw, ok := svc.Wait(tokens[e.id], 60*time.Second)
		if !ok {
			t.Fatalf("环境 #%d 的自检页没有回传报告", e.id)
		}
		var rep struct {
			Total int `json:"total"`
			Rows  []struct {
				Name, Got, Want string
				Ok              bool
			} `json:"rows"`
		}
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Total < 18 {
			t.Errorf("环境 #%d 检查项过少: %d", e.id, rep.Total)
		}
		for _, r := range rep.Rows {
			if r.Ok || (strings.Contains(r.Name, "WebGL") && strings.Contains(r.Got, "取不到")) {
				continue
			}
			t.Errorf("环境 #%d 不一致: %s 实际=%q 期望=%q", e.id, r.Name, r.Got, r.Want)
		}
	}
}
