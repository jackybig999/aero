// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestBrandIconAndColors(t *testing.T) {
	for _, sz := range []int{16, 32, 48, 128} {
		img, err := png.Decode(bytes.NewReader(browserBrandIconPNG(sz, 165)))
		if err != nil || img.Bounds().Dx() != sz {
			t.Fatalf("图标 %d 应是合法 PNG: %v", sz, err)
		}
	}
	r1, g1, b1 := browserHSL(165, 0.72, 0.62)
	if r2, g2, b2 := browserHSL(35, 0.72, 0.62); r1 == r2 && g1 == g2 && b1 == b2 {
		t.Error("不同环境应有不同强调色")
	}
	if r, g, b := browserHSL(0, 1, 0.5); r != 255 || g != 0 || b != 0 {
		t.Errorf("色相 0 应为红: %d %d %d", r, g, b)
	}
	if BrowserAccentHue(1) != 197 || BrowserAccentHue(8) != (8*47+150)%360 {
		t.Error("强调色公式要与界面头像一致: (id*47+150)%360")
	}
}

// 新标签页：环境名等不可信文本必须转义；没有自检地址就没有入口。
func TestBrandNewTabEscapesAndOmitsEmpty(t *testing.T) {
	page := browserNewTabHTML(BrowserBrand{ProfileID: 3, Name: `<script>alert(1)</script>"`, Accent: 100, Egress: "住宅 IP 1.2.3.4:1080 · 经 Aero", Country: "US"})
	if strings.Contains(page, "<script>alert") {
		t.Error("环境名必须转义")
	}
	if !strings.Contains(page, "住宅 IP 1.2.3.4:1080") || strings.Contains(page, "指纹自检") {
		t.Error("应显示出口；没有自检地址不应有入口")
	}
	if strings.Contains(page, "时区") {
		t.Error("空字段不应出现")
	}
	if !strings.Contains(browserNewTabHTML(BrowserBrand{Name: "x", CheckURL: "http://127.0.0.1:1/c/tok"}), `href="http://127.0.0.1:1/c/tok"`) {
		t.Error("有自检地址应出现入口")
	}
}

func TestBrandExtensionFilesAndFlags(t *testing.T) {
	dir := t.TempDir()
	BrowserSetBrand(BrowserBrand{ProfileID: 424242, Name: "店铺 A", Accent: 200, Egress: "Aero 代理"})
	flag, err := BrowserExtensionFlags(dir, "/*script*/", 424242) // 未指定外观：默认浅色
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(flag, "--load-extension=") || strings.Count(flag, ",") != 1 {
		t.Fatalf("应同时加载注入扩展与主题扩展: %s", flag)
	}
	var m map[string]any
	raw, _ := os.ReadFile(filepath.Join(dir, browserExtDirName, "manifest.json"))
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if o, _ := m["chrome_url_overrides"].(map[string]any); o["newtab"] != "newtab.html" {
		t.Errorf("注入扩展应提供 Aero 新标签页: %v", m)
	}
	if _, ok := m["content_scripts"]; !ok {
		t.Error("改写 manifest 不能丢掉内容脚本")
	}
	var theme map[string]any
	raw, _ = os.ReadFile(filepath.Join(dir, "aero_theme_ext", "manifest.json"))
	if err := json.Unmarshal(raw, &theme); err != nil || theme["theme"] == nil {
		t.Fatalf("主题清单无效: %v", err)
	}
	// 没有登记外观的环境：只有注入扩展，行为不变。
	flag2, err := BrowserExtensionFlags(t.TempDir(), "/*s*/", 999999)
	if err != nil || strings.Contains(flag2, ",") {
		t.Errorf("未登记外观应只加载注入扩展: %s %v", flag2, err)
	}
}

func TestBrandFirefoxFiles(t *testing.T) {
	profile, app := t.TempDir(), t.TempDir()
	b := BrowserBrand{ProfileID: 2, Name: "东京", Accent: 120}
	if err := browserWriteFirefoxBrand(profile, app, b); err != nil {
		t.Fatal(err)
	}
	css, _ := os.ReadFile(filepath.Join(profile, "chrome", "userChrome.css"))
	ar, ag, ab := browserAccentFor(120, "")
	if !strings.Contains(string(css), fmt.Sprintf("#%02x%02x%02x", ar, ag, ab)) {
		t.Error("userChrome 应带环境强调色")
	}
	cfg, _ := os.ReadFile(filepath.Join(app, "aero.cfg"))
	if !strings.HasPrefix(string(cfg), "//") {
		t.Error("autoconfig 第一行必须是注释")
	}
	pref, _ := os.ReadFile(filepath.Join(app, "defaults", "pref", "aero-autoconfig.js"))
	if !strings.Contains(string(pref), `general.config.filename", "aero.cfg"`) {
		t.Error("应启用 aero.cfg")
	}
	// appDir 为空（用户自己安装的 Firefox）：不写内核目录，只写 profile。
	p2 := t.TempDir()
	if err := browserWriteFirefoxBrand(p2, "", b); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(p2, "chrome", "userChrome.css")); err != nil {
		t.Error("profile 样式应写入")
	}
	// Firefox 偏好里启用 userChrome。
	if !strings.Contains(browserFirefoxBrandPrefs("light"), "legacyUserProfileCustomizations.stylesheets") {
		t.Error("需要启用 userChrome")
	}
}

// 浏览器外观：默认浅色（深色太黑）；可选深色；system 不加载主题扩展、新标签页与 Firefox 跟随系统。
func TestBrandThemesLightDarkSystem(t *testing.T) {
	var light, dark map[string]any
	if err := json.Unmarshal([]byte(browserThemeManifest(150, "")), &light); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(browserThemeManifest(150, "dark")), &dark); err != nil {
		t.Fatal(err)
	}
	tb := func(m map[string]any) []any {
		return m["theme"].(map[string]any)["colors"].(map[string]any)["toolbar"].([]any)
	}
	if tb(light)[0].(float64) < 200 || tb(dark)[0].(float64) > 60 {
		t.Errorf("默认应是浅色工具栏、dark 是深色: light=%v dark=%v", tb(light), tb(dark))
	}
	if browserBrandTheme("") != "light" || browserBrandTheme("bogus") != "light" || browserBrandTheme("system") != "system" {
		t.Error("外观取值归一化")
	}
	lightPage := browserNewTabHTML(BrowserBrand{Name: "x", Accent: 150})
	if !strings.Contains(lightPage, "--bg:#f6f9f8") || strings.Contains(lightPage, "prefers-color-scheme") {
		t.Error("默认新标签页应是浅色且不随系统")
	}
	if !strings.Contains(browserNewTabHTML(BrowserBrand{Name: "x", Theme: "system"}), "prefers-color-scheme: dark") {
		t.Error("system 新标签页应随系统明暗")
	}
	if !strings.Contains(browserNewTabHTML(BrowserBrand{Name: "x", Theme: "dark"}), "--bg:#090d0e") {
		t.Error("dark 新标签页应是深色")
	}
	if !strings.Contains(browserFirefoxBrandPrefs("light"), "firefox-compact-light@mozilla.org") ||
		!strings.Contains(browserFirefoxBrandPrefs("dark"), "firefox-compact-dark@mozilla.org") ||
		!strings.Contains(browserFirefoxBrandPrefs("system"), "default-theme@mozilla.org") {
		t.Error("Firefox 内置主题随外观选择")
	}
	if !strings.Contains(browserFirefoxUserChrome(BrowserBrand{Accent: 100}), "--aero-bg: #e2ebe9") || strings.Contains(browserFirefoxUserChrome(BrowserBrand{Accent: 100, Theme: "system"}), "--aero-bg") {
		t.Error("userChrome：默认浅色底；system 不覆盖底色")
	}
	// system：只加载注入扩展，不加载主题扩展。
	BrowserSetBrand(BrowserBrand{ProfileID: 515151, Name: "s", Accent: 10, Theme: "system"})
	flag, err := BrowserExtensionFlags(t.TempDir(), "/*s*/", 515151)
	if err != nil || strings.Contains(flag, ",") {
		t.Errorf("system 不应加载主题扩展: %s %v", flag, err)
	}
}

// Playwright 内核固定使用 playwright.cfg：Aero 代码块必须写进它（旧版另写 aero.cfg 从不被读取），且幂等、保留原内容。
func TestFirefoxAutoconfigBlockInPlaywrightCfg(t *testing.T) {
	app := t.TempDir()
	orig := "// Any comment.\npref(\"dom.permissions.testing.enabled\", true);\n"
	cfg := filepath.Join(app, "playwright.cfg")
	if err := os.WriteFile(cfg, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ { // 重复调用不能叠加
		if err := browserEnsureFirefoxAutoconfig(app); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := os.ReadFile(cfg)
	s := string(got)
	if !strings.HasPrefix(s, orig) {
		t.Errorf("应保留 playwright.cfg 原内容: %q", s[:min(len(s), 80)])
	}
	if strings.Count(s, browserFFBeginMark) != 1 || strings.Count(s, browserFFEndMark) != 1 {
		t.Errorf("Aero 代码块应恰好出现一次")
	}
	if _, err := os.Stat(filepath.Join(app, "aero.cfg")); err == nil {
		t.Error("有 playwright.cfg 时不应另写 aero.cfg")
	}
	// 去掉代码块后恢复原样。
	if stripFirefoxAeroBlock(s) != orig {
		t.Errorf("去掉代码块应还原: %q", stripFirefoxAeroBlock(s))
	}
}

// 注入模块按环境分文件，内嵌脚本；目录与文件名只由数字环境 ID 决定。
func TestFirefoxInjectWritesPerEnvModule(t *testing.T) {
	app := t.TempDir()
	if err := browserWriteFirefoxInject(app, 7, "/*s7*/"); err != nil {
		t.Fatal(err)
	}
	if err := browserWriteFirefoxInject(app, 8, "/*s8*/"); err != nil {
		t.Fatal(err)
	}
	m7, _ := os.ReadFile(filepath.Join(app, browserFFModuleDir, "env-7.sys.mjs"))
	m8, _ := os.ReadFile(filepath.Join(app, browserFFModuleDir, "env-8.sys.mjs"))
	if !strings.Contains(string(m7), "/*s7*/") || strings.Contains(string(m7), "/*s8*/") {
		t.Error("环境 7 的模块应只含自己的脚本")
	}
	if !strings.Contains(string(m8), "/*s8*/") {
		t.Error("环境 8 的模块应含自己的脚本")
	}
	if err := browserWriteFirefoxInject("", 1, "x"); err == nil {
		t.Error("非本程序下载的内核（appDir 为空）必须拒绝注入")
	}
	if err := browserWriteFirefoxInject(app, 1, ""); err == nil {
		t.Error("空脚本必须拒绝")
	}
}

// 多个环境同时启动同一个内核：并发写 autoconfig 不能互相踩（临时文件重名会让其中一个启动失败）。
func TestFirefoxAutoconfigConcurrentEnsure(t *testing.T) {
	app := t.TempDir()
	if err := os.WriteFile(filepath.Join(app, "playwright.cfg"), []byte("// c\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- browserWriteFirefoxInject(app, int64(i+1), "/*s*/")
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(app, "playwright.cfg"))
	if strings.Count(string(b), browserFFBeginMark) != 1 {
		t.Errorf("并发后 Aero 代码块应恰好一份")
	}
}
