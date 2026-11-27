// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Aero 个性化（不改浏览器源码）：给 Chrome / Firefox 套上 Aero 的外观与标识。
//   Chrome：①主题扩展（边框、工具栏、标签页配色，强调色按环境区分）②新标签页换成 Aero 页（环境名、出口、指纹摘要、自检入口）
//           ③Windows 上给浏览器窗口加“AERO · 环境名”标题前缀和按环境着色的图标（见 browser_window_windows.go）。
//   Firefox：profile 里的 userChrome.css（Aero 配色、隐藏无关入口）+ 自带内核目录里的 autoconfig（窗口标题）+ 精简的偏好。
// 这些都只写在环境自己的数据目录或本程序下载的内核目录里，不动宿主系统。网页看不到这些改动（不改页面标题，也不注入页面）。

var (
	brandMu sync.Mutex
	brands  = map[int64]BrowserBrand{}
)

func browserSetBrand(b BrowserBrand) {
	brandMu.Lock()
	brands[b.ProfileID] = b
	brandMu.Unlock()
}

func browserBrandFor(id int64) (BrowserBrand, bool) {
	brandMu.Lock()
	defer brandMu.Unlock()
	b, ok := brands[id]
	return b, ok
}

// browserHSL 把色相、饱和度、亮度（0~1）转成 RGB。
func browserHSL(h int, s, l float64) (uint8, uint8, uint8) {
	hh := math.Mod(float64(h), 360) / 360
	hue := func(p, q, t float64) float64 {
		if t < 0 {
			t++
		}
		if t > 1 {
			t--
		}
		switch {
		case t < 1.0/6:
			return p + (q-p)*6*t
		case t < 0.5:
			return q
		case t < 2.0/3:
			return p + (q-p)*(2.0/3-t)*6
		}
		return p
	}
	var q float64
	if l < 0.5 {
		q = l * (1 + s)
	} else {
		q = l + s - l*s
	}
	p := 2*l - q
	return uint8(hue(p, q, hh+1.0/3)*255 + 0.5), uint8(hue(p, q, hh)*255 + 0.5), uint8(hue(p, q, hh-1.0/3)*255 + 0.5)
}

func browserAccentHex(h int) string {
	r, g, b := browserHSL(h, 0.72, 0.62)
	return fmt.Sprintf("#%02x%02x%02x", r, g, b)
}

// browserBrandIconPNG 画一个环形图标：强调色圆环 + 墨色内底 + 中心圆点（和头像光环同一意象）。
func browserBrandIconPNG(size, hue int) []byte {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	ar, ag, ab := browserHSL(hue, 0.72, 0.62)
	accent := color.NRGBA{ar, ag, ab, 255}
	ink := color.NRGBA{11, 15, 16, 255}
	c := float64(size-1) / 2
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			d := math.Hypot(float64(x)-c, float64(y)-c) / float64(size)
			switch {
			case d <= 0.12:
				img.SetNRGBA(x, y, accent)
			case d <= 0.30:
				img.SetNRGBA(x, y, ink)
			case d <= 0.48:
				img.SetNRGBA(x, y, accent)
			}
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img) // 写内存缓冲不会失败
	return buf.Bytes()
}

// ---- Chrome ----

func browserThemeManifest(hue int) string {
	ar, ag, ab := browserHSL(hue, 0.72, 0.62)
	m := map[string]any{
		"manifest_version": 3,
		"name":             "Aero Theme",
		"version":          "1.0.0",
		"theme": map[string]any{
			"colors": map[string]any{
				"frame":                      []int{11, 15, 16},
				"frame_inactive":             []int{16, 22, 23},
				"toolbar":                    []int{23, 32, 33},
				"tab_text":                   []int{231, 240, 237},
				"tab_background_text":        []int{138, 160, 155},
				"bookmark_text":              []int{231, 240, 237},
				"toolbar_button_icon":        []int{int(ar), int(ag), int(ab)},
				"omnibox_background":         []int{16, 24, 25},
				"omnibox_text":               []int{231, 240, 237},
				"ntp_background":             []int{9, 13, 14},
				"ntp_text":                   []int{231, 240, 237},
				"ntp_link":                   []int{int(ar), int(ag), int(ab)},
				"button_background":          []int{23, 32, 33},
				"toolbar_vertical_separator": []int{34, 48, 48},
			},
			"properties": map[string]any{"ntp_background_alignment": "center"},
		},
	}
	b, _ := json.MarshalIndent(m, "", "  ") // 固定结构，不会失败
	return string(b)
}

func browserNewTabHTML(b BrowserBrand) string {
	e := html.EscapeString
	rows := ""
	add := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			rows += fmt.Sprintf(`<div class="r"><i>%s</i><b>%s</b></div>`, e(k), e(v))
		}
	}
	add("出口", b.Egress)
	add("国家 / 地区", b.Country)
	add("时区", b.Timezone)
	add("语言", b.Language)
	add("平台", b.Platform)
	add("硬件", b.Hardware)
	check := ""
	if b.CheckURL != "" {
		check = fmt.Sprintf(`<a class="btn" href="%s">指纹自检</a>`, e(b.CheckURL))
	}
	accent := browserAccentHex(b.Accent)
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>AERO · %s</title>
<style>
:root{--a:%s;--bg:#090d0e;--card:#111819;--line:#1f2c2d;--t:#e7f0ed;--m:#8aa09b}
*{box-sizing:border-box;margin:0}
body{min-height:100vh;display:grid;place-items:center;background:radial-gradient(1200px 600px at 50%% -10%%,color-mix(in srgb,var(--a) 14%%,transparent),transparent),var(--bg);color:var(--t);font:14px/1.5 -apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
.c{width:min(460px,92vw);padding:32px;border:1px solid var(--line);border-radius:18px;background:var(--card);box-shadow:0 30px 80px -30px #000}
.ring{width:56px;height:56px;border-radius:50%%;border:3px solid var(--a);display:grid;place-items:center;margin-bottom:18px;box-shadow:0 0 28px -4px var(--a)}
.ring::after{content:"";width:14px;height:14px;border-radius:50%%;background:var(--a)}
h1{font-size:22px;letter-spacing:.01em}
.s{color:var(--m);font-size:12px;margin:2px 0 20px;letter-spacing:.12em}
.r{display:flex;justify-content:space-between;gap:16px;padding:9px 0;border-top:1px solid var(--line)}
.r i{font-style:normal;color:var(--m)}.r b{font-weight:600;text-align:right;word-break:break-all}
.btn{display:inline-block;margin-top:20px;padding:8px 16px;border-radius:8px;border:1px solid var(--a);color:var(--a);text-decoration:none;font-weight:600}
.btn:hover{background:color-mix(in srgb,var(--a) 14%%,transparent)}
</style></head><body><div class="c"><div class="ring"></div><h1>%s</h1><div class="s">AERO · 环境 #%d</div>%s%s</div></body></html>`,
		e(b.Name), accent, e(b.Name), b.ProfileID, rows, check)
}

// browserWriteBrandIntoExtension 在注入扩展目录里加上 Aero 新标签页与图标（改写 manifest.json）。
func browserWriteBrandIntoExtension(dir string, b BrowserBrand) error {
	mp := filepath.Join(dir, "manifest.json")
	raw, err := os.ReadFile(mp)
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	m["chrome_url_overrides"] = map[string]any{"newtab": "newtab.html"}
	icons := map[string]any{}
	for _, sz := range []int{16, 32, 48, 128} {
		name := fmt.Sprintf("icon%d.png", sz)
		if err := os.WriteFile(filepath.Join(dir, name), browserBrandIconPNG(sz, b.Accent), 0o600); err != nil {
			return err
		}
		icons[fmt.Sprint(sz)] = name
	}
	m["icons"] = icons
	m["name"] = "Aero Environment"
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(mp, out, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "newtab.html"), []byte(browserNewTabHTML(b)), 0o600)
}

// browserWriteThemeExtension 生成主题扩展目录并返回路径。
func browserWriteThemeExtension(userDataDir string, hue int) (string, error) {
	dir := filepath.Join(userDataDir, "aero_theme_ext")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(browserThemeManifest(hue)), 0o600); err != nil {
		return "", err
	}
	return dir, nil
}

// ---- Firefox ----

// browserFirefoxUserChrome 是 Aero 配色的 userChrome.css：墨色底、环境强调色，隐藏 Firefox View / 账号 / Pocket 等无关入口。
func browserFirefoxUserChrome(b BrowserBrand) string {
	a := browserAccentHex(b.Accent)
	return fmt.Sprintf(`/* Aero 生成，每次启动覆盖 */
:root { --aero-accent: %s; --aero-bg: #0b0f10; --aero-surface: #121a1b; --aero-line: #223030; --aero-text: #e7f0ed; }
#navigator-toolbox { background: var(--aero-bg) !important; border-bottom: 2px solid var(--aero-accent) !important; }
#nav-bar, #TabsToolbar, #PersonalToolbar { background: transparent !important; }
#urlbar-background { background: #101819 !important; border: 1px solid var(--aero-line) !important; }
#urlbar[focused="true"] > #urlbar-background { border-color: var(--aero-accent) !important; box-shadow: 0 0 0 2px color-mix(in srgb, var(--aero-accent) 28%%, transparent) !important; }
.tabbrowser-tab[selected] .tab-background { background: var(--aero-surface) !important; box-shadow: inset 0 -2px 0 var(--aero-accent) !important; }
.tabbrowser-tab:not([selected]):hover .tab-background { background: #172021 !important; }
.tab-label, #urlbar-input, .toolbarbutton-text { color: var(--aero-text) !important; }
toolbar .toolbarbutton-1 { color: var(--aero-accent) !important; fill: var(--aero-accent) !important; }
/* 隐藏与指纹环境无关的入口 */
#firefox-view-button, #fxa-toolbar-menu-button, #pocket-button, #profiler-button, #sidebar-button, #screenshot-button { display: none !important; }
`, a)
}

const browserFirefoxUserContent = `/* Aero 生成 */
@-moz-document url-prefix("about:") { :root { color-scheme: dark; } }
`

// browserFirefoxAutoconfig 是内核目录里的 autoconfig 脚本：窗口标题改成“AERO · 环境名”。
// 环境名经环境变量 AERO_ENV_NAME 传入；任何失败都静默，不影响浏览器启动。第一行必须是注释。
const browserFirefoxAutoconfig = `// Aero autoconfig（自动生成）
try {
  var S = (typeof Services !== "undefined") ? Services : Components.utils.import("resource://gre/modules/Services.jsm").Services;
  var name = S.env.exists("AERO_ENV_NAME") ? S.env.get("AERO_ENV_NAME") : "";
  if (name) {
    var prefix = "AERO · " + name;
    S.obs.addObserver(function (win) {
      try {
        win.addEventListener("load", function () {
          try {
            var de = win.document.documentElement;
            if (de.getAttribute("windowtype") !== "navigator:browser") return;
            de.setAttribute("data-title-default", prefix);
            de.setAttribute("data-title-private", prefix + " (隐私)");
            de.setAttribute("data-content-title-default", "CONTENT_TITLE — " + prefix);
            de.setAttribute("data-content-title-private", "CONTENT_TITLE — " + prefix + " (隐私)");
            if (win.gBrowser && win.gBrowser.updateTitlebar) win.gBrowser.updateTitlebar();
          } catch (e) {}
        }, { once: true });
      } catch (e) {}
    }, "domwindowopened");
  }
} catch (e) {}
`

const browserFirefoxAutoconfigPref = `// Aero：启用 autoconfig
pref("general.config.filename", "aero.cfg");
pref("general.config.obscure_value", 0);
pref("general.config.sandbox_enabled", false);
`

// browserWriteFirefoxBrand 写 profile 里的 userChrome/userContent；appDir 非空时（只限本程序下载的内核目录）再写 autoconfig。
func browserWriteFirefoxBrand(profileDir, appDir string, b BrowserBrand) error {
	cd := filepath.Join(profileDir, "chrome")
	if err := os.MkdirAll(cd, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(cd, "userChrome.css"), []byte(browserFirefoxUserChrome(b)), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(cd, "userContent.css"), []byte(browserFirefoxUserContent), 0o644); err != nil {
		return err
	}
	if appDir == "" {
		return nil
	}
	pd := filepath.Join(appDir, "defaults", "pref")
	if err := os.MkdirAll(pd, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(pd, "aero-autoconfig.js"), []byte(browserFirefoxAutoconfigPref), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(appDir, "aero.cfg"), []byte(browserFirefoxAutoconfig), 0o644)
}

// browserFirefoxBrandPrefs 是配合上面样式的偏好：启用 userChrome、内置暗色主题、不弹欢迎页、新标签页留空（快）。
const browserFirefoxBrandPrefs = `user_pref("toolkit.legacyUserProfileCustomizations.stylesheets", true);
user_pref("extensions.activeThemeID", "firefox-compact-dark@mozilla.org");
user_pref("browser.aboutwelcome.enabled", false);
user_pref("browser.newtabpage.enabled", false);
user_pref("browser.tabs.warnOnClose", false);
user_pref("browser.shell.didSkipDefaultBrowserCheckOnFirstRun", true);
user_pref("browser.rights.3.shown", true);
user_pref("trailhead.firstrun.didSeeAboutWelcome", true);
user_pref("browser.uitour.enabled", false);
`
