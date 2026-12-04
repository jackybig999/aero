// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"regexp"
	"strings"
	"testing"
)

// 桌面端用 SetHtml 加载页面，没有来源，外部样式表和脚本都解析不到：
// 装配后的页面不得再含 <link rel="stylesheet"> 与 <script src=>，共享基座必须在 style.css 之前。
func TestGetHTMLUIInlinesAllAssets(t *testing.T) {
	html := getHTMLUI()
	if m := regexp.MustCompile(`<link[^>]+rel="stylesheet"[^>]*>`).FindString(html); m != "" {
		t.Errorf("仍有外部样式表引用: %s", m)
	}
	if m := regexp.MustCompile(`<script[^>]+src=[^>]*>`).FindString(html); m != "" {
		t.Errorf("仍有外部脚本引用: %s", m)
	}
	base := strings.Index(html, ".aero-app { display: flex")
	own := strings.Index(html, "AERO OS 桌面端专属样式")
	if base < 0 || own < 0 {
		t.Fatalf("页面缺少样式内容：基座=%d 桌面端=%d", base, own)
	}
	if base > own {
		t.Error("共享基座必须在桌面端 style.css 之前")
	}
}
