// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"io/fs"
	"regexp"
	"testing"
)

// 退路页（本机服务没就绪时用）没有来源，外部样式表和脚本解析不到：装配后不得再含外部引用。
func TestGetClientHTMLUIInlinesAllAssets(t *testing.T) {
	uiFS, err := fs.Sub(uiEmbed, "ui")
	if err != nil {
		t.Fatal(err)
	}
	html := getClientHTMLUI(uiFS)
	if m := regexp.MustCompile(`<link[^>]+rel="stylesheet"[^>]*>`).FindString(html); m != "" {
		t.Errorf("仍有外部样式表引用: %s", m)
	}
	if m := regexp.MustCompile(`<script[^>]+src=[^>]*>`).FindString(html); m != "" {
		t.Errorf("仍有外部脚本引用: %s", m)
	}
}
