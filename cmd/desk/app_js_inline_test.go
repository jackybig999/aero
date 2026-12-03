// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// 环境名 / 内核字段不得再拼进 onclick 的 JS 字符串：名字含 \ 或 &#39;);…// 时按钮会失效，
// 甚至在绑定了 go* 接口的窗口里执行脚本。现在一律放进（已转义的）data-* 属性，点击时从 dataset 读取。
func TestAppJSNoInlineStringInterpolationInOnclick(t *testing.T) {
	b, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if strings.Contains(src, "escapeQuotes") {
		t.Error("app.js 不应再使用 escapeQuotes 拼 onclick 字符串")
	}
	if !strings.Contains(src, `data-pname="' + escapeHTML(name) + '"`) || !strings.Contains(src, "deleteProfile(' + id + ', this.dataset.pname)") {
		t.Error("删除环境按钮应通过 data-pname 传名字")
	}
	// onclick 里不得出现 \' 拼接（即把变量放进单引号字符串的写法）
	re := regexp.MustCompile(`onclick="[^"]*\\'' \+`)
	if m := re.FindString(src); m != "" {
		t.Errorf("onclick 仍在拼接 JS 字符串: %s", m)
	}
	if !strings.Contains(src, "已保存到本机") {
		t.Error("API 配置保存提示应为“已保存到本机”")
	}
	if strings.Contains(src, "已加密保存") {
		t.Error("API Key 并未加密存储，不得声称已加密保存")
	}
}
