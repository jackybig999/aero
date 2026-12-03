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

// 内核下拉框的类型、里程碑、版本号来自后端清单（部分源自外部 JSON），拼进 option 前必须转义；
// 同时界面不再有只存不生效的 WebRTC 开关（防泄漏始终开启）。
func TestAppJSKernelOptionEscapedAndNoWebRTCToggle(t *testing.T) {
	b, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, want := range []string{
		`'<option value="' + escapeHTML(k.type) + '"`,
		`data-milestone="' + escapeHTML(k.milestone || '') + '"`,
		`' (' + escapeHTML(k.version) + ')'`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("内核下拉框缺少转义: %s", want)
		}
	}
	if strings.Contains(src, "' (' + k.version + ')'") {
		t.Error("内核版本号仍未转义就拼进 option")
	}
	if strings.Contains(src, "webrtc_block") || strings.Contains(src, "modalProfWebRTCBlock") {
		t.Error("WebRTC 防泄漏始终开启，界面不应再提交 webrtc_block")
	}
}
