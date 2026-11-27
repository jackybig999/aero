// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// 界面完整性守卫：index.html 曾被一次错误拼接弄坏（环境表格、视图切换按钮、状态条整段丢失，标签不闭合），
// 结果环境列表永远渲染不出来、弹窗按钮被裁掉，而 Go 测试全部通过。这里检查两件事：
//  1. index.html 的标签配对（不允许多余或缺失的闭合）；
//  2. app.js 里用 getElementById('…') 取的元素在 index.html 里都存在（动态创建或确属可选的除外）。

// optionalIDs 是 app.js 里有意引用、但不在静态 HTML 里的元素：登录/注册弹窗（当前界面没有账号体系）、侧栏折叠与用户名，
// 以及运行时动态创建的提示条。
var optionalIDs = map[string]bool{
	"aeroToastNotice": true, // 运行时创建
	"authLoginForm":   true, "authModalOverlay": true, "authRegisterForm": true,
	"loginFeedback": true, "loginPassword": true, "loginRememberMe": true, "loginUsername": true,
	"regAgreeTerms": true, "regConfirmPassword": true, "regEmail": true, "regFeedback": true,
	"regPassword": true, "regUsername": true, "regWelcomeTip": true,
	"tabBtnLogin": true, "tabBtnRegister": true,
	"sidebarToggleBtn": true, "sidebarUserName": true,
}

func TestIndexHTMLTagsAreBalanced(t *testing.T) {
	b, err := os.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	void := map[string]bool{"meta": true, "link": true, "input": true, "br": true, "img": true, "hr": true, "path": true, "source": true}
	z := html.NewTokenizer(strings.NewReader(string(b)))
	var stack []string
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		switch tt {
		case html.StartTagToken:
			name, _ := z.TagName()
			if !void[string(name)] {
				stack = append(stack, string(name))
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			n := string(name)
			if void[n] {
				continue
			}
			if len(stack) == 0 || stack[len(stack)-1] != n {
				top := ""
				if len(stack) > 0 {
					top = stack[len(stack)-1]
				}
				t.Fatalf("index.html 标签不配对：遇到 </%s>，当前打开的是 <%s>（栈深 %d）", n, top, len(stack))
			}
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) != 0 {
		t.Fatalf("index.html 有未闭合的标签: %v", stack)
	}
}

func TestAppJSElementsExistInIndexHTML(t *testing.T) {
	htmlB, err := os.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsB, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, m := range regexp.MustCompile(`id="([A-Za-z0-9_-]+)"`).FindAllStringSubmatch(string(htmlB), -1) {
		have[m[1]] = true
	}
	var missing []string
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`getElementById\('([A-Za-z0-9_-]+)'\)`).FindAllStringSubmatch(string(jsB), -1) {
		id := m[1]
		if seen[id] || have[id] || optionalIDs[id] {
			continue
		}
		seen[id] = true
		missing = append(missing, id)
	}
	if len(missing) > 0 {
		t.Fatalf("app.js 引用了 index.html 里不存在的元素（会在运行时抛 null 错误，导致列表不渲染等）: %v", missing)
	}
}

func TestStyleVariablesAreDefined(t *testing.T) {
	cssB, err := os.ReadFile("ui/style.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssB)
	var undefined []string
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`var\((--[a-z0-9-]+)`).FindAllStringSubmatch(css, -1) {
		v := m[1]
		if seen[v] {
			continue
		}
		seen[v] = true
		if !strings.Contains(css, v+":") {
			undefined = append(undefined, v)
		}
	}
	if len(undefined) > 0 {
		t.Fatalf("style.css 使用了未定义的 CSS 变量（表格内边距、强调色会失效）: %v", undefined)
	}
}

func TestModalBodyScrollsAndFooterStaysVisible(t *testing.T) {
	cssB, _ := os.ReadFile("ui/style.css")
	css := string(cssB)
	i := strings.Index(css, ".modal-body {")
	if i < 0 {
		t.Fatal("缺少 .modal-body 样式：弹窗内容区不滚动，底部按钮会被裁掉")
	}
	block := css[i : i+strings.Index(css[i:], "}")]
	for _, want := range []string{"overflow-y: auto", "min-height: 0", "flex: 1 1 auto"} {
		if !strings.Contains(block, want) {
			t.Errorf(".modal-body 缺少 %q", want)
		}
	}
}
