// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/aero-protocol/aero/internal/client"
)

// 改变状态的接口只接受 POST：GET/HEAD/PUT 返回 405 且不执行处理器。
func TestPostOnly(t *testing.T) {
	called := 0
	h := postOnly(func(w http.ResponseWriter, r *http.Request) { called++; w.WriteHeader(http.StatusOK) })
	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete} {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(m, "/api/v1/connect", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: code %d, want 405", m, rec.Code)
		}
		if rec.Header().Get("Allow") != http.MethodPost {
			t.Errorf("%s: Allow = %q", m, rec.Header().Get("Allow"))
		}
	}
	if called != 0 {
		t.Fatalf("handler ran %d times for non-POST requests", called)
	}
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodPost, "/api/v1/connect", nil))
	if rec.Code != http.StatusOK || called != 1 {
		t.Fatalf("POST: code %d, called %d", rec.Code, called)
	}
}

// 四个会改变状态的接口必须经 postOnly 注册，且界面（app.js）本来就用 POST 调用它们。
func TestStateChangingRoutesArePostOnly(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	js, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"/api/v1/connect", "/api/v1/cancel", "/api/v1/disconnect", "/api/v1/nodes/probe"} {
		if !strings.Contains(string(src), `mux.HandleFunc("`+route+`", postOnly(`) {
			t.Errorf("%s is not registered through postOnly", route)
		}
		if regexp.MustCompile(`api\('GET',\s*'` + regexp.QuoteMeta(route) + `'`).Match(js) {
			t.Errorf("app.js calls %s with GET", route)
		}
		if !strings.Contains(string(js), "api('POST', '"+route+"'") {
			t.Errorf("app.js has no POST call for %s", route)
		}
	}
	if !strings.Contains(string(src), "ReadHeaderTimeout") || !strings.Contains(string(src), "http.MaxBytesHandler(mux") {
		t.Error("apiServer lacks ReadHeaderTimeout or the request body limit")
	}
}

// 中台登录：只接受 https:// 地址；写入 localStorage 的用户对象不含会话 token / sub_token；不再回落 /sub/superadmin；
// 恢复时旧版记录被重写为净化后的字段，解析失败或不可用的记录被删除。
// 与 TestUIPollHelpers 一样，用 node 执行 app.js 里 testable 区块的真实代码；没有 node 时只做源码检查。
func TestUILoginHelpers(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("ui", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	if strings.Contains(s, "superadmin") {
		t.Error("app.js still falls back to /sub/superadmin")
	}
	if !strings.Contains(s, "if (!isHttpsServer(server))") {
		t.Error("doClientLogin does not require https")
	}
	// 启动时恢复登录不得导入旧链接（会盖掉用户后来导入的新链接）
	if !strings.Contains(s, "renderLoggedInUser(saved.server, saved.user)\n") || !strings.Contains(s, "if (fresh && sel.options.length > 0)") {
		t.Error("restoring the saved login must not import its subscription link")
	}
	if !strings.Contains(s, "migrateSavedLogin(localStorage)") {
		t.Error("restoring the saved login does not rewrite it through migrateSavedLogin")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available")
	}
	i, j := strings.Index(s, "// <testable:begin>"), strings.Index(s, "// <testable:end>")
	if i < 0 || j < i {
		t.Fatal("app.js 里找不到 <testable:begin>/<testable:end> 区块")
	}
	script := s[i:j] + `
const assert = require('assert')
assert.ok(isHttpsServer('https://portal.example.com'))
for (const bad of ['http://portal.example.com', 'portal.example.com', 'ftp://x', '', 'https://', null]) assert.ok(!isHttpsServer(bad), String(bad))
const u = sanitizeLoginUser({ username: 'a', token: 'SESSION', sub_token: 'SUBTOK', is_staff: 1, plan_name: 'p', access: 'x',
  sub_url: 'https://n1.example.com/sub/a1' })
const text = JSON.stringify(u)
assert.ok(!/SESSION|SUBTOK|access/.test(text), text)
assert.strictEqual(u.sub_url, 'https://n1.example.com/sub/a1')
assert.strictEqual(u.username, 'a')
assert.strictEqual(sanitizeLoginUser(null).sub_url, '')
assert.strictEqual(sanitizeLoginUser({ sub_url: 'http://n1.example.com/sub/a1' }).sub_url, '')
// 旧版存下的整个登录响应：恢复时就地重写为净化后的字段，token 等不再留在 localStorage
const mem = () => { const m = {}; return { getItem: (k) => (k in m ? m[k] : null), setItem: (k, v) => { m[k] = String(v) }, removeItem: (k) => { delete m[k] } } }
const st = mem()
st.setItem('aero_client_user', JSON.stringify({ server: 'https://portal.example.com', username: 'a', token: 'TOPTOK',
  user: { username: 'a', token: 'SESSION', sub_token: 'SUBTOK', sub_url: 'https://n1.example.com/sub/a1', subscriptions: [{ sub_token: 'T1' }] } }))
const restored = migrateSavedLogin(st)
assert.strictEqual(restored.server, 'https://portal.example.com')
assert.strictEqual(restored.user.sub_url, 'https://n1.example.com/sub/a1')
const kept = st.getItem('aero_client_user')
assert.ok(kept && !/TOPTOK|SESSION|SUBTOK|T1/.test(kept), String(kept))
assert.strictEqual(JSON.parse(kept).username, 'a')
// 解析失败或不可用（非 https、缺用户）的记录直接删除
for (const bad of ['{not json', 'null', '"str"', JSON.stringify({ server: 'http://portal.example.com', user: { username: 'a', token: 'X' } }), JSON.stringify({ server: 'https://p.example.com' })]) {
  const b = mem(); b.setItem('aero_client_user', bad)
  assert.strictEqual(migrateSavedLogin(b), null, bad)
  assert.strictEqual(b.getItem('aero_client_user'), null, bad)
}
assert.strictEqual(migrateSavedLogin(mem()), null)
console.log('ui login helpers ok')
`
	tmp := filepath.Join(t.TempDir(), "login_test.js")
	if err := os.WriteFile(tmp, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, node, tmp).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "ui login helpers ok") {
		t.Fatalf("node 测试失败: %v\n%s", err, out)
	}
}

// 模式切换失败的回滚：被顶替（熔断）时只恢复模式，不重新启动；其他失败照旧回滚并重启；中止/取消/关闭不回滚。
type fakeSwitcher struct {
	mode            string
	starts, startWs int
}

func (f *fakeSwitcher) SetMode(m string)         { f.mode = m }
func (f *fakeSwitcher) RequestStart() uint64     { f.starts++; return 1 }
func (f *fakeSwitcher) StartWith(t uint64) error { f.startWs++; return nil }

func TestRollbackFailedModeSwitch(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantMode   string
		wantStarts int
	}{
		{"成功", nil, "", 0},
		{"被顶替不重拨", fmt.Errorf("dial: %w", client.ErrDeviceKicked), "sysproxy", 0},
		{"其他失败回滚并重启", errors.New("boom"), "sysproxy", 1},
		{"被中止不回滚", client.ErrStartAborted, "", 0},
		{"被取消不回滚", context.Canceled, "", 0},
		{"引擎已关闭不回滚", client.ErrEngineClosed, "", 0},
	}
	for _, c := range cases {
		f := &fakeSwitcher{}
		rollbackFailedModeSwitch(f, "sysproxy", c.err)
		if f.mode != c.wantMode || f.starts != c.wantStarts || f.startWs != c.wantStarts {
			t.Errorf("%s: mode=%q starts=%d/%d，期望 mode=%q starts=%d", c.name, f.mode, f.starts, f.startWs, c.wantMode, c.wantStarts)
		}
	}
}

// TestWithoutURLs：导入失败的错误文本回给界面前不带订阅地址。
func TestWithoutURLs(t *testing.T) {
	got := withoutURLs(`Get "https://n1.example.com:2083/sub/alice123456": dial tcp: timeout`)
	if want := `Get "<订阅地址>": dial tcp: timeout`; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
