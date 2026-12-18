// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// users.js 里 $('xxx') 引用的元素 id 必须在 console.html 里存在（手误的 id 只会在浏览器里静默失败）。
func TestConsoleUsersJSElementIDsExistInHTML(t *testing.T) {
	html := string(consoleHTML)
	ids := map[string]bool{}
	for _, m := range regexp.MustCompile(`\bid="([^"]+)"`).FindAllStringSubmatch(html, -1) {
		ids[m[1]] = true
	}
	// 抽屉里动态生成的元素（renderDrawer）不在静态 HTML 里：从 users.js 的模板里收集
	js := string(consoleUsersJS)
	for _, m := range regexp.MustCompile(`\bid="([^"]+)"`).FindAllStringSubmatch(js, -1) {
		ids[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`\$\('([A-Za-z0-9_-]+)'\)`).FindAllStringSubmatch(js, -1) {
		if !ids[m[1]] {
			t.Errorf("users.js uses element #%s which exists neither in console.html nor in its own templates", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`getElementById\('([A-Za-z0-9_-]+)'\)`).FindAllStringSubmatch(string(consoleJS), -1) {
		if !ids[m[1]] {
			t.Errorf("console.js uses element #%s which is not in console.html", m[1])
		}
	}
}

// 用户页只调 C13（/admin/v1/…），不再碰旧的 /console/api/users；403 业务错误（problem+json）不能把人踢回登录页。
func TestConsoleUsersPageUsesC13OnlyAndKeepsSessionOnBusiness403(t *testing.T) {
	js := string(consoleUsersJS)
	if strings.Contains(js, "/console/api/users") {
		t.Fatal("users.js must use /admin/v1/users, not the deprecated /console/api/users")
	}
	for _, p := range []string{"/admin/v1/users", "/admin/v1/user-defaults", "/admin/v1/users/batch", "rotate-link", "reset-traffic", "/kick", "If-Match"} {
		if !strings.Contains(js, p) {
			t.Errorf("users.js lacks %s", p)
		}
	}
	main := string(consoleJS)
	if !strings.Contains(main, "application/problem+json") || !strings.Contains(main, "res.status === 403 && !isProblem") {
		t.Fatal("console.js must not log out on business 403 (problem+json)")
	}
	// 换订阅码的确认文案必须写明“所有设备需重新取订阅”（ADR-0031 3b-2 ⑥）
	if !strings.Contains(js, "所有设备都需要重新获取订阅") {
		t.Fatal("rotate-link confirmation must say all devices need to re-fetch the subscription")
	}
	// 中台推送来的用户：界面按 center_managed 锁定中台拥有的字段并禁用换订阅码
	if !strings.Contains(js, "center_managed") || !strings.Contains(js, "请在中台操作") {
		t.Fatal("users.js must handle center_managed users")
	}
}

func nodeBin(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping JS checks")
	}
	return p
}

// 三个脚本语法正确（浏览器里语法错误只会整页静默失效）。
func TestConsoleScriptsParse(t *testing.T) {
	node := nodeBin(t)
	for _, f := range []string{"console.js", "qr.js", "users.js"} {
		if out, err := exec.Command(node, "--check", filepath.Join("web", f)).CombinedOutput(); err != nil {
			t.Errorf("node --check %s: %v\n%s", f, err, out)
		}
	}
}

// 二维码编码器：用客户端自带的 jsQR 解码，各种长度（版本 1–10、多字节字符）都要还原原文。
func TestConsoleQRRoundTrip(t *testing.T) {
	node := nodeBin(t)
	jsqr, err := filepath.Abs(filepath.Join("..", "..", "cmd", "client", "ui", "jsqr.js"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(jsqr); err != nil {
		t.Skip("jsqr.js not found")
	}
	qr, _ := filepath.Abs(filepath.Join("web", "qr.js"))
	script := `
const fs = require('fs'), vm = require('vm');
const ctx = { window: {}, TextEncoder, console };
ctx.self = ctx; vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8'), ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
const jsQR = ctx.jsQR || ctx.window.jsQR || ctx.self.jsQR;
const texts = [];
for (let n = 1; n <= 213; n += 4) texts.push(('https://node.example.com/sub/user' + 'abcdefghij0123456789').repeat(12).slice(0, n));
texts.push('https://例子.测试/订阅/用户一');
let bad = 0;
for (const text of texts) {
  const q = ctx.window.AeroQR.encode(text);
  if (!q) { console.log('NULL for len', text.length); bad++; continue; }
  const scale = 5, quiet = 4, dim = (q.size + quiet * 2) * scale;
  const data = new Uint8ClampedArray(dim * dim * 4).fill(255);
  for (let r = 0; r < q.size; r++) for (let c = 0; c < q.size; c++) if (q.modules[r][c])
    for (let y = 0; y < scale; y++) for (let x = 0; x < scale; x++) { const i = (((r + quiet) * scale + y) * dim + (c + quiet) * scale + x) * 4; data[i] = data[i+1] = data[i+2] = 0; }
  const res = jsQR(data, dim, dim);
  if (!res || res.data !== text) { console.log('MISMATCH len', text.length, 'version', (q.size - 17) / 4); bad++; }
}
if (ctx.window.AeroQR.encode('x'.repeat(214)) !== null) { console.log('over-capacity must return null'); bad++; }
const svg = ctx.window.AeroQR.svg('https://a.example/s'); if (!svg.startsWith('<svg') || svg.includes('<script')) { console.log('bad svg'); bad++; }
if (ctx.window.AeroQR.svg('x'.repeat(300)) !== '') { console.log('too long must give empty svg'); bad++; }
process.exit(bad ? 1 : 0);
`
	if out, err := exec.Command(node, "-e", script, qr, jsqr).CombinedOutput(); err != nil {
		t.Fatalf("QR round trip failed: %v\n%s", err, out)
	}
}

// 编辑抽屉的 PATCH 构造（纯函数 buildPatch）：只提交改过的字段；流量上限 0/舍入成 0 不能悄悄变成“不限量”；
// center_managed 不发中台拥有的字段；设备数等边界。用最小的假 DOM 加载 users.js。
func TestConsoleUsersBuildPatch(t *testing.T) {
	node := nodeBin(t)
	usersJS, _ := filepath.Abs(filepath.Join("web", "users.js"))
	script := `
const fs = require('fs'), vm = require('vm');
const stub = () => new Proxy(function () {}, {
  get: (t, k) => (k === 'classList' ? { add() {}, remove() {}, toggle() {}, contains() { return false; } }
    : k === 'style' || k === 'dataset' ? {} : (k === 'value' || k === 'textContent' || k === 'innerHTML') ? '' : k === Symbol.toPrimitive ? () => '' : stub()),
  apply: () => stub(), set: () => true,
});
const window = { AeroConsole: { fetch: () => Promise.reject(new Error('offline')), showToast() {}, copyText() {}, escapeHtml: (s) => String(s), currentPage: () => 'overview' } };
const document = { getElementById: () => stub(), querySelectorAll: () => [], addEventListener() {}, contains: () => true, hidden: false, activeElement: null };
const ctx = { window, document, setInterval() { return 0; }, clearInterval() {}, setTimeout, clearTimeout, console, URLSearchParams, Date, Math, Number, String, Array, Object, JSON, Set, Error, Promise, isFinite };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8'), ctx);
const { buildPatch } = window.AeroUsersLogic;
const GB = 1024 ** 3;
const base = { username: 'a1', enabled: true, expire_at: 0, traffic_limit_bytes: 0, max_devices: 3, classes: [], tier: '', center_managed: false };
const form = (o = {}) => ({ name: 'a1', noExpire: true, expire: '', limit: '', enabled: true, devices: '3', classes: [], tier: '', ...o });
let bad = 0;
const eq = (name, got, want) => { const g = JSON.stringify(got), w = JSON.stringify(want); if (g !== w) { console.log('FAIL', name, 'got', g, 'want', w); bad++; } };
const throws = (name, fn) => { try { fn(); console.log('FAIL (no throw)', name); bad++; } catch (e) { /* ok */ } };
eq('unchanged', buildPatch(base, form()), {});
eq('limit 1.5GB', buildPatch(base, form({ limit: '1.5' })), { traffic_limit_bytes: 1.5 * GB });
throws('limit 0 must not mean unlimited', () => buildPatch(base, form({ limit: '0' })));
throws('limit negative', () => buildPatch(base, form({ limit: '-1' })));
throws('limit NaN', () => buildPatch(base, form({ limit: 'abc' })));
eq('tiny limit never rounds to 0', buildPatch(base, form({ limit: '0.0000000001' })), { traffic_limit_bytes: 1 });
const limited = { ...base, traffic_limit_bytes: 2 * GB };
eq('clear limit = unlimited', buildPatch(limited, form({ limit: '' })), { traffic_limit_bytes: 0 });
eq('limit unchanged', buildPatch(limited, form({ limit: '2' })), {});
const dated = { ...base, expire_at: Math.floor(new Date(2027, 0, 5, 10, 0, 0).getTime() / 1000) };
eq('date unchanged keeps the original timestamp', buildPatch(dated, form({ noExpire: false, expire: '2027-01-05' })), {});
eq('to unlimited', buildPatch(dated, form({ noExpire: true })), { expire_at: 0 });
eq('new date = end of that local day', buildPatch(base, form({ noExpire: false, expire: '2027-02-03' })), { expire_at: Math.floor(new Date(2027, 1, 3, 23, 59, 59).getTime() / 1000) });
throws('date required when not unlimited', () => buildPatch(base, form({ noExpire: false, expire: '' })));
eq('rename', buildPatch(base, form({ name: ' b2 ' })), { username: 'b2' });
eq('enabled', buildPatch(base, form({ enabled: false })), { enabled: false });
eq('devices', buildPatch(base, form({ devices: '5' })), { max_devices: 5 });
for (const d of ['0', '65', '2.5', 'x']) throws('devices ' + d, () => buildPatch(base, form({ devices: d })));
eq('classes order-insensitive', buildPatch({ ...base, classes: ['ai', 'default'] }, form({ classes: ['default', 'ai'] })), {});
eq('classes change', buildPatch(base, form({ classes: ['ai'] })), { classes: ['ai'] });
eq('clear classes sends []', buildPatch({ ...base, classes: ['ai'] }, form({ classes: [] })), { classes: [] });
eq('tier', buildPatch(base, form({ tier: 'admin' })), { tier: 'admin' });
// center_managed：中台拥有的字段（用户名/到期/流量上限）一律不发，哪怕表单里不同；节点拥有的照常
const cm = { ...base, center_managed: true, expire_at: dated.expire_at, traffic_limit_bytes: 2 * GB };
eq('center_managed ignores center-owned fields', buildPatch(cm, form({ name: 'zzz', noExpire: true, limit: '9', enabled: false, devices: '4' })), { enabled: false, max_devices: 4 });
process.exit(bad ? 1 : 0);
`
	if out, err := exec.Command(node, "-e", script, usersJS).CombinedOutput(); err != nil {
		t.Fatalf("buildPatch checks failed: %v\n%s", err, out)
	}
}
