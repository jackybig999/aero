// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"net/http"
	"net/http/httptest"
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
	for name, js := range map[string]string{"users.js": string(consoleUsersJS), "overview.js": string(consoleOverviewJS), "pages.js": string(consolePagesJS)} {
		for _, m := range regexp.MustCompile(`\bid="([^"]+)"`).FindAllStringSubmatch(js, -1) {
			ids[m[1]] = true
		}
		for _, m := range regexp.MustCompile(`\$\('([A-Za-z0-9_-]+)'\)`).FindAllStringSubmatch(js, -1) {
			if !ids[m[1]] {
				t.Errorf("%s uses element #%s which exists neither in console.html nor in its own templates", name, m[1])
			}
		}
	}
	for _, m := range regexp.MustCompile(`getElementById\('([A-Za-z0-9_-]+)'\)`).FindAllStringSubmatch(string(consoleJS), -1) {
		if !ids[m[1]] {
			t.Errorf("console.js uses element #%s which is not in console.html", m[1])
		}
	}
}

// 用户页只调 C13（/admin/v1/…），不再碰旧的 /console/api/users；403 业务错误（problem+json）不能把人踢回登录页。
func TestConsoleFrontendUsesC13ExceptAccount(t *testing.T) {
	for name, js := range map[string]string{"console.js": string(consoleJS), "users.js": string(consoleUsersJS), "overview.js": string(consoleOverviewJS), "pages.js": string(consolePagesJS)} {
		for _, m := range regexp.MustCompile(`/console/api/[a-z/]+`).FindAllString(js, -1) {
			if m != "/console/api/account" && m != "/console/api/account/password" && m != "/console/api/account/username" {
				t.Errorf("%s calls legacy %s; the console front-end must use /admin/v1/* (only the console's own account endpoints are C14)", name, m)
			}
		}
	}
}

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
	for _, f := range []string{"console.js", "qr.js", "users.js", "logic.js", "overview.js", "pages.js"} {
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

// logic.js 的纯逻辑：总览“需要注意”的判定、新用户缺省值表单校验（0/舍入成 0 字节不能变成“不限量”）、游戏名单统计。
func TestConsoleLogicJS(t *testing.T) {
	node := nodeBin(t)
	logic, _ := filepath.Abs(filepath.Join("web", "logic.js"))
	script := `
const fs = require('fs'), vm = require('vm');
const window = {};
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), { window, TextEncoder, Math, Number, String, Array, Object, JSON, Error });
const L = window.AeroLogic, GB = 1024 ** 3;
let bad = 0;
const eq = (n, g, w) => { if (JSON.stringify(g) !== JSON.stringify(w)) { console.log('FAIL', n, JSON.stringify(g), 'want', JSON.stringify(w)); bad++; } };
const throws = (n, fn) => { try { fn(); console.log('FAIL (no throw)', n); bad++; } catch (e) { /* ok */ } };
const now = 1_800_000_000;
const okStatus = { ready: true, cert: { not_after: now + 60 * 86400, days_left: 60 }, warp: { enabled: false, all: false, available: true }, host: { disk_total: 100, disk_used: 10, mem_total: 100, mem_used: 10 }, feed_enabled: false };
const texts = (a) => a.map((x) => x.level + ':' + x.goto);
eq('healthy', L.collectAlerts({ status: okStatus, geodata: { last_updated: now - 3600 }, purity: { checked_at: now, results: { score: 95 } }, usersSummary: { expiring_soon: 0, exhausted: 0 }, now }), []);
eq('nothing loaded yet = no alerts', L.collectAlerts({ now }), []);
eq('not ready', texts(L.collectAlerts({ status: { ...okStatus, ready: false }, now })), ['bad:undefined']);
eq('cert 2 days', texts(L.collectAlerts({ status: { ...okStatus, cert: { not_after: now + 86400, days_left: 2 } }, now })), ['bad:settings']);
eq('cert expired', L.collectAlerts({ status: { ...okStatus, cert: { not_after: now - 86400, days_left: -1 } }, now })[0].text.includes('已过期'), true);
eq('cert 10 days', texts(L.collectAlerts({ status: { ...okStatus, cert: { not_after: now + 10 * 86400, days_left: 10 } }, now })), ['warn:settings']);
eq('no cert', texts(L.collectAlerts({ status: { ...okStatus, cert: { not_after: 0, days_left: 0 } }, now })), ['bad:settings']);
eq('warp on but unavailable', texts(L.collectAlerts({ status: { ...okStatus, warp: { enabled: true, all: false, available: false } }, now })), ['bad:egress']);
eq('egress degraded', texts(L.collectAlerts({ status: { ...okStatus, egress: { final: 'warp', healthy: false, degraded_since: now - 120, last_error: 'upstream connect failed' } }, now })), ['bad:egress']);
eq('egress degraded text mentions duration and VPS IP', L.collectAlerts({ status: { ...okStatus, egress: { final: 'warp', healthy: false, degraded_since: now - 120, last_error: 'x' } }, now })[0].text.includes('VPS 自己的 IP'), true);
eq('egress healthy: no alert', L.collectAlerts({ status: { ...okStatus, egress: { final: 'warp', healthy: true, degraded_since: 0, last_error: '' } }, now }), []);
eq('egress config error', texts(L.collectAlerts({ status: { ...okStatus, egress: { final: 'direct', healthy: true, config_error: 'bad json' } }, now })), ['warn:egress']);
eq('egress present: legacy warp field ignored', L.collectAlerts({ status: { ...okStatus, egress: { final: 'direct', healthy: true }, warp: { enabled: true, all: true, available: false } }, now }), []);
eq('disk 95%', texts(L.collectAlerts({ status: { ...okStatus, host: { disk_total: 100, disk_used: 95, mem_total: 100, mem_used: 10 } }, now })), ['bad:undefined']);
eq('feed stalled', texts(L.collectAlerts({ status: { ...okStatus, feed_enabled: true, feed_last_ok: now - 3600 }, now })), ['warn:undefined']);
eq('feed never ok right after start: no alarm yet', L.collectAlerts({ status: { ...okStatus, feed_enabled: true, feed_last_ok: 0, uptime_sec: 30 }, now }), []);
eq('feed never ok for minutes: wrong feed_key/url', texts(L.collectAlerts({ status: { ...okStatus, feed_enabled: true, feed_last_ok: 0, uptime_sec: 600 }, now })), ['warn:settings']);
eq('geodata never synced', texts(L.collectAlerts({ geodata: { last_updated: 0 }, now })), ['warn:rules']);
eq('geodata 10 days old', texts(L.collectAlerts({ geodata: { last_updated: now - 10 * 86400 }, now })), ['warn:rules']);
eq('low purity', texts(L.collectAlerts({ purity: { checked_at: now, results: { score: 40 } }, now })), ['warn:egress']);
eq('purity probe error is not scored', L.collectAlerts({ purity: { checked_at: now, results: { score: 0, probe_error: 'x' } }, now }), []);
eq('users soon + exhausted, sorted by severity', texts(L.collectAlerts({ usersSummary: { expiring_soon: 2, exhausted: 3 }, now })), ['warn:users', 'info:users']);
eq('severity order within status (cert warn is generated before warp bad)', L.collectAlerts({ status: { ...okStatus, cert: { not_after: now + 10 * 86400, days_left: 10 }, warp: { enabled: true, all: false, available: false } }, now }).map((a) => a.level), ['bad', 'warn']);
eq('severity order', L.collectAlerts({ status: { ...okStatus, ready: false }, usersSummary: { expiring_soon: 1, exhausted: 0 }, geodata: { last_updated: 0 }, now }).map((a) => a.level), ['bad', 'warn', 'warn']);

const form = (o = {}) => ({ expireDays: '0', limit: '', devices: '3', soonDays: '7', percent: '80', ...o });
eq('defaults ok', L.parseDefaultsForm(form()), { expire_days: 0, traffic_limit_bytes: 0, max_devices: 3, expiring_days: 7, exhausting_percent: 80 });
eq('defaults limit 1.5', L.parseDefaultsForm(form({ limit: '1.5' })).traffic_limit_bytes, 1.5 * GB);
eq('tiny limit never 0', L.parseDefaultsForm(form({ limit: '0.0000000001' })).traffic_limit_bytes, 1);
throws('limit 0', () => L.parseDefaultsForm(form({ limit: '0' })));
throws('limit negative', () => L.parseDefaultsForm(form({ limit: '-2' })));
throws('limit absurd (1e300 -> Infinity bytes)', () => L.parseDefaultsForm(form({ limit: '1e300' })));
throws('limit above 1 PB', () => L.parseDefaultsForm(form({ limit: '1000001' })));
eq('limit at the cap', L.parseDefaultsForm(form({ limit: '1000000' })).traffic_limit_bytes, 1000000 * GB);
for (const [k, v] of [['expireDays', '1e3'], ['expireDays', '0x10'], ['expireDays', '3651'], ['expireDays', '-1'], ['expireDays', '1.5'], ['expireDays', ''], ['devices', '0'], ['devices', '65'], ['soonDays', '0'], ['soonDays', '366'], ['percent', '49'], ['percent', '100'], ['percent', 'x']]) {
  throws(k + '=' + v, () => L.parseDefaultsForm(form({ [k]: v })));
}
eq('defaults round trip', L.defaultsToForm({ expire_days: 30, traffic_limit_bytes: 2 * GB, max_devices: 5, expiring_days: 7, exhausting_percent: 80 }), { expireDays: '30', limit: '2', devices: '5', soonDays: '7', percent: '80' });
eq('unlimited -> empty', L.defaultsToForm({ expire_days: 0, traffic_limit_bytes: 0, max_devices: 3, expiring_days: 7, exhausting_percent: 80 }).limit, '');

eq('game stats (trailing newline is not an extra line)', L.gameTextStats('# c\nudp 1\n\ntcp 2\n'), { bytes: 17, lines: 4, candidates: 2, overLimit: false, maxBytes: 262144 });
eq('game empty', L.gameTextStats('').lines, 0);
eq('game CRLF', L.gameTextStats('udp 1\r\n# c\r\ntcp 2'), { bytes: 17, lines: 3, candidates: 2, overLimit: false, maxBytes: 262144 });
eq('game no trailing newline', L.gameTextStats('udp 1').lines, 1);
eq('game utf8 bytes', L.gameTextStats('# 中文').bytes, 8);
eq('game over limit', L.gameTextStats('x'.repeat(262145)).overLimit, true);
eq('fmt', [L.fmtBytes(0), L.fmtBytes(1536), L.fmtRate(2 * 1048576), L.fmtDuration(90061)], ['0 B', '1.50 KB', '2.00 MB/s', '1 天 1 小时']);
process.exit(bad ? 1 : 0);
`
	if out, err := exec.Command(node, "-e", script, logic).CombinedOutput(); err != nil {
		t.Fatalf("logic.js checks failed: %v\n%s", err, out)
	}
}

// 外壳只在隐藏路径下服务白名单里的脚本，且只接受 GET；新脚本都能取到。
func TestConsoleShellServesAllScriptsGETOnly(t *testing.T) {
	srv, _ := setupTestConsole(t, testConsoleKey)
	defer srv.Close()
	shell := ConsoleShellPath(testConsoleKey)
	for _, f := range []string{"console.js", "logic.js", "qr.js", "users.js", "overview.js", "pages.js"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, legacyReq(http.MethodGet, shell+f, "", "198.51.100.30:1"))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "javascript") || rec.Body.Len() < 200 || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %q len=%d", f, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
		}
		for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, legacyReq(m, shell+f, "", "198.51.100.31:1"))
			if strings.Contains(rec.Header().Get("Content-Type"), "javascript") {
				t.Errorf("%s %s leaked the script", m, f)
			}
		}
	}
	for _, f := range []string{"nope.js", "../console.js", "pages.js.map", "users.JS"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, legacyReq(http.MethodGet, shell+f, "", "198.51.100.32:1"))
		if strings.Contains(rec.Header().Get("Content-Type"), "javascript") {
			t.Errorf("%s must not be served as a script", f)
		}
	}
	// 外壳 HTML 引用的脚本都在白名单里
	for _, m := range regexp.MustCompile(`<script src="([^"]+)"`).FindAllStringSubmatch(string(consoleHTML), -1) {
		if _, ok := consoleScripts[m[1]]; !ok {
			t.Errorf("console.html references %s which is not served", m[1])
		}
	}
}

// pages.js 的行为（最小假 DOM + 脚本化的 fetch）：切回游戏名单页不丢未保存的修改、保存期间的输入不被当成已保存、
// 改密码 403/401/成功/不一致/字节数、体检不并发、恢复内置后重读失败不留旧内容、关闭页面时有未保存修改会提醒。
// jsFakeDOM 是 node 测试用的最小假 DOM 与脚本化 fetch（逐个 id 返回可记录的元素）；调用方在其后加载要测的脚本。
const jsFakeDOM = `
const fs = require('fs'), vm = require('vm');
let bad = 0;
const ok = (n, c, extra) => { if (!c) { console.log('FAIL', n, extra === undefined ? '' : JSON.stringify(extra)); bad++; } };
const tick = () => new Promise((r) => setTimeout(r, 5));

const els = {};
const stub = () => new Proxy({}, { get: (t, k) => (k === 'className' || k === 'textContent' ? '' : k === 'classList' ? { add() {}, remove() {}, toggle() {}, contains() { return false; } } : () => stub()), set: () => true });
function makeEl(id) {
  const e = { id, value: '', textContent: '', innerHTML: '', placeholder: '', readOnly: false, disabled: false, dataset: {}, style: {}, className: '', _h: {},
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    addEventListener(t, f) { (this._h[t] = this._h[t] || []).push(f); },
    fire(t, ev = {}) { return Promise.all((this._h[t] || []).map((f) => f({ preventDefault() {}, target: this, ...ev }))); },
    querySelector: () => stub(), querySelectorAll: () => [], focus() {}, reset() {}, click() { return this.fire('click'); } };
  return e;
}
const docH = {}, winH = {};
const document = {
  activeElement: null,
  getElementById: (id) => (els[id] = els[id] || makeEl(id)),
  addEventListener: (t, f) => (docH[t] = docH[t] || []).push(f),
  dispatchEvent: (ev) => Promise.all((docH[ev.type] || []).map((f) => f(ev))),
};
class CustomEvent { constructor(type, init) { this.type = type; this.detail = init && init.detail; } }

let route = () => ({ status: 200, json: {} });
const calls = [];
const resp = (r) => ({ ok: r.status >= 200 && r.status < 300, status: r.status, headers: { get: (k) => (k.toLowerCase() === 'content-type' ? (r.ct || 'application/json') : (r.headers || {})[k] || null) }, json: async () => r.json, text: async () => JSON.stringify(r.json) });
const events = { logout: 0, tokens: [], toasts: [] };
const C = {
  fetch: async (url, opts = {}) => { calls.push([opts.method || 'GET', url]); return resp(await route(url, opts)); },
  showToast: (m) => events.toasts.push(m), copyText() {}, escapeHtml: (s) => String(s), currentPage: () => 'overview',
  sessionExpiry: () => 0, setSessionToken: (t) => events.tokens.push(t), logout: () => events.logout++, getToken: () => 'tok',
};
const win = { AeroConsole: C, addEventListener: (t, f) => (winH[t] = winH[t] || []).push(f), fetch: async (url, opts = {}) => { calls.push(['RAW ' + (opts.method || 'GET'), url]); return resp(await route(url, opts)); } };
const ctx = { window: win, document, CustomEvent, TextEncoder, Math, Number, String, Array, Object, JSON, Error, Promise, Date, setTimeout, clearTimeout, setInterval() { return 0; }, clearInterval() {}, console };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8'), ctx); // logic.js
win.AeroLogic = win.AeroLogic || ctx.window.AeroLogic;
const $ = (id) => document.getElementById(id);
`

func TestConsolePagesBehavior(t *testing.T) {
	node := nodeBin(t)
	logic, _ := filepath.Abs(filepath.Join("web", "logic.js"))
	pages, _ := filepath.Abs(filepath.Join("web", "pages.js"))
	script := `` + jsFakeDOM + `
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx); // pages.js
const P = win.AeroPages;
const go = (page) => document.dispatchEvent(new CustomEvent('aero:page', { detail: page }));
(async () => {
  // ── A. 游戏名单：进入页面载入；有未保存修改时再次进入不覆盖
  let serverText = 'udp 27015\n';
  route = (url, o) => {
    if (url.startsWith('/admin/v1/gamedata') && (o.method || 'GET') === 'GET') return { status: 200, json: { source: 'builtin', rules: 1, ignored_lines: 0, bytes: serverText.length, etag: 'e', updated_at: 0, text: serverText } };
    if (url === '/admin/v1/geodata') return { status: 200, json: { rules_count: 1, last_updated: 1, etag: 'x' } };
    return { status: 200, json: {} };
  };
  await go('rules'); await tick();
  ok('A1 loaded text', $('gameText').value === 'udp 27015\n', $('gameText').value);
  $('gameText').value = 'my edit\nudp 1\n';
  await $('gameText').fire('input');
  ok('A2 dirty', P.rules.isDirty() === true);
  serverText = 'udp 999\n';
  await go('rules'); await tick();
  ok('A3 re-entering the page keeps unsaved edits', $('gameText').value === 'my edit\nudp 1\n', $('gameText').value);
  let prevented = 0;
  for (const f of winH.beforeunload || []) f({ preventDefault() { prevented++; }, returnValue: undefined });
  ok('A4 beforeunload warns when dirty', prevented === 1, prevented);
  P.rules.gameOriginal = $('gameText').value; // 变成干净
  prevented = 0;
  for (const f of winH.beforeunload || []) f({ preventDefault() { prevented++; } });
  ok('A5 beforeunload quiet when clean', prevented === 0, prevented);
  await go('rules'); await tick();
  ok('A6 clean re-entry refreshes from the server', $('gameText').value === 'udp 999\n', $('gameText').value);

  // ── B. 保存期间的输入不被当成已保存；保存期间只读
  let release;
  const gate = new Promise((r) => (release = r));
  route = async (url, o) => {
    if (url === '/admin/v1/gamedata' && o.method === 'PUT') { await gate; return { status: 200, json: { source: 'override', rules: 1, ignored_lines: 0, bytes: o.body.length, etag: 'n', updated_at: 5 } }; }
    return { status: 200, json: {} };
  };
  $('gameText').value = 'udp 5\n';
  const saving = P.rules.saveGame();
  await tick();
  ok('B1 read-only while saving', $('gameText').readOnly === true);
  $('gameText').value = 'udp 5\ntyped during save\n';
  release();
  await saving;
  ok('B2 editor unlocked after save', $('gameText').readOnly === false);
  ok('B3 text typed during the request is still dirty', P.rules.isDirty() === true && P.rules.gameOriginal === 'udp 5\n', P.rules.gameOriginal);

  // ── C. 恢复内置后重读失败：不留旧内容冒充当前生效
  $('gameText').value = 'custom\n'; P.rules.gameOriginal = 'custom\n';
  route = (url, o) => {
    if (url === '/admin/v1/gamedata' && o.method === 'DELETE') return { status: 200, json: { source: 'builtin', rules: 3, ignored_lines: 0, bytes: 5, etag: 'b', updated_at: 0 } };
    if (url.startsWith('/admin/v1/gamedata')) return { status: 500, json: { code: 'EDGE_INTERNAL', title: 'boom' } };
    return { status: 200, json: {} };
  };
  const resetting = P.rules.resetGame();
  await tick();
  ok('C1 confirm dialog opened', typeof $('cfOk').onclick === 'function');
  $('cfOk').onclick();
  await resetting; await tick();
  ok('C2 stale custom text is gone after a failed re-read', $('gameText').value === '' && P.rules.gameOriginal === '', $('gameText').value);

  // ── D. 改密码
  $('pwdForm').reset = () => ['oldPwd', 'newPwd', 'newPwd2'].forEach((i) => ($(i).value = ''));
  const pw = (o) => { $('oldPwd').value = o.old; $('newPwd').value = o.n1; $('newPwd2').value = o.n2; return P.account.changePassword({ preventDefault() {} }); };
  const rawCalls = () => calls.filter((c) => c[0].startsWith('RAW')).length;
  route = () => ({ status: 403, json: { ok: false, error: 'forbidden' } });
  let before = rawCalls();
  await pw({ old: 'bad', n1: 'abcdefghij1', n2: 'abcdefghij2' });
  ok('D1 mismatch: no request', rawCalls() === before && $('pwdErr').textContent.includes('不一致'));
  await pw({ old: 'bad', n1: 'short', n2: 'short' });
  ok('D2 too short: no request', rawCalls() === before && $('pwdErr').textContent.includes('字节'), $('pwdErr').textContent);
  await pw({ old: 'bad', n1: '中文密', n2: '中文密' }); // 9 字节
  ok('D3 3 CJK chars = 9 bytes is too short', rawCalls() === before, $('pwdErr').textContent);
  await pw({ old: 'bad', n1: '中文密码', n2: '中文密码' }); // 12 字节，过前端校验
  ok('D4 4 CJK chars = 12 bytes passes the client check', rawCalls() === before + 1);
  ok('D5 403 = wrong password, NOT a logout', events.logout === 0 && $('pwdErr').textContent === '当前密码不正确', $('pwdErr').textContent);
  route = () => ({ status: 401, json: { ok: false, error: 'session expired' } });
  await pw({ old: 'x', n1: 'abcdefghij1', n2: 'abcdefghij1' });
  ok('D6 401 logs out', events.logout === 1, events.logout);
  route = () => ({ status: 200, json: { ok: true, token: 'v1.new.sig' } });
  await pw({ old: 'x', n1: 'abcdefghij1', n2: 'abcdefghij1' });
  ok('D7 success swaps the session token and clears the form', events.tokens.join() === 'v1.new.sig' && $('oldPwd').value === '' && events.logout === 1, events);

  // ── E. 体检不并发
  let resolveProbe;
  const probe = new Promise((r) => (resolveProbe = r));
  let probeCalls = 0;
  route = async (url) => { if (url.startsWith('/admin/v1/purity')) { probeCalls++; await probe; return { status: 200, json: { checked_at: 1, results: { score: 90 } } }; } return { status: 200, json: {} }; };
  const p1 = P.egress.loadPurity(true), p2 = P.egress.loadPurity(true);
  await tick();
  ok('E1 second probe request is not sent while one is running', probeCalls === 1, probeCalls);
  resolveProbe(); await p1; await p2;
  ok('E2 button re-enabled afterwards', $('btnRefreshPurity').disabled === false);

  console.log('DONE');
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.log('EXC', e && e.stack || e); process.exit(2); });
`
	out, err := exec.Command(node, "-e", script, logic, pages).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "DONE") {
		t.Fatalf("pages.js behavior checks failed: %v\n%s", err, out)
	}
}

// overview.js：出口体检只在首屏取一次（服务端缓存过期后的 GET 会触发真实出站探测）；慢请求不叠加。
func TestConsoleOverviewPollingGuards(t *testing.T) {
	node := nodeBin(t)
	logic, _ := filepath.Abs(filepath.Join("web", "logic.js"))
	overview, _ := filepath.Abs(filepath.Join("web", "overview.js"))
	script := `` + jsFakeDOM + `
let release;
const gate = new Promise((r) => (release = r));
const hits = {};
route = async (url) => {
    hits[url] = (hits[url] || 0) + 1;
    if (url === '/admin/v1/node') await gate; // 慢请求
    if (url === '/admin/v1/status') return { status: 200, json: { version: '2.1.0', ready: true, uptime_sec: 5, sessions: { active: 0, tunnels: 0 }, cert: { not_after: 0, days_left: 0 }, warp: {}, host: {} } };
    if (url.startsWith('/admin/v1/users')) return { status: 200, json: { summary: { total: 1, online: 0, exhausted: 0, expiring_soon: 0, disabled: 0, enabled: 1 } } };
    if (url === '/admin/v1/purity') return { status: 200, json: { checked_at: 1, results: { score: 99 } } };
    return { status: 200, json: {} };
};
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx); // overview.js：加载时即发起第一轮，此时 node 请求被卡住
(async () => {
  await tick();
  for (let i = 0; i < 3; i++) document.dispatchEvent(new CustomEvent('aero:refresh-overview')); // 不 await：没有保护时它们会一直等那个卡住的请求
  await tick();
  ok('first round reached the server', hits['/admin/v1/node'] === 1 && hits['/admin/v1/status'] >= 1, hits);
  ok('slow poll is not stacked while one is in flight', hits['/admin/v1/node'] === 1, hits);
  release(); await tick(); await tick();
  for (let i = 0; i < 3; i++) { document.dispatchEvent(new CustomEvent('aero:refresh-overview')); await tick(); await tick(); }
  ok('purity is fetched exactly once per page load', hits['/admin/v1/purity'] === 1, hits);
  ok('later refreshes still update the other data', (hits['/admin/v1/node'] || 0) >= 2, hits);
  console.log('DONE');
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.log('EXC', e && e.stack || e); process.exit(2); });
`
	out, err := exec.Command(node, "-e", script, logic, overview).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "DONE") { // 没打印 DONE = 脚本中途卡住后被 node 静默退出
		t.Fatalf("overview polling checks failed: %v\n%s", err, out)
	}
}
