// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func nodeOrSkip(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping JS checks")
	}
	return p
}

// i18n：三种语言的键完全一致；index.html 里用到的 data-i18n 键在每种语言里都有（缺键会在界面上显示成键名）。
func TestI18NPacksHaveSameKeysAndCoverHTML(t *testing.T) {
	src, err := os.ReadFile("ui/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	html, _ := os.ReadFile("ui/index.html")
	s := string(src)
	packs := map[string]map[string]bool{}
	var order []string
	heads := regexp.MustCompile(`(?m)^  '([A-Za-z-]+)': \{$`).FindAllStringSubmatchIndex(s, -1)
	if len(heads) != 3 {
		t.Fatalf("expected 3 language packs, found %d", len(heads))
	}
	keyRe := regexp.MustCompile(`(?m)^    ([A-Za-z0-9_]+):`)
	for i, h := range heads {
		end := len(s)
		if i+1 < len(heads) {
			end = heads[i+1][0]
		}
		name := s[h[2]:h[3]]
		order = append(order, name)
		packs[name] = map[string]bool{}
		for _, m := range keyRe.FindAllStringSubmatch(s[h[1]:end], -1) {
			packs[name][m[1]] = true
		}
	}
	base := packs[order[0]]
	for _, name := range order[1:] {
		var missing, extra []string
		for k := range base {
			if !packs[name][k] {
				missing = append(missing, k)
			}
		}
		for k := range packs[name] {
			if !base[k] {
				extra = append(extra, k)
			}
		}
		sort.Strings(missing)
		sort.Strings(extra)
		if len(missing) > 0 || len(extra) > 0 {
			t.Errorf("%s vs %s: missing %v, extra %v", name, order[0], missing, extra)
		}
	}
	for _, m := range regexp.MustCompile(`data-i18n(?:-placeholder)?="([A-Za-z0-9_]+)"`).FindAllStringSubmatch(string(html), -1) {
		for _, name := range order {
			if !packs[name][m[1]] {
				t.Errorf("index.html uses data-i18n %q which %s lacks", m[1], name)
			}
		}
	}
}

// 客户端界面不写系统代理（用户 12-16 裁决）：app.js 不得请求 sysproxy 模式、不得调用任何系统代理/PAC 接口；
// 本地 HTTP 接口里也不能出现系统代理/PAC 的路由（sysproxy 只在命令行/无头模式由引擎自己降级使用，界面只读取不请求）。
func TestClientUIDoesNotTouchSystemProxy(t *testing.T) {
	js, _ := os.ReadFile("ui/app.js")
	for _, re := range []string{
		`(?i)mode['"]?\s*[:=]\s*['"]sysproxy['"]`,                                 // 请求 sysproxy 模式
		`(?i)(fetch|api)\([^)]*(sysproxy|system[_-]?proxy|/pac|wininet)`,          // 直接调用系统代理接口
		`(?i)['"]/api/v1/[^'"]*(sysproxy|system[_-]?proxy|pac|wininet)[^'"]*['"]`, // 任何写成字符串的此类路径
	} {
		for _, m := range regexp.MustCompile(re).FindAllString(string(js), -1) {
			t.Errorf("app.js touches the system proxy: %s", m)
		}
	}
	main, _ := os.ReadFile("main.go")
	for _, m := range regexp.MustCompile(`mux\.Handle(?:Func)?\("(/[^"]*)"`).FindAllStringSubmatch(string(main), -1) {
		if regexp.MustCompile(`(?i)sysproxy|system[_-]?proxy|pac|wininet`).MatchString(m[1]) {
			t.Errorf("main.go registers a system-proxy route: %s", m[1])
		}
	}
	html, _ := os.ReadFile("ui/index.html")
	if !strings.Contains(string(html), "localProxyNoSys") {
		t.Error("the local-proxy help must say AERO does not change the system proxy")
	}
}

// 本地代理地址与日志入口的界面行为：加载 i18n.js + app.js（最小假 DOM、脚本化 fetch），直接调用其中的函数。
func TestClientUIListenNoteAndLogViewer(t *testing.T) {
	node := nodeOrSkip(t)
	i18n, _ := filepath.Abs("ui/i18n.js")
	app, _ := filepath.Abs("ui/app.js")
	script := `
const fs = require('fs'), vm = require('vm');
let bad = 0;
const ok = (n, c, extra) => { if (!c) { console.log('FAIL', n, extra === undefined ? '' : JSON.stringify(extra)); bad++; } };
const tick = () => new Promise((r) => setTimeout(r, 5));
const els = {};
const stub = () => new Proxy(function () {}, { get: (t, k) => (k === Symbol.toPrimitive ? () => '' : k === 'then' ? undefined : stub()), apply: () => stub(), set: () => true });
function makeEl(id) {
  return { id, hidden: false, textContent: '', value: '', innerHTML: '', className: '', disabled: false, style: {}, dataset: {}, scrollTop: 0, scrollHeight: 100, _attrs: {},
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    addEventListener() {}, appendChild() {}, removeChild() {}, focus() {}, select() {}, click() {},
    setAttribute(k, v) { this._attrs[k] = v; }, getAttribute(k) { return this._attrs[k]; },
    querySelector: () => stub(), querySelectorAll: () => [] };
}
const document = {
  documentElement: { lang: '', setAttribute() {} }, body: { appendChild() {}, removeChild() {} },
  getElementById: (id) => (els[id] = els[id] || makeEl(id)),
  querySelectorAll: () => [], querySelector: () => stub(), createElement: () => makeEl('tmp'), addEventListener() {}, execCommand: () => true,
};
let logResp = { enabled: true, path: '/home/u/AERO/client.log', size: 10, lines: ['l1', 'l2'], truncated: false };
let logStatus = 200;
const fetched = [];
const fetchFn = async (url) => {
  fetched.push(url);
  if (String(url).startsWith('/api/v1/log')) return { ok: logStatus === 200, status: logStatus, json: async () => logResp };
  return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
};
const copied = [];
const ctx = { document, window: {}, localStorage: { getItem: () => null, setItem() {}, removeItem() {} }, navigator: { clipboard: { writeText: async (t) => { copied.push(t); } }, language: 'zh-CN' },
  fetch: fetchFn, setInterval() { return 0; }, setTimeout, clearTimeout, clearInterval() {}, console, URL, URLSearchParams, JSON, Math, Date, Promise, Array, Object, String, Number, Error, RegExp, parseInt, parseFloat, isNaN, encodeURIComponent, decodeURIComponent, TextEncoder, AbortController, location: { hash: '', search: '', href: 'http://127.0.0.1:55555/' } };
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8').replace(/^const I18N/m, 'var I18N'), ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
const run = (code) => vm.runInContext(code, ctx);
const E = (id) => document.getElementById(id);

(async () => {
  await tick();
  // ── 本地代理地址：默认端口
  run("paintListen({ listen: '127.0.0.1:55555', resident_listening: true, resident_fallback: false })");
  ok('badge shows the real address', E('listenBadge').textContent === '127.0.0.1:55555', E('listenBadge').textContent);
  ok('socks address follows', E('addrSocks').textContent === 'socks5://127.0.0.1:55555', E('addrSocks').textContent);
  ok('http address follows', E('addrHttp').textContent === 'http://127.0.0.1:55555', E('addrHttp').textContent);
  ok('no fallback note on the default port', E('listenFallbackNote').hidden === true);
  // ── 默认端口被占用，引擎改用备用端口：说明出现，地址跟着变
  run("paintListen({ listen: '127.0.0.1:55561', resident_listening: true, resident_fallback: true })");
  ok('fallback note shown', E('listenFallbackNote').hidden === false && E('listenFallbackNote').textContent.includes('55561'), E('listenFallbackNote').textContent);
  ok('addresses use the fallback port', E('addrSocks').textContent === 'socks5://127.0.0.1:55561' && E('addrHttp').textContent === 'http://127.0.0.1:55561');
  // ── 用户用 -listen 指定了别的地址：不是端口被占用，不能误报
  run("paintListen({ listen: '[::1]:1080', resident_listening: true, resident_fallback: false })");
  ok('custom -listen address is not reported as a fallback', E('listenFallbackNote').hidden === true && E('addrSocks').textContent === 'socks5://[::1]:1080', E('listenFallbackNote').textContent);
  // ── 没在监听：不显示备用说明，徽章给出明确提示
  run("paintListen({ listen: '127.0.0.1:55561', resident_listening: false, resident_fallback: true })");
  ok('not listening: warn, no fallback note', E('listenFallbackNote').hidden === true && E('listenBadge').textContent.includes('常驻代理未启动'), E('listenBadge').textContent);
  // ── 复制地址
  run("currentListen = '127.0.0.1:55555'; copyText('socks5://127.0.0.1:55555')");
  await tick();
  ok('copies the given address', copied[copied.length - 1] === 'socks5://127.0.0.1:55555', copied);

  // ── 日志查看（初始状态与 index.html 一致：日志区与刷新/复制按钮都是 hidden）
  ['logBox', 'logNote', 'btnLogRefresh', 'btnLogCopy'].forEach((id) => (E(id).hidden = true));
  fetched.length = 0;
  await run('toggleLog()'); await tick();
  ok('requests the log with a line limit', fetched.some((u) => u === '/api/v1/log?lines=200'), fetched);
  ok('log box opened and filled', E('logBox').hidden === false && E('logBox').textContent === 'l1\nl2', E('logBox').textContent);
  ok('path shown', E('logPath').textContent.includes('/home/u/AERO/client.log'));
  ok('refresh/copy buttons visible', E('btnLogRefresh').hidden === false && E('btnLogCopy').hidden === false);
  ok('privacy note shown', E('logNote').textContent.includes('打码'), E('logNote').textContent);
  run('copyLog()'); await tick();
  ok('copy log copies all lines', copied[copied.length - 1] === 'l1\nl2', copied);
  logResp = { enabled: true, path: 'p', size: 1, lines: new Array(200).fill('x'), truncated: true };
  await run('loadLog()');
  ok('truncation is explained', E('logNote').textContent.includes('200'), E('logNote').textContent);
  logResp = { enabled: false, path: '', size: 0, lines: [], truncated: false };
  await run('loadLog()');
  ok('missing log file is explained', E('logBox').textContent.includes('不可用'), E('logBox').textContent);
  logResp = { enabled: true, path: 'p', size: 0, lines: [], truncated: false };
  await run('loadLog()');
  ok('empty log says so', E('logBox').textContent.includes('暂无'), E('logBox').textContent);
  run('copyLog()'); await tick();
  const n = copied.length; run('copyLog()'); await tick();
  ok('copying an empty log copies nothing but says so', copied.length === n && E('msg').textContent.includes('暂无'), E('msg').textContent);
  logStatus = 500;
  await run('loadLog()');
  ok('server error is shown, not thrown', E('logBox').textContent.includes('读取日志失败'), E('logBox').textContent);
  ok('failure clears the stale path and note', E('logPath').textContent === '' && E('logNote').textContent === '', [E('logPath').textContent, E('logNote').textContent]);
  // 竞态：先发的慢请求后返回，不能覆盖后发的新结果
  logStatus = 200;
  let slowDone; const slowGate = new Promise((r) => (slowDone = r));
  let call = 0;
  ctx.fetch = async (url) => { call++; if (call === 1) { await slowGate; return { ok: true, status: 200, json: async () => ({ enabled: true, path: 'p', size: 1, lines: ['OLD'], truncated: false }) }; } return { ok: true, status: 200, json: async () => ({ enabled: true, path: 'p', size: 1, lines: ['NEW'], truncated: false }) }; };
  const slow = run('loadLog()'); await tick();
  await run('loadLog()');
  slowDone(); await slow; await tick();
  ok('stale slow response does not overwrite the newer one', E('logBox').textContent === 'NEW', E('logBox').textContent);
  ctx.fetch = fetchFn;
  await run('toggleLog()');
  ok('toggle closes', E('logBox').hidden === true && E('btnLogRefresh').hidden === true);
  console.log('DONE');
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.log('EXC', (e && e.stack) || e); process.exit(2); });
`
	out, err := exec.Command(node, "-e", script, i18n, app).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "DONE") {
		t.Fatalf("client UI behavior checks failed: %v\n%s", err, out)
	}
}
