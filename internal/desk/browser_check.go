// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
)

// 本地检测页（ADR-0020 决定 9）：随模块内嵌，只在回环上服务，不依赖外部检测站。
// 页面读取页面、iframe、Worker 三处的指纹，与该环境的期望值逐项对比，把结果 POST 回来并展示；
// 同一份结果也供自动化回归读取。每个环境一个不可猜的令牌，别的本机进程拿不到别人的期望值与报告。

// browserCheckServer 是检测页服务。
type browserCheckServer struct {
	ln  net.Listener
	srv *http.Server

	mu      sync.Mutex
	expect  map[string]BrowserCheckExpect
	reports map[string]json.RawMessage
	status  map[string]func() any // 令牌 -> 状态来源（出站中继计数），页面轮询 /status/<令牌>
	changed chan struct{}
	order   []string // 登记顺序，用于限制保留数量
}

const browserCheckMaxEnvs = 64

// startBrowserCheck 在 127.0.0.1 随机端口启动检测页服务；调用方负责 Close。
func startBrowserCheck() (*browserCheckServer, error) { return startBrowserCheckAt("") }

// startBrowserCheckAt 优先监听 preferred（形如 127.0.0.1:端口，只接受回环地址），被占用或为空时换随机端口。
// 端口稳定，浏览器恢复会话时还原出来的起始页标签才连得上本服务。
func startBrowserCheckAt(preferred string) (*browserCheckServer, error) {
	var ln net.Listener
	var err error
	if host, _, serr := net.SplitHostPort(preferred); serr == nil && host == "127.0.0.1" {
		ln, err = net.Listen("tcp4", preferred)
	}
	if ln == nil || err != nil {
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
	}
	if err != nil {
		return nil, fmt.Errorf("监听检测页端口失败: %w", err)
	}
	c := &browserCheckServer{ln: ln, expect: map[string]BrowserCheckExpect{}, reports: map[string]json.RawMessage{}, status: map[string]func() any{}, changed: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("/check/", c.handlePage)
	mux.HandleFunc("/status/", c.handleStatus)
	mux.HandleFunc("/expected/", c.handleExpected)
	mux.HandleFunc("/report/", c.handleReport)
	c.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() { _ = c.srv.Serve(ln) }() // Close 时返回 ErrServerClosed
	return c, nil
}

// Close 停止服务。
func (c *browserCheckServer) Close() { _ = c.srv.Close() } // 关闭失败无可补救

// Register 为一个环境登记期望值，返回该环境的检测页地址。每次登记换新令牌并清除旧报告。
func (c *browserCheckServer) Register(exp BrowserCheckExpect) (url, token string) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand 不可用: " + err.Error())
	}
	token = hex.EncodeToString(b)
	return c.RegisterToken(token, exp), token
}

// RegisterToken 用调用方给定的令牌登记期望值（令牌须不可猜，且同一环境每次相同）；再次登记同一令牌会更新期望并清掉旧报告。
func (c *browserCheckServer) RegisterToken(token string, exp BrowserCheckExpect) string {
	c.mu.Lock()
	if _, seen := c.expect[token]; !seen {
		c.order = append(c.order, token)
	}
	c.expect[token] = exp
	delete(c.reports, token)
	c.trimLocked()
	c.mu.Unlock()
	return fmt.Sprintf("http://%s/check/%s", c.ln.Addr().String(), token)
}

// SetStatus 给令牌挂一个状态来源；fn 为 nil 表示撤掉。
func (c *browserCheckServer) SetStatus(token string, fn func() any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.expect[token]; !ok || fn == nil { // 只给已登记（受数量上限管理）的令牌挂状态
		delete(c.status, token)
		return
	}
	c.status[token] = fn
}

// trimLocked 只保留最近的若干环境，旧的期望值、报告与起始页丢弃。调用方须持有 c.mu。
func (c *browserCheckServer) trimLocked() {
	for len(c.order) > browserCheckMaxEnvs {
		old := c.order[0]
		c.order = c.order[1:]
		delete(c.expect, old)
		delete(c.reports, old)
		delete(c.status, old)
	}
}

// Report 返回某令牌的最新报告（页面 POST 的 JSON）；还没有时 ok 为 false。
func (c *browserCheckServer) Report(token string) (json.RawMessage, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.reports[token]
	return r, ok
}

// Wait 等待报告出现（事件驱动），超时返回 false。
func (c *browserCheckServer) Wait(token string, timeout time.Duration) (json.RawMessage, bool) {
	deadline := time.After(timeout)
	for {
		c.mu.Lock()
		r, ok := c.reports[token]
		ch := c.changed
		c.mu.Unlock()
		if ok {
			return r, true
		}
		select {
		case <-ch:
		case <-deadline:
			return nil, false
		}
	}
}

func tokenOf(path, prefix string) string {
	if len(path) <= len(prefix) {
		return ""
	}
	return path[len(prefix):]
}

func (c *browserCheckServer) known(token string) (BrowserCheckExpect, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.expect[token]
	return e, ok
}

func (c *browserCheckServer) handlePage(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.known(tokenOf(r.URL.Path, "/check/")); !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(browserCheckPage)) // 写失败说明客户端已断开
}

func (c *browserCheckServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	token := tokenOf(r.URL.Path, "/status/")
	if _, ok := c.known(token); !ok {
		http.NotFound(w, r)
		return
	}
	c.mu.Lock()
	fn := c.status[token]
	c.mu.Unlock()
	var v any = struct{}{}
	if fn != nil {
		v = fn() // 不持锁调用：状态来源自己有锁
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v) // 写失败说明客户端已断开
}

func (c *browserCheckServer) handleExpected(w http.ResponseWriter, r *http.Request) {
	e, ok := c.known(tokenOf(r.URL.Path, "/expected/"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(e) // 同上
}

func (c *browserCheckServer) handleReport(w http.ResponseWriter, r *http.Request) {
	token := tokenOf(r.URL.Path, "/report/")
	if _, ok := c.known(token); !ok || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	var raw json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&raw); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	c.reports[token] = raw
	old := c.changed
	c.changed = make(chan struct{})
	c.mu.Unlock()
	close(old)
	w.WriteHeader(http.StatusNoContent)
}

const browserCheckPage = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>Aero 环境自检</title>
<style>body{font:14px/1.5 system-ui,sans-serif;margin:24px;max-width:960px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:4px 8px;text-align:left}
.ok{color:#0a7d2c}.bad{color:#c0392b;font-weight:600}.warn{color:#b35c00;font-weight:600}#info td:first-child{width:9em;color:#555;white-space:nowrap}pre{background:#f5f5f5;padding:8px;overflow:auto;max-height:320px}</style>
<h2 id="title">Aero 环境</h2>
<table id="info"></table>
<h3>指纹自检</h3><p id="sum">检测中…</p><table id="t"><tr><th>项目</th><th>实际</th><th>期望</th><th>结果</th></tr></table>
<h3>原始数据</h3><pre id="raw"></pre>
<script>
(async () => {
const token = location.pathname.split('/').pop();
const exp = await (await fetch('/expected/' + token)).json();
// ---- 连接信息：程序启动时探测的出口、浏览器里实测的出口、出站中继状态 ----
const infoT = document.getElementById('info'), cells = {};
function kv(key, val) { const tr = infoT.insertRow(); tr.insertCell().textContent = key; const c = tr.insertCell(); c.textContent = val; cells[key] = c; return c; }
document.getElementById('title').textContent = 'Aero · ' + (exp.env || '环境');
if (exp.kernel) kv('内核', exp.kernel);
kv('出站方式', exp.egress || '（未知）');
const ex = exp.exit;
kv('程序探测的出口', ex ? [ex.ip, [ex.country, ex.city].filter(Boolean).join(' '), ex.isp].filter(Boolean).join(' · ') : '（未探测）');
if (exp.geo) kv('时区 / 语言', exp.geo);
const live = kv('浏览器实测出口', '检测中…（经本环境的出站访问公网）');
const relay = kv('出站链路', '…');
async function liveIP() {
  let last = '';
  for (const u of ['https://api.ipify.org?format=json', 'https://api64.ipify.org?format=json', 'https://ipinfo.io/json']) {
    const ac = new AbortController(), t = setTimeout(() => ac.abort(), 12000);
    try { const r = await fetch(u, { signal: ac.signal, cache: 'no-store' }); const j = await r.json(); clearTimeout(t); if (j && j.ip) return { ip: j.ip }; last = '返回内容无法识别'; }
    catch (e) { clearTimeout(t); last = e && e.name === 'AbortError' ? '超时' : String(e); }
  }
  return { error: last };
}
async function showLive() {
  const r = await liveIP();
  if (r.error) { live.className = 'bad'; live.textContent = '失败：浏览器无法访问公网（' + r.error + '）。出站链路不通，请看下面“出站链路”。'; return; }
  if (!ex) { live.className = 'ok'; live.textContent = r.ip + '（该环境没有开启“跟随出口位置”，没有程序探测值可对比）'; return; }
  if (r.ip === ex.ip) { live.className = 'ok'; live.textContent = r.ip + '  ✓ 与程序探测的出口一致'; }
  else { live.className = 'warn'; live.textContent = r.ip + '  ≠ 程序探测的 ' + ex.ip + '（住宅 IP 轮换属正常；若是直连或本机代理，说明出口在变化）'; }
}
async function pollStatus() {
  try {
    const s = await (await fetch('/status/' + token, { cache: 'no-store' })).json();
    if (s.via) {
      relay.className = s.failed > 0 && s.accepted > 0 && s.failed * 2 > s.accepted ? 'warn' : '';
      relay.textContent = '上游 ' + s.via + ' · 已接受 ' + s.accepted + ' 个连接 · 上游失败 ' + s.failed + ' 次' + (s.handshake_avg_ms ? ' · 上游握手平均 ' + s.handshake_avg_ms + ' ms（最慢 ' + s.handshake_slowest_ms + ' ms）' + (s.pool_hits ? ' · 待命连接已命中 ' + s.pool_hits + ' 次' : '') : '') + (s.last_error ? ' · 最近错误：' + s.last_error : '');
    } else relay.textContent = '没有本地中继（直连，或使用本机代理设置）';
  } catch (e) { relay.textContent = '读取失败'; }
}
pollStatus(); setInterval(pollStatus, 3000);
showLive();
async function snap(g) {
  const n = g.navigator, o = { ua: n.userAgent, platform: n.platform, language: n.language, languages: Array.from(n.languages || []),
    tz: g.Intl.DateTimeFormat().resolvedOptions().timeZone, hc: n.hardwareConcurrency, mem: n.deviceMemory };
  if (g.screen) { o.sw = g.screen.width; o.sh = g.screen.height; }
  const d = n.userAgentData;
  if (d) { o.uadPlatform = d.platform; o.uadBrands = d.brands.map(b => b.brand + '/' + b.version); }
  try {
    const c = g.document ? g.document.createElement('canvas') : new OffscreenCanvas(8, 8), x = c.getContext('webgl');
    const e = x && x.getExtension('WEBGL_debug_renderer_info'); if (e) o.glRenderer = x.getParameter(e.UNMASKED_RENDERER_WEBGL);
  } catch (e) {}
  return o;
}
const page = await snap(window);
const f = document.createElement('iframe'); f.srcdoc = '<p>x</p>'; document.body.appendChild(f);
await new Promise(r => f.addEventListener('load', r)); const ifr = await snap(f.contentWindow); f.remove();
let wk = {};
try {
  const src = 'self.onmessage=()=>postMessage({ua:navigator.userAgent,platform:navigator.platform,language:navigator.language,tz:Intl.DateTimeFormat().resolvedOptions().timeZone,hc:navigator.hardwareConcurrency})';
  const w = new Worker(URL.createObjectURL(new Blob([src], { type: 'text/javascript' })));
  wk = await new Promise((res, rej) => { w.onmessage = e => res(e.data); w.onerror = e => rej(e.message); w.postMessage(1); setTimeout(() => rej('timeout'), 10000); });
} catch (e) { wk = { error: String(e) }; }
let canvasStable = null;
try {
  const c = document.createElement('canvas'); c.width = 160; c.height = 40; const x = c.getContext('2d');
  x.fillStyle = '#e91'; x.fillRect(0, 0, 160, 40); x.fillStyle = '#124'; x.font = '14px Arial'; x.fillText('aero-check', 5, 25);
  const before = Array.from(x.getImageData(0, 0, 160, 40).data).join(); const a = c.toDataURL(), b = c.toDataURL();
  canvasStable = a === b && before === Array.from(x.getImageData(0, 0, 160, 40).data).join();
} catch (e) { canvasStable = false; }
let noisyPixels = -1;
try {
  const c = document.createElement('canvas'); c.width = 64; c.height = 64; const x = c.getContext('2d');
  x.fillStyle = 'rgb(128,128,128)'; x.fillRect(0, 0, 64, 64);
  const d = x.getImageData(0, 0, 64, 64).data; let n = 0;
  for (let i = 0; i < d.length; i += 4) if (d[i] !== 128 || d[i + 1] !== 128 || d[i + 2] !== 128) n++;
  noisyPixels = n;
} catch (e) {}
const nativeOK = Function.prototype.toString.call(Function.prototype.toString) === 'function toString() { [native code] }' &&
  Function.prototype.toString.call(Object.getOwnPropertyDescriptor(Navigator.prototype, 'platform').get) === 'function get platform() { [native code] }';
const rows = [];
const add = (name, got, want, ok) => rows.push({ name, got: String(got), want: String(want), ok });
const eq = (name, got, want) => { if (want !== undefined && want !== '' && want !== 0) add(name, got, want, got === want); };
for (const [label, s] of [['页面', page], ['iframe', ifr], ['Worker', wk]]) {
  if (s.error) { add(label + ' 可读取', s.error, '正常', false); continue; }
  eq(label + ' 时区', s.tz, exp.timezone); eq(label + ' 语言', s.language, exp.language); eq(label + ' 平台', s.platform, exp.platform);
  if (exp.ua_contains) add(label + ' UA', s.ua.slice(0, 60), '含 ' + exp.ua_contains, s.ua.includes(exp.ua_contains));
  eq(label + ' CPU 核数', s.hc, exp.hardware);
  if (label !== 'Worker') { eq(label + ' 内存', s.mem, exp.device_memory); eq(label + ' 屏幕宽', s.sw, exp.screen_width); eq(label + ' 屏幕高', s.sh, exp.screen_height); }
}
eq('Client Hints 平台', page.uadPlatform, exp.uad_platform);
if (exp.gl_renderer) add('WebGL 渲染器', page.glRenderer === undefined ? '（取不到）' : page.glRenderer, exp.gl_renderer, page.glRenderer === exp.gl_renderer);
if (exp.check_canvas) { add('Canvas 多次导出一致且不改源画布', canvasStable, true, canvasStable === true); add('Canvas 噪声生效（纯色区域有像素被改动）', noisyPixels, '>0', noisyPixels > 0); }
if (exp.check_native) add('函数 toString 为原生外观', nativeOK, true, nativeOK === true);
const failed = rows.filter(r => !r.ok).length;
const report = { passed: failed === 0 && rows.length > 0, failed, total: rows.length, rows, page, iframe: ifr, worker: wk };
document.getElementById('sum').innerHTML = failed === 0 ? '<span class="ok">全部 ' + rows.length + ' 项一致</span>' : '<span class="bad">' + failed + ' 项不一致（共 ' + rows.length + ' 项）</span>';
const t = document.getElementById('t');
for (const r of rows) { const tr = t.insertRow(); for (const v of [r.name, r.got, r.want]) tr.insertCell().textContent = v; const c = tr.insertCell(); c.textContent = r.ok ? '一致' : '不一致'; c.className = r.ok ? 'ok' : 'bad'; }
document.getElementById('raw').textContent = JSON.stringify(report, null, 2);
await fetch('/report/' + token, { method: 'POST', body: JSON.stringify(report) });
})();
</script></html>`
