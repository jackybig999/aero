// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 真实浏览器集成测试（ADR-0020 决定 9）。
// 需要本机有 Chromium / Chrome for Testing：用环境变量 AERO_BROWSER_PATH 指定，或在 PATH 与常见位置里找。
// 没有浏览器时默认跳过；设了 AERO_REQUIRE_BROWSER=1 则失败（CI 用它保证这些测试不会被悄悄跳过）。
// 浏览器无头运行，只访问本测试的回环服务器，不访问外网。

func realBrowserPath(t *testing.T) string {
	t.Helper()
	cands := []string{os.Getenv("AERO_BROWSER_PATH")}
	// 只收 Chromium / Chrome for Testing：Chrome 正式版 137 起忽略 --load-extension，不是指纹环境支持的内核。
	for _, n := range []string{"chromium", "chromium-browser"} {
		if p, err := exec.LookPath(n); err == nil {
			cands = append(cands, p)
		}
	}
	cands = append(cands, "/usr/lib/chromium/chromium")
	for _, p := range cands {
		if p == "" {
			continue
		}
		// 跳过 PATH 里的包装脚本（可能会启动别的东西）：只接受体积像真实浏览器的可执行文件。
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Size() > 10<<20 {
			return p
		}
	}
	if os.Getenv("AERO_REQUIRE_BROWSER") == "1" {
		t.Fatal("AERO_REQUIRE_BROWSER=1 但没有找到可用的 Chromium（可用 AERO_BROWSER_PATH 指定）")
	}
	t.Skip("没有可用的 Chromium；设置 AERO_BROWSER_PATH 或 AERO_REQUIRE_BROWSER=1 以要求它")
	return ""
}

// realPageServer 提供检测页并收集页面回传的数据。
type realPageServer struct {
	srv     *httptest.Server
	mu      sync.Mutex
	reports map[string]map[string]any // name → 数据
	headers map[string]http.Header    // 页面请求的请求头
	changed chan struct{}
}

func newRealPageServer(t *testing.T, page string) *realPageServer {
	s := &realPageServer{reports: map[string]map[string]any{}, headers: map[string]http.Header{}, changed: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.headers["page"] = r.Header.Clone()
		s.mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Accept-CH", "Sec-CH-UA-Platform-Version, Sec-CH-UA-Full-Version-List")
		_, _ = w.Write([]byte(page))
	})
	mux.HandleFunc("/report/", func(w http.ResponseWriter, r *http.Request) {
		var v map[string]any
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&v); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/report/")
		s.mu.Lock()
		s.reports[name] = v
		old := s.changed
		s.changed = make(chan struct{})
		s.mu.Unlock()
		close(old)
	})
	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	return s
}

func (s *realPageServer) wait(t *testing.T, names ...string) map[string]map[string]any {
	t.Helper()
	deadline := time.After(40 * time.Second)
	for {
		s.mu.Lock()
		ok := true
		for _, n := range names {
			if _, has := s.reports[n]; !has {
				ok = false
			}
		}
		ch := s.changed
		out := map[string]map[string]any{}
		for k, v := range s.reports {
			out[k] = v
		}
		s.mu.Unlock()
		if ok {
			return out
		}
		select {
		case <-ch:
		case <-deadline:
			t.Fatalf("等待页面回传 %v 超时，已收到 %v", names, keysOf(out))
		}
	}
}

func keysOf(m map[string]map[string]any) []string {
	var k []string
	for n := range m {
		k = append(k, n)
	}
	return k
}

const realPageHTML = `<!doctype html><meta charset=utf-8><body><script>
async function snap(g) {
  const o = {
    ua: g.navigator.userAgent, platform: g.navigator.platform, language: g.navigator.language,
    languages: Array.from(g.navigator.languages || []),
    tz: g.Intl.DateTimeFormat().resolvedOptions().timeZone,
    offset: new g.Date(2024, 0, 15, 12).getTimezoneOffset(),
    hc: g.navigator.hardwareConcurrency,
  };
  const d = g.navigator.userAgentData;
  if (d) {
    o.uadPlatform = d.platform; o.uadMobile = d.mobile; o.uadBrands = d.brands.map(b => b.brand + '/' + b.version);
    try { const h = await d.getHighEntropyValues(['platformVersion','architecture','bitness','fullVersionList']);
      o.uadPlatformVersion = h.platformVersion; o.uadArch = h.architecture; o.uadBitness = h.bitness;
      o.uadFull = (h.fullVersionList||[]).map(b => b.brand + '/' + b.version); } catch (e) { o.uadErr = String(e); }
  }
  return o;
}
async function send(name, v) { await fetch('/report/' + name, {method: 'POST', body: JSON.stringify(v)}); }
(async () => {
  await send('page', await snap(window));
  // iframe（srcdoc，同源）
  const f = document.createElement('iframe'); f.srcdoc = '<p>x</p>'; document.body.appendChild(f);
  await new Promise(r => f.addEventListener('load', r));
  await send('iframe', await snap(f.contentWindow));
  // 专用 Worker
  try {
    const src = "self.onmessage=()=>postMessage({ua:navigator.userAgent,platform:navigator.platform,language:navigator.language,languages:Array.from(navigator.languages),tz:Intl.DateTimeFormat().resolvedOptions().timeZone,hc:navigator.hardwareConcurrency})";
    const w = new Worker(URL.createObjectURL(new Blob([src], {type: 'text/javascript'})));
    const wv = await new Promise((res, rej) => { w.onmessage = e => res(e.data); w.onerror = e => rej(e.message); w.postMessage(1); setTimeout(() => rej('worker timeout'), 15000); });
    await send('worker', wv);
  } catch (e) { await send('worker', {error: String(e)}); }
  await send('done', {});
})();
</script>`

// realProfileSeq 给每次启动分配不同的环境 ID，避免上一个浏览器还没完全退出时撞上“已在运行”。
var realProfileSeq atomic.Int64

func realLaunch(t *testing.T, fp *FingerprintConfig, startURL string, extra ...string) *ChromeInstance {
	t.Helper()
	path := realBrowserPath(t)
	dataDir := t.TempDir()
	flags := append([]string{"--headless=new", "--disable-gpu", "--no-proxy-server"}, extra...)
	inst, err := LaunchChrome(path, dataDir, realProfileSeq.Add(1), nil, fp, startURL, flags)
	if err != nil {
		t.Fatalf("LaunchChrome: %v", err)
	}
	t.Cleanup(func() {
		_ = inst.Stop()
		select {
		case <-inst.ExitChan:
		case <-time.After(15 * time.Second):
			if inst.Cmd != nil && inst.Cmd.Process != nil {
				_ = inst.Cmd.Process.Kill() // 优雅关闭超时，强杀避免残留
			}
		}
		_ = filepath.Walk(dataDir, func(string, os.FileInfo, error) error { return nil })
	})
	return inst
}

func realFingerprint() *FingerprintConfig {
	fp := GenerateFingerprintConfig("real-test-seed", "JP", "chrome", "")
	fp.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
	fp.Platform = "Win32"
	fp.Timezone = "Asia/Tokyo"
	fp.Languages = []string{"ja-JP", "ja"}
	return fp
}

// 常驻会话在真实 Chromium 上让页面、iframe、Worker 都看到一致的时区、语言、UA 与 Client Hints。
func TestRealBrowserInjectionIsConsistentAcrossPageIframeWorker(t *testing.T) {
	s := newRealPageServer(t, realPageHTML)
	inst := realLaunch(t, realFingerprint(), s.srv.URL+"/page")
	if h := inst.Injection.Health(); !h.Connected || h.Injected < 1 {
		t.Fatalf("注入健康度 = %+v", h)
	}
	got := s.wait(t, "page", "iframe", "worker", "done")

	for _, name := range []string{"page", "iframe"} {
		r := got[name]
		if r["tz"] != "Asia/Tokyo" || r["offset"] != float64(-540) {
			t.Errorf("%s: 时区 = %v / offset %v", name, r["tz"], r["offset"])
		}
		if r["language"] != "ja-JP" {
			t.Errorf("%s: language = %v", name, r["language"])
		}
		if !strings.Contains(r["ua"].(string), "Windows NT 10.0") || r["platform"] != "Win32" {
			t.Errorf("%s: ua/platform = %v / %v", name, r["ua"], r["platform"])
		}
		if r["uadPlatform"] != "Windows" || r["uadMobile"] != false {
			t.Errorf("%s: userAgentData = %v / %v（Client Hints 与 UA 不一致）", name, r["uadPlatform"], r["uadMobile"])
		}
		if r["uadArch"] != "x86" || r["uadBitness"] != "64" {
			t.Errorf("%s: 架构 = %v / %v", name, r["uadArch"], r["uadBitness"])
		}
	}
	w := got["worker"]
	if w["error"] != nil {
		t.Fatalf("Worker 失败: %v", w["error"])
	}
	if w["tz"] != "Asia/Tokyo" || !strings.Contains(w["ua"].(string), "Windows NT 10.0") {
		t.Errorf("Worker 看到的是真实值: tz=%v ua=%v", w["tz"], w["ua"])
	}

	// 请求头层面也一致。
	s.mu.Lock()
	h := s.headers["page"]
	s.mu.Unlock()
	if !strings.Contains(h.Get("User-Agent"), "Windows NT 10.0") {
		t.Errorf("请求头 UA = %q", h.Get("User-Agent"))
	}
	if p := h.Get("Sec-CH-UA-Platform"); p != `"Windows"` {
		t.Errorf("sec-ch-ua-platform = %q", p)
	}
	if !strings.HasPrefix(h.Get("Accept-Language"), "ja-JP") {
		t.Errorf("Accept-Language = %q", h.Get("Accept-Language"))
	}
}

// 用户在会话建立之后自己打开的新标签页也要先注入再运行（waitForDebuggerOnStart 的核心价值）。
func TestRealBrowserInjectionAppliesToNewTabs(t *testing.T) {
	s := newRealPageServer(t, realPageHTML)
	inst := realLaunch(t, realFingerprint(), s.srv.URL+"/page")
	s.wait(t, "done")

	// 通过一条独立的 CDP 连接模拟“用户新开标签页”，页面把自己的数据回传到 /report/page。
	s.mu.Lock()
	delete(s.reports, "page")
	delete(s.reports, "done")
	s.mu.Unlock()
	ws, err := browserFetchWSURL(inst.CDPPort)
	if err != nil {
		t.Fatal(err)
	}
	if err := realCDPCall(ws, "Target.createTarget", map[string]any{"url": s.srv.URL + "/page"}); err != nil {
		t.Fatal(err)
	}
	got := s.wait(t, "page", "done")
	pg := got["page"]
	if pg["tz"] != "Asia/Tokyo" || pg["language"] != "ja-JP" || pg["platform"] != "Win32" || !strings.Contains(pg["ua"].(string), "Windows NT 10.0") {
		t.Errorf("新标签页未被注入: %v", pg)
	}
	// 已知限制（ADR-0020“已知限制”）：带 URL 创建的新标签页，首个请求的 sec-ch-ua* 仍是浏览器真实值（只记录）；
	// 但该文档里的 navigator.userAgentData 由注入脚本兜底，必须与期望值一致。
	s.mu.Lock()
	t.Logf("新标签页首个请求 sec-ch-ua-platform=%s", s.headers["page"].Get("Sec-CH-UA-Platform"))
	s.mu.Unlock()
	if pg["uadPlatform"] != "Windows" || pg["uadMobile"] != false {
		t.Errorf("新标签页 userAgentData 兜底未生效: platform=%v brands=%v", pg["uadPlatform"], pg["uadBrands"])
	}
}

func TestRealBrowserLaunchFailsWhenCDPCannotBeEstablished(t *testing.T) {
	path := realBrowserPath(t)
	// 用无效的调试端口参数让浏览器的 CDP 起不来；注入失败时 LaunchChrome 必须终止浏览器并报错。
	id := realProfileSeq.Add(1)
	inst, err := LaunchChrome(path, t.TempDir(), id, nil, realFingerprint(), "", []string{"--headless=new", "--disable-gpu", "--no-proxy-server", "--remote-debugging-port=notaport"})
	if err == nil {
		_ = inst.Stop() // 该 Chromium 容忍了无效参数，无法构造失败场景：不要留下进程
		t.Skip("该 Chromium 容忍了无效调试端口参数，无法构造注入失败场景")
	}
	if !strings.Contains(err.Error(), "指纹注入未能建立") {
		t.Fatalf("err = %v", err)
	}
}

// realCDPCall 在浏览器级连接上发一条命令并等待响应（测试辅助，独立于被测会话）。
func realCDPCall(wsURL, method string, params map[string]any) error {
	c, err := startBrowserCDP(browserCDPConfig{WSURL: func() (string, error) { return wsURL, nil }, startTimeout: 10 * time.Second})
	if err != nil {
		return err
	}
	defer c.Close()
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	_, err = c.call(conn, "", method, params)
	return err
}

// 桌面端退出前的软关闭：StopAllProfiles 能停掉所有运行中的环境并让进程退出。
func TestRealBrowserStopAllProfiles(t *testing.T) {
	s := newEgressTestService(t)
	inst := realLaunch(t, realFingerprint(), "about:blank")
	s.StopAllProfiles()
	select {
	case <-inst.ExitChan:
	case <-time.After(20 * time.Second):
		t.Fatal("StopAllProfiles 后浏览器进程没有退出")
	}
}

// Aero 外观：新标签页换成 Aero 页；浏览器带着主题扩展照常启动（真实 Chromium）。
func TestRealBrowserAeroNewTabAndTheme(t *testing.T) {
	id := realProfileSeq.Load() + 1 // realLaunch 会用 +1 后的值
	BrowserSetBrand(BrowserBrand{ProfileID: id, Name: "东京店铺", Accent: 180, Egress: "Aero 代理", Country: "JP"})
	inst := realLaunch(t, realFingerprint(), "")
	ws, err := browserFetchWSURL(inst.CDPPort)
	if err != nil {
		t.Fatal(err)
	}
	if err := realCDPCall(ws, "Target.createTarget", map[string]any{"url": "chrome://newtab/"}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/json/list", inst.CDPPort))
		if err == nil {
			var list []struct{ URL, Title string }
			_ = json.NewDecoder(resp.Body).Decode(&list)
			_ = resp.Body.Close()
			for _, tg := range list {
				// 扩展接管的新标签页，地址栏仍显示 chrome://newtab/，标题是 Aero 页的标题。
				if tg.URL == "chrome://newtab/" && strings.Contains(tg.Title, "AERO · 东京店铺") {
					return
				}
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	resp, _ := http.Get(fmt.Sprintf("http://127.0.0.1:%d/json/list", inst.CDPPort))
	if resp != nil {
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Logf("当前目标: %s", b)
	}
	t.Fatal("chrome://newtab 没有被 Aero 新标签页接管（找不到标题含环境名的新标签页）")
}
