// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// 真实 Chrome 经“握手很慢的 SOCKS5 网关”（问候 2 秒）加载页面：第一次要等，待命池热起来以后第二次加载明显更快。
// 这是用户住宅网关（SOCKS5 问候 5~7 秒）的缩小版复现。浏览器无头运行，只访问本测试的回环服务。
func TestRealBrowserThroughSlowSocksGateway(t *testing.T) {
	if testing.Short() {
		t.Skip("耗时测试")
	}
	var mu sync.Mutex // loads 的键是 <名字><轮次>
	loads := map[string]time.Duration{}
	mux := http.NewServeMux()
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("r")
		// 两轮：每轮 12 个不同主机名的图片（各要经上游新建连接）；第一轮完成后停 4 秒（让待命池补满）再做第二轮。
		_, _ = w.Write([]byte(`<!doctype html><meta charset=utf-8><body><script>
function round(tag, cb) {
  const t0 = performance.now(); let n = 0; const N = 12;
  const done = () => { if (++n === N) { fetch('/report?r=` + name + `' + tag + '&ms=' + Math.round(performance.now() - t0)).then(cb); } };
  for (let i = 0; i < N; i++) { const im = new Image(); im.onload = im.onerror = done; im.src = 'http://h` + name + `' + tag + '-' + i + '.slow.test/img'; }
}
round('1', () => setTimeout(() => round('2', () => {}), 4000));
</script>`))
	})
	mux.HandleFunc("/img", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/gif")
		_, _ = w.Write([]byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;"))
	})
	mux.HandleFunc("/report", func(w http.ResponseWriter, r *http.Request) {
		d, _ := time.ParseDuration(r.URL.Query().Get("ms") + "ms")
		mu.Lock()
		loads[r.URL.Query().Get("r")] = d
		mu.Unlock()
	})
	web := httptest.NewServer(mux)
	t.Cleanup(web.Close)
	webAddr := strings.TrimPrefix(web.URL, "http://")

	run := func(name string, poolOff bool) (first, second time.Duration) {
		up := newPoolTestUpstream(t, 2*time.Second, webAddr)
		r := relayTestStart(t, browserRelayConfig{Upstream: browserRelayUpstream{Scheme: "socks5", Host: up.host, Port: up.port}})
		if poolOff {
			r.pool.slowGate = time.Hour
		} else {
			r.pool.slowGate = 500 * time.Millisecond
		}
		host, port := browserSplitHostPort(r.Addr())
		fp := realFingerprint()
		inst, err := LaunchChrome(realBrowserPath(t), t.TempDir(), realProfileSeq.Add(1), &ProxyConfig{Enabled: true, Protocol: "socks5", Host: host, Port: port}, fp,
			"http://page.slow.test/page?r="+name, []string{"--headless=new", "--disable-gpu", "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"})
		if err != nil {
			t.Fatalf("LaunchChrome: %v", err)
		}
		t.Cleanup(func() { _ = inst.Stop() })
		wait := func(key string) time.Duration {
			deadline := time.Now().Add(60 * time.Second)
			for time.Now().Before(deadline) {
				mu.Lock()
				d, ok := loads[key]
				mu.Unlock()
				if ok {
					return d
				}
				time.Sleep(100 * time.Millisecond)
			}
			t.Fatalf("%s: 等待页面加载完成超时", key)
			return 0
		}
		first = wait(name + "1")
		second = wait(name + "2")
		st := r.Stats()
		t.Logf("%s：第一次 %v，第二次 %v；上游握手平均 %v，待命命中 %d", name, first, second, st.HandshakeAvg, st.PoolHits)
		return first, second
	}
	if os.Getenv("AERO_RELAY_SLOW_FULL") == "" {
		t.Skip("设置 AERO_RELAY_SLOW_FULL=1 运行（需要真实 Chromium，约 1 分钟）")
	}
	_, onSecond := run("on", false)
	_, offSecond := run("off", true)
	if onSecond >= offSecond {
		t.Errorf("待命池应让第二次加载更快：关闭 %v，开启 %v", offSecond, onSecond)
	}
}
