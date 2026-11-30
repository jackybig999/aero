// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func servePacedStream(w http.ResponseWriter, r *http.Request, sz int, wait time.Duration) {
	buf, fl := make([]byte, sz), w.(http.Flusher)
	for r.Context().Err() == nil {
		if _, err := w.Write(buf); err != nil {
			return
		}
		fl.Flush()
		time.Sleep(wait)
	}
}

func TestScorecardDownload(t *testing.T) {
	var seq atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/curve":
			servePacedStream(w, r, 32*1024, 10*time.Millisecond)
		case "/paced":
			if seq.Add(1)%4 == 1 {
				servePacedStream(w, r, 4*1024, 35*time.Millisecond)
			} else {
				servePacedStream(w, r, 32*1024, 5*time.Millisecond)
			}
		case "/429":
			if seq.Add(1) == 2 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			servePacedStream(w, r, 8*1024, 15*time.Millisecond)
		}
	}))
	defer srv.Close()

	t.Run("basic_curve", func(t *testing.T) {
		var out bytes.Buffer
		rep := execute(config{mode: "dl", label: "dltest", n: 1, dlSecs: 2, dlURL: srv.URL + "/curve?token=abc", dlPar: []int{1, 4}}, &out)
		if len(rep.DL) != 2 || rep.DL[0].Failures != 0 || rep.DL[1].Failures != 0 || rep.DL[0].AggKBs.P50 <= 0 || rep.DL[1].AggKBs.P50 <= rep.DL[0].AggKBs.P50*1.8 || len(rep.DL[0].CurvesKBs) != 1 || len(rep.DL[0].CurvesKBs[0]) == 0 {
			t.Fatalf("并发下载结果异常: %+v", rep.DL)
		}
	})
	t.Run("per_stream", func(t *testing.T) {
		seq.Store(0)
		var out bytes.Buffer
		rep := execute(config{mode: "dl", label: "ps", n: 2, dlSecs: 1, dlURL: srv.URL + "/paced", dlPar: []int{4}}, &out)
		if ps := rep.DL[0].PerStreamKBs; rep.DL[0].Failures != 0 || ps.Count != 8 || ps.Max <= ps.Min*3 || !strings.Contains(out.String(), "每流最低") {
			t.Fatalf("每流差异未体现: dl=%+v out=%s", rep.DL[0], out.String())
		}
	})
	t.Run("partial_429", func(t *testing.T) {
		seq.Store(0)
		var out bytes.Buffer
		rep := execute(config{mode: "dl", label: "429", n: 1, dlSecs: 2, dlURL: srv.URL + "/429", dlPar: []int{4}}, &out)
		if rep.DL[0].Failures != 1 || rep.DL[0].AggKBs.Count != 0 || rep.DL[0].PerStreamKBs.Count != 0 || !strings.Contains(rep.DL[0].FirstError, "429") {
			t.Fatalf("部分 429 应整轮判失败并记原因: %+v", rep.DL[0])
		}
	})
}

func TestScorecardWeb(t *testing.T) {
	var newConns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		if r.URL.Path == "/final" {
			t.Errorf("不应跟随重定向到 /final")
		}
		_, _ = w.Write([]byte("ok"))
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	for _, tc := range []struct {
		name, path string
		wantStatus int
	}{{"200", "/index.html", 200}, {"302_no_redirect", "/start", 302}} {
		t.Run(tc.name, func(t *testing.T) {
			newConns.Store(0)
			var out bytes.Buffer
			rep := execute(config{mode: "web", label: tc.name, n: 3, webURLs: []string{srv.URL + tc.path}}, &out)
			if w := rep.Web[0]; w.Failures != 0 || w.LastStatus != tc.wantStatus || newConns.Load() != 3 || w.TLSms.Max != 0 || w.Totalms.Count != 3 || w.TTFBms.Count != 3 {
				t.Fatalf("%s 统计异常: conns=%d w=%+v", tc.name, newConns.Load(), w)
			}
		})
	}
}

func TestScorecardStream(t *testing.T) {
	const secret = "super-secret-xyz"
	t.Setenv("SC_TEST_AUTH", "Bearer "+secret)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fl := w.(http.Flusher)
		for i := 0; i < 5; i++ {
			_, _ = fmt.Fprintf(w, "data: chunk-%d\n\n", i)
			fl.Flush()
			time.Sleep(25 * time.Millisecond)
		}
	}))
	defer srv.Close()
	cfg := config{mode: "stream", label: "s", n: 2, dlSecs: 15, dlParRaw: "1", dlPar: []int{1}, streamURL: srv.URL + "/chat?key=leak", streamMethod: "GET", streamEnv: "SC_TEST_AUTH"}
	if err := prepareConfig(&cfg, io.Discard); err != nil {
		t.Fatalf("prepareConfig: %v", err)
	}
	var out bytes.Buffer
	rep := execute(cfg, &out)
	if rep.Stream == nil || rep.Stream.Failures != 0 || rep.Stream.FirstError != "" || len(rep.Stream.Chunks) != 2 || rep.Stream.Chunks[0] != 5 || rep.Stream.FirstChunk.Min < rep.Stream.TTFBms.Min || rep.Stream.ChunkGapms.P50 < 10 {
		t.Fatalf("stream 指标异常: %+v", rep.Stream)
	}
	rawJSON, _ := json.Marshal(rep)
	if strings.Contains(out.String()+string(rawJSON), secret) || strings.Contains(string(rawJSON), "key=leak") {
		t.Fatal("输出中泄露了密钥或 query 参数")
	}
}

func TestScorecardProxy(t *testing.T) {
	var httpHits, connectHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			httpHits.Add(1)
			resp, err := http.Get(r.RequestURI)
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			defer func() { _ = resp.Body.Close() }()
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
			return
		}
		connectHits.Add(1)
		up, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		time.Sleep(150 * time.Millisecond)
		cc, rw, herr := w.(http.Hijacker).Hijack()
		if herr != nil {
			_ = up.Close()
			return
		}
		_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = rw.Flush()
		var wg sync.WaitGroup
		wg.Add(2)
		pipe := func(dst io.WriteCloser, src io.Reader) { defer wg.Done(); _, _ = io.Copy(dst, src); _ = dst.Close() }
		go pipe(up, rw)
		go pipe(cc, up)
		wg.Wait()
	}))
	defer proxySrv.Close()
	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")

	t.Run("http", func(t *testing.T) {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("via-proxy")) }))
		defer target.Close()
		var out bytes.Buffer
		rep := execute(config{mode: "web", proxy: proxyAddr, label: "proxy", n: 2, webURLs: []string{target.URL + "/p"}}, &out)
		if httpHits.Load() != 2 || rep.Web[0].DNSms.Max != 0 || rep.Web[0].DNSNote != "由代理解析" || rep.Web[0].Tunnelms.Max != 0 {
			t.Fatalf("HTTP 代理统计异常: hits=%d web=%+v", httpHits.Load(), rep.Web)
		}
	})
	t.Run("https_connect", func(t *testing.T) {
		target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("tls-ok")) }))
		defer target.Close()
		pool := x509.NewCertPool()
		pool.AddCert(target.Certificate())
		var out bytes.Buffer
		rep := execute(config{mode: "web", proxy: proxyAddr, label: "hp", n: 2, webURLs: []string{target.URL + "/tls"}, tlsConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}, &out)
		if w := rep.Web[0]; connectHits.Load() != 2 || w.Failures != 0 || w.LastStatus != 200 || w.Tunnelms.Count != 2 || w.Tunnelms.Min < 120 || w.TLSms.Count != 2 || w.DNSms.Max != 0 || w.DNSNote != "由代理解析" {
			t.Fatalf("CONNECT 隧道统计异常: hits=%d w=%+v", connectHits.Load(), w)
		}
	})
}

func TestPercentileAndSanitizeURL(t *testing.T) {
	if s := summarize([]float64{50, 10, 40, 20, 30}); s.Count != 5 || s.Min != 10 || s.P50 != 30 || s.P95 != 50 || s.Max != 50 {
		t.Fatalf("分位数异常: %+v", s)
	}
	if empty := summarize(nil); empty.Count != 0 || empty.P50 != 0 {
		t.Fatalf("空样本应返回零值: %+v", empty)
	}
	for in, want := range map[string]string{
		"https://user:pass@example.com:8443/v1/chat?token=abc#frag": "https://example.com:8443/v1/chat",
		"http://127.0.0.1:8080/blob?x=1":                            "http://127.0.0.1:8080/blob",
		"://bad":                                                    "",
	} {
		if got := sanitizeURL(in); got != want {
			t.Errorf("sanitizeURL(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestScorecardFirstErrorSanitized(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedURL := "http://" + ln.Addr().String() + "/x?token=SECRET"
	_ = ln.Close()
	var out bytes.Buffer
	rep := execute(config{mode: "all", n: 2, dlSecs: 3, dlURL: closedURL, dlPar: []int{1}, webURLs: []string{closedURL}}, &out)
	srep := execute(config{mode: "stream", n: 2, streamURL: closedURL, streamMethod: "GET"}, &out)
	if rep.Stream == nil || !rep.Stream.Skipped {
		t.Fatalf("mode=all 未设 stream-url 时应 skipped: %+v", rep.Stream)
	}
	for name, f := range map[string]struct {
		c int
		m string
	}{"dl": {rep.DL[0].Failures, rep.DL[0].FirstError}, "web": {rep.Web[0].Failures, rep.Web[0].FirstError}, "stream": {srep.Stream.Failures, srep.Stream.FirstError}} {
		if f.c != 2 || f.m == "" || strings.Contains(f.m, "SECRET") {
			t.Fatalf("%s 失败状态异常: %+v", name, f)
		}
	}
	j1, _ := json.Marshal(rep)
	j2, _ := json.Marshal(srep)
	if strings.Contains(out.String()+string(j1)+string(j2), "SECRET") {
		t.Fatal("错误脱敏失败：输出包含 SECRET")
	}
}

func TestPrepareConfigValidation(t *testing.T) {
	cases := []struct {
		name  string
		mut   func(*config)
		valid bool
	}{
		{"valid", func(*config) {}, true},
		{"n_0", func(c *config) { c.n = 0 }, false}, {"n_21", func(c *config) { c.n = 21 }, false},
		{"dlSecs_2", func(c *config) { c.dlSecs = 2 }, false}, {"dlSecs_61", func(c *config) { c.dlSecs = 61 }, false},
		{"dlPar_0", func(c *config) { c.dlParRaw = "0" }, false}, {"dlPar_9", func(c *config) { c.dlParRaw = "9" }, false},
		{"dlPar_abc", func(c *config) { c.dlParRaw = "abc" }, false}, {"proxy_no_port", func(c *config) { c.proxy = "127.0.0.1" }, false},
		{"stream_DELETE", func(c *config) { c.streamMethod = "DELETE" }, false}, {"stream_no_url", func(c *config) { c.mode, c.streamURL = "stream", "" }, false},
	}
	for _, tc := range cases {
		c := config{mode: "all", n: 5, dlSecs: 15, dlParRaw: "1,4", webRaw: "https://example.com/", streamMethod: "GET"}
		tc.mut(&c)
		if err := prepareConfig(&c, io.Discard); (err == nil) != tc.valid {
			t.Errorf("%s: got err=%v, want valid=%v", tc.name, err, tc.valid)
		}
	}
}

func TestWriteJSONReportError(t *testing.T) {
	err := writeJSONReport(filepath.Join(t.TempDir(), "missing", "out.json"), scorecardReport{})
	if err == nil || strings.Contains(err.Error(), "<nil>") || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("写入失败错误信息异常: %v", err)
	}
}
