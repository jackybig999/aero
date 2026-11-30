// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// 基准记分卡工具（仅诊断，不进发布）：对照系统默认路由与本机代理测速，输出表格与脱敏 JSON。
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	toolVersion      = "1.0.0"
	percentileMethod = "nearest-rank"
	chunkDef         = "每次 resp.Body.Read 返回的非空数据块（32KiB 缓冲）"
	dlBufBytes       = 32 * 1024
	maxBodyFileBytes = 1 << 20
	maxPar           = 8
)

type config struct {
	mode, proxy, label, outPath           string
	n, dlSecs                             int
	dlURL, dlParRaw, webRaw               string
	dlPar                                 []int
	webURLs                               []string
	streamURL, streamMethod               string
	streamBodyFile, streamEnv, streamAuth string
	streamBody                            []byte
	tlsConfig                             *tls.Config
}

type statSum struct {
	Count int     `json:"count"`
	P50   float64 `json:"p50"`
	P95   float64 `json:"p95"`
	Min   float64 `json:"min"`
	Max   float64 `json:"max"`
}

type dlParReport struct {
	Par          int         `json:"par"`
	Failures     int         `json:"failures"`
	FirstError   string      `json:"first_error,omitempty"`
	AggKBs       statSum     `json:"agg_kbs"`
	PerStreamKBs statSum     `json:"per_stream_kbs"`
	SamplesKBs   []float64   `json:"samples_agg_kbs,omitempty"`
	CurvesKBs    [][]float64 `json:"curves_kbs,omitempty"`
}

type webSiteReport struct {
	URL        string    `json:"url"`
	DNSNote    string    `json:"dns_note,omitempty"`
	LastStatus int       `json:"last_status,omitempty"`
	Failures   int       `json:"failures"`
	FirstError string    `json:"first_error,omitempty"`
	DNSms      statSum   `json:"dns_ms"`
	Connms     statSum   `json:"conn_ms"`
	Tunnelms   statSum   `json:"tunnel_ms"`
	TLSms      statSum   `json:"tls_ms"`
	TTFBms     statSum   `json:"ttfb_ms"`
	Totalms    statSum   `json:"total_ms"`
	Samples    []float64 `json:"samples_total_ms,omitempty"`
}

type streamReport struct {
	URL        string  `json:"url,omitempty"`
	Skipped    bool    `json:"skipped"`
	Reason     string  `json:"reason,omitempty"`
	Failures   int     `json:"failures"`
	FirstError string  `json:"first_error,omitempty"`
	TTFBms     statSum `json:"ttfb_ms"`
	FirstChunk statSum `json:"first_chunk_ms"`
	ChunkGapms statSum `json:"chunk_gap_ms"`
	Totalms    statSum `json:"total_ms"`
	Chunks     []int   `json:"chunks,omitempty"`
}

type scorecardReport struct {
	Meta struct {
		Time             string `json:"time"`
		GOOS             string `json:"goos"`
		Label            string `json:"label"`
		ProxyEnabled     bool   `json:"proxy_enabled"`
		N                int    `json:"n"`
		Version          string `json:"version"`
		PercentileMethod string `json:"percentile_method"`
		ChunkDef         string `json:"chunk_def"`
	} `json:"meta"`
	DL     []dlParReport   `json:"dl,omitempty"`
	Web    []webSiteReport `json:"web,omitempty"`
	Stream *streamReport   `json:"stream,omitempty"`
}

func main() {
	var c config
	flag.StringVar(&c.mode, "mode", "all", "运行模式: dl|web|stream|all")
	flag.StringVar(&c.proxy, "proxy", "", "HTTP CONNECT 代理 host:port（留空走系统默认路由）")
	flag.StringVar(&c.label, "label", "", "输出标签（默认 direct 或 proxy）")
	flag.IntVar(&c.n, "n", 5, "每项重复次数（1-20）")
	flag.StringVar(&c.outPath, "out", "", "可选 JSON 结果输出路径")
	flag.StringVar(&c.dlURL, "dl-url", "https://speed.cloudflare.com/__down?bytes=50000000", "下载测速 URL")
	flag.StringVar(&c.dlParRaw, "dl-par", "1,4", "下载并发流列表（逗号分隔，每值 1-8）")
	flag.IntVar(&c.dlSecs, "dl-secs", 15, "单轮下载最长秒数（3-60）")
	flag.StringVar(&c.webRaw, "web-urls", "https://www.wikipedia.org/,https://github.com/,https://www.cloudflare.com/,https://www.apple.com/,https://www.bbc.co.uk/", "网页测试 URL 列表")
	flag.StringVar(&c.streamURL, "stream-url", "", "AI 流式测速 URL（mode=stream 必填）")
	flag.StringVar(&c.streamMethod, "stream-method", "GET", "流式请求方法: GET|POST")
	flag.StringVar(&c.streamBodyFile, "stream-body-file", "", "可选 POST 请求体文件路径")
	flag.StringVar(&c.streamEnv, "stream-auth-env", "", "读取完整 Authorization 头值（如 Bearer sk-...）的环境变量名")
	flag.Parse()
	if err := prepareConfig(&c, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	rep := execute(c, os.Stderr)
	if c.outPath != "" {
		if err := writeJSONReport(c.outPath, rep); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}

func writeJSONReport(path string, rep scorecardReport) error {
	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化 JSON 失败: %w", err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		return fmt.Errorf("写入 JSON 失败: %w", err)
	}
	return nil
}

func prepareConfig(c *config, warnOut io.Writer) error {
	if !slices.Contains([]string{"dl", "web", "stream", "all"}, c.mode) || c.n < 1 || c.n > 20 || c.dlSecs < 3 || c.dlSecs > 60 {
		return errors.New("参数越界（-mode dl|web|stream|all，-n 1..20，-dl-secs 3..60）")
	}
	if c.proxy = strings.TrimSpace(c.proxy); c.proxy != "" {
		host, portStr, err := net.SplitHostPort(c.proxy)
		p, perr := strconv.Atoi(portStr)
		if err != nil || perr != nil || p < 1 || p > 65535 || host == "" {
			return fmt.Errorf("无效 -proxy（需 host:port）: %s", c.proxy)
		}
		if ip := net.ParseIP(host); !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
			fmt.Fprintf(warnOut, "警告: 代理不在本机 (%s)\n", c.proxy)
		}
	}
	c.label = cmp.Or(c.label, map[bool]string{false: "direct", true: "proxy"}[c.proxy != ""])
	for _, s := range strings.Split(c.dlParRaw, ",") {
		v, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || v < 1 || v > maxPar {
			return fmt.Errorf("无效 -dl-par 项 %q（需 1..%d）", s, maxPar)
		}
		c.dlPar = append(c.dlPar, v)
	}
	for _, s := range strings.Split(c.webRaw, ",") {
		if u := strings.TrimSpace(s); u != "" {
			c.webURLs = append(c.webURLs, u)
		}
	}
	c.streamURL, c.streamMethod = strings.TrimSpace(c.streamURL), strings.ToUpper(strings.TrimSpace(c.streamMethod))
	if c.streamMethod != http.MethodGet && c.streamMethod != http.MethodPost {
		return fmt.Errorf("无效 -stream-method: %s", c.streamMethod)
	}
	if c.mode == "stream" && c.streamURL == "" {
		return errors.New("-mode stream 需要提供 -stream-url")
	}
	if c.streamBodyFile != "" {
		f, err := os.Open(c.streamBodyFile)
		if err != nil {
			return fmt.Errorf("读取 -stream-body-file 失败: %w", err)
		}
		data, rerr := io.ReadAll(io.LimitReader(f, maxBodyFileBytes+1))
		_ = f.Close()
		if rerr != nil || len(data) > maxBodyFileBytes {
			return errors.New("-stream-body-file 读取失败或超过 1MiB")
		}
		c.streamBody = data
	}
	if envName := strings.TrimSpace(c.streamEnv); envName != "" {
		if c.streamAuth = os.Getenv(envName); c.streamAuth == "" {
			return fmt.Errorf("环境变量 %s 未设置或为空", envName)
		}
	}
	return nil
}

func execute(c config, out io.Writer) scorecardReport {
	var rep scorecardReport
	rep.Meta.Time, rep.Meta.GOOS, rep.Meta.Label = time.Now().Format(time.RFC3339), runtime.GOOS, c.label
	rep.Meta.ProxyEnabled, rep.Meta.N, rep.Meta.Version = c.proxy != "", c.n, toolVersion
	rep.Meta.PercentileMethod, rep.Meta.ChunkDef = percentileMethod, chunkDef
	if c.mode == "dl" || c.mode == "all" {
		rep.DL = runDL(c, out)
	}
	if c.mode == "web" || c.mode == "all" {
		rep.Web = runWeb(c, out)
	}
	if c.mode == "stream" || c.mode == "all" {
		sr := runStream(c, out)
		rep.Stream = &sr
	}
	return rep
}

func sanitizeURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.User = nil
	u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = "", false, "", ""
	return u.String()
}

func sanitizeError(err error, secrets ...string) string {
	if err == nil {
		return ""
	}
	for ue := (*url.Error)(nil); errors.As(err, &ue) && ue.Err != nil; err, ue = ue.Err, nil {
	}
	msg := strings.TrimSpace(strings.ReplaceAll(err.Error(), "\n", " "))
	for _, s := range secrets {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		msg = strings.ReplaceAll(msg, s, cmp.Or(sanitizeURL(s), "[redacted]"))
		if u, perr := url.Parse(s); perr == nil {
			pw, _ := u.User.Password()
			for _, p := range []string{u.RawQuery, u.Fragment, u.User.Username(), pw} {
				if p != "" {
					msg = strings.ReplaceAll(msg, p, "[redacted]")
				}
			}
		} else if i := strings.IndexByte(s, '?'); i >= 0 && i+1 < len(s) {
			msg = strings.ReplaceAll(msg, s[i+1:], "[redacted]")
		}
	}
	if len(msg) > 200 {
		return msg[:200]
	}
	return msg
}

func addFail(fails *int, firstErr *string, msg string) {
	*fails++
	*firstErr = cmp.Or(*firstErr, msg)
}

func printFail(out io.Writer, tag string, fails int, firstErr string) {
	if fails > 0 && firstErr != "" {
		fmt.Fprintf(out, "  └─ 首次失败%s: %s\n", tag, firstErr)
	}
}

// summarize 使用最近秩法（nearest-rank，idx = ceil(p*N)-1）计算分位数；样本空返回全零。
func summarize(samples []float64) statSum {
	if len(samples) == 0 {
		return statSum{}
	}
	s := slices.Clone(samples)
	slices.Sort(s)
	pick := func(p float64) float64 {
		return math.Round(s[min(max(int(math.Ceil(p*float64(len(s))))-1, 0), len(s)-1)]*100) / 100
	}
	return statSum{Count: len(s), P50: pick(0.50), P95: pick(0.95), Min: math.Round(s[0]*100) / 100, Max: math.Round(s[len(s)-1]*100) / 100}
}

func newHTTPClient(proxyAddr string, disableKeepAlives bool, tlsCfg *tls.Config) (*http.Client, func()) {
	tr := &http.Transport{
		DisableKeepAlives: disableKeepAlives, TLSHandshakeTimeout: 10 * time.Second,
		DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, TLSClientConfig: tlsCfg,
	}
	if proxyAddr != "" {
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr})
	}
	return &http.Client{Transport: tr}, tr.CloseIdleConnections
}

func msSince(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000 }

func runDL(c config, out io.Writer) []dlParReport {
	fmt.Fprintf(out, "\n[dl] label=%s url=%s n=%d secs=%d\n%-5s %-8s %-9s %-9s %-9s %-9s %-9s %-9s %s\n",
		c.label, sanitizeURL(c.dlURL), c.n, c.dlSecs, "并发", "成功/总", "聚合P50", "聚合P95", "最小", "最大", "每流P50", "每流最低", "首轮逐秒(KB/s)")
	var reports []dlParReport
	for _, par := range c.dlPar {
		r := dlParReport{Par: par}
		var perS []float64
		for i := 0; i < c.n; i++ {
			if agg, perRates, curve, errMsg := runSingleDL(c, par); errMsg != "" {
				addFail(&r.Failures, &r.FirstError, errMsg)
			} else {
				r.SamplesKBs, perS, r.CurvesKBs = append(r.SamplesKBs, agg), append(perS, perRates...), append(r.CurvesKBs, curve)
			}
		}
		r.AggKBs, r.PerStreamKBs = summarize(r.SamplesKBs), summarize(perS)
		curveStr := "-"
		if len(r.CurvesKBs) > 0 && len(r.CurvesKBs[0]) > 0 {
			ps := make([]string, len(r.CurvesKBs[0]))
			for i, v := range r.CurvesKBs[0] {
				ps[i] = fmt.Sprintf("%.0f", v)
			}
			curveStr = strings.Join(ps, ",")
		}
		fmt.Fprintf(out, "%-5d %-8s %-9.1f %-9.1f %-9.1f %-9.1f %-9.1f %-9.1f %s\n",
			par, fmt.Sprintf("%d/%d", c.n-r.Failures, c.n), r.AggKBs.P50, r.AggKBs.P95, r.AggKBs.Min, r.AggKBs.Max, r.PerStreamKBs.P50, r.PerStreamKBs.Min, curveStr)
		printFail(out, fmt.Sprintf("(par=%d)", par), r.Failures, r.FirstError)
		reports = append(reports, r)
	}
	return reports
}

func runSingleDL(c config, par int) (float64, []float64, []float64, string) {
	client, cleanup := newHTTPClient(c.proxy, false, c.tlsConfig)
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(c.dlSecs)*time.Second)
	defer cancel()
	perRates := make([]float64, par)
	var totalBytes, got2xx, okCount atomic.Int64
	var errMu sync.Mutex
	var firstErr string
	failStream := func(msg string) { errMu.Lock(); firstErr = cmp.Or(firstErr, msg); errMu.Unlock(); cancel() }
	var curve []float64
	stopC, doneC := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(doneC)
		tk := time.NewTicker(time.Second)
		defer tk.Stop()
		for prev, last := int64(0), time.Now(); ; {
			select {
			case <-stopC:
				return
			case now := <-tk.C:
				cur := totalBytes.Load()
				curve = append(curve, math.Round(float64(cur-prev)/1024/max(now.Sub(last).Seconds(), 0.001)*10)/10)
				prev, last = cur, now
			}
		}
	}()
	var wg sync.WaitGroup
	wg.Add(par)
	t0 := time.Now()
	for i := 0; i < par; i++ {
		idx := i
		go func() {
			defer wg.Done()
			st0 := time.Now()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.dlURL, nil)
			if err != nil {
				failStream(sanitizeError(err, c.dlURL))
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				failStream(sanitizeError(err, c.dlURL))
				return
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				failStream(fmt.Sprintf("HTTP %d", resp.StatusCode))
				return
			}
			got2xx.Add(1)
			buf, sBytes := make([]byte, dlBufBytes), int64(0)
			for {
				nr, rerr := resp.Body.Read(buf)
				sBytes += int64(nr)
				totalBytes.Add(int64(nr))
				if rerr != nil {
					if errors.Is(rerr, io.EOF) || ctx.Err() != nil {
						perRates[idx] = float64(sBytes) / 1024 / max(time.Since(st0).Seconds(), 0.001)
						okCount.Add(1)
					} else {
						failStream(sanitizeError(rerr, c.dlURL))
					}
					return
				}
			}
		}()
	}
	wg.Wait()
	close(stopC)
	<-doneC
	if int(okCount.Load()) < par {
		errMu.Lock()
		fe := firstErr
		errMu.Unlock()
		if g := got2xx.Load(); par > 1 && g < int64(par) {
			sfx := ""
			if fe != "" {
				sfx = " (" + fe + ")"
			}
			return 0, nil, nil, fmt.Sprintf("only %d/%d streams got 2xx%s", g, par, sfx)
		}
		return 0, nil, nil, cmp.Or(fe, "stream read failed")
	}
	return float64(totalBytes.Load()) / 1024 / max(time.Since(t0).Seconds(), 0.001), perRates, curve, ""
}

func runWeb(c config, out io.Writer) []webSiteReport {
	fmt.Fprintf(out, "\n[web] 注：仅测主文档耗时近似（非浏览器首屏渲染）；不跟随重定向（需测最终页请填最终 URL）；每次建新连接；http TLS=0；隧道仅经代理访问 https 有值；TTFB 起点为请求开始（含 DNS/连接/隧道/TLS）\n%-34s %-7s %-6s %-8s %-8s %-8s %-8s %-8s %-8s %s\n",
		"URL", "成功/总", "状态", "DNS_P50", "TCP_P50", "隧道P50", "TLS_P50", "TTFB_P50", "总P50(ms)", "说明")
	var reports []webSiteReport
	for _, rawURL := range c.webURLs {
		wr := webSiteReport{URL: sanitizeURL(rawURL)}
		if c.proxy != "" {
			wr.DNSNote = "由代理解析"
		}
		var dnsS, connS, tunS, tlsS, ttfbS []float64
		for i := 0; i < c.n; i++ {
			dns, conn, tun, tlsMs, ttfb, tot, st, errMsg := runSingleWeb(c, rawURL)
			if st > 0 {
				wr.LastStatus = st
			}
			if errMsg != "" {
				addFail(&wr.Failures, &wr.FirstError, errMsg)
			} else {
				dnsS, connS, tunS, tlsS, ttfbS, wr.Samples = append(dnsS, dns), append(connS, conn), append(tunS, tun), append(tlsS, tlsMs), append(ttfbS, ttfb), append(wr.Samples, tot)
			}
		}
		wr.DNSms, wr.Connms, wr.Tunnelms, wr.TLSms, wr.TTFBms, wr.Totalms = summarize(dnsS), summarize(connS), summarize(tunS), summarize(tlsS), summarize(ttfbS), summarize(wr.Samples)
		stStr := "-"
		if wr.LastStatus > 0 {
			stStr = strconv.Itoa(wr.LastStatus)
		}
		fmt.Fprintf(out, "%-34s %-7s %-6s %-8.1f %-8.1f %-8.1f %-8.1f %-8.1f %-8.1f %s\n",
			wr.URL, fmt.Sprintf("%d/%d", c.n-wr.Failures, c.n), stStr, wr.DNSms.P50, wr.Connms.P50, wr.Tunnelms.P50, wr.TLSms.P50, wr.TTFBms.P50, wr.Totalms.P50, wr.DNSNote)
		printFail(out, "", wr.Failures, wr.FirstError)
		reports = append(reports, wr)
	}
	return reports
}

func runSingleWeb(c config, rawURL string) (dns, conn, tunnelMs, tlsMs, ttfb, total float64, status int, errMsg string) {
	client, cleanup := newHTTPClient(c.proxy, true, c.tlsConfig)
	defer cleanup()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	u, uerr := url.Parse(strings.TrimSpace(rawURL))
	isProxyHTTPS := c.proxy != "" && uerr == nil && strings.EqualFold(u.Scheme, "https")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var mu sync.Mutex
	var dnsAt, connAt, connDoneAt, tlsAt, reqAt time.Time
	mark := func(p *time.Time) { mu.Lock(); *p = time.Now(); mu.Unlock() }
	done := func(at *time.Time, ok bool, dst *float64) {
		mu.Lock()
		if ok && !at.IsZero() {
			*dst = msSince(*at)
		}
		mu.Unlock()
	}
	tr := &httptrace.ClientTrace{
		DNSStart:     func(httptrace.DNSStartInfo) { mark(&dnsAt) },
		DNSDone:      func(httptrace.DNSDoneInfo) { done(&dnsAt, c.proxy == "", &dns) },
		ConnectStart: func(_, _ string) { mark(&connAt) },
		ConnectDone: func(_, _ string, e error) {
			mu.Lock()
			if e == nil && !connAt.IsZero() {
				connDoneAt = time.Now()
				conn = float64(connDoneAt.Sub(connAt).Microseconds()) / 1000
			}
			mu.Unlock()
		},
		TLSHandshakeStart: func() {
			mu.Lock()
			tlsAt = time.Now()
			if isProxyHTTPS && !connDoneAt.IsZero() {
				tunnelMs = float64(tlsAt.Sub(connDoneAt).Microseconds()) / 1000
			}
			mu.Unlock()
		},
		TLSHandshakeDone:     func(_ tls.ConnectionState, e error) { done(&tlsAt, e == nil, &tlsMs) },
		GotFirstResponseByte: func() { done(&reqAt, true, &ttfb) },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, tr), http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, 0, 0, 0, 0, 0, 0, sanitizeError(err, rawURL)
	}
	reqAt = time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, 0, 0, 0, 0, 0, sanitizeError(err, rawURL)
	}
	defer func() { _ = resp.Body.Close() }()
	status = resp.StatusCode
	if _, rerr := io.Copy(io.Discard, resp.Body); status < 200 || status >= 400 {
		return 0, 0, 0, 0, 0, 0, status, fmt.Sprintf("HTTP %d", status)
	} else if rerr != nil {
		return 0, 0, 0, 0, 0, 0, status, sanitizeError(rerr, rawURL)
	}
	tot := msSince(reqAt)
	mu.Lock()
	defer mu.Unlock()
	return dns, conn, tunnelMs, tlsMs, ttfb, tot, status, ""
}

func runStream(c config, out io.Writer) streamReport {
	if c.streamURL == "" {
		fmt.Fprintln(out, "\n[stream] skipped（未提供 -stream-url）")
		return streamReport{Skipped: true, Reason: "no -stream-url"}
	}
	sr := streamReport{URL: sanitizeURL(c.streamURL)}
	var ttfbs, firsts, gaps, totals []float64
	for i := 0; i < c.n; i++ {
		if ttfb, first, gs, tot, chs, errMsg := runSingleStream(c); errMsg != "" {
			addFail(&sr.Failures, &sr.FirstError, errMsg)
		} else {
			ttfbs, firsts, totals, gaps, sr.Chunks = append(ttfbs, ttfb), append(firsts, first), append(totals, tot), append(gaps, gs...), append(sr.Chunks, chs)
		}
	}
	sr.TTFBms, sr.FirstChunk, sr.ChunkGapms, sr.Totalms = summarize(ttfbs), summarize(firsts), summarize(gaps), summarize(totals)
	fmt.Fprintf(out, "\n[stream] url=%s 成功=%d/%d TTFB_P50=%.1fms 首块P50=%.1fms 块间隔P50/P95/Max=%.1f/%.1f/%.1fms 总耗时P50=%.1fms\n",
		sr.URL, c.n-sr.Failures, c.n, sr.TTFBms.P50, sr.FirstChunk.P50, sr.ChunkGapms.P50, sr.ChunkGapms.P95, sr.ChunkGapms.Max, sr.Totalms.P50)
	printFail(out, "", sr.Failures, sr.FirstError)
	return sr
}

func runSingleStream(c config) (ttfb, first float64, gaps []float64, total float64, chunks int, errMsg string) {
	client, cleanup := newHTTPClient(c.proxy, true, c.tlsConfig)
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var body io.Reader
	if len(c.streamBody) > 0 {
		body = bytes.NewReader(c.streamBody)
	}
	var mu sync.Mutex
	var reqAt, prev time.Time
	tr := &httptrace.ClientTrace{GotFirstResponseByte: func() { mu.Lock(); ttfb = msSince(reqAt); mu.Unlock() }}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, tr), c.streamMethod, c.streamURL, body)
	if err != nil {
		return 0, 0, nil, 0, 0, sanitizeError(err, c.streamURL, c.streamAuth)
	}
	if c.streamAuth != "" {
		req.Header.Set("Authorization", c.streamAuth)
	}
	if len(c.streamBody) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	reqAt = time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, nil, 0, 0, sanitizeError(err, c.streamURL, c.streamAuth)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, 0, nil, 0, 0, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	buf := make([]byte, dlBufBytes)
	for {
		nr, rerr := resp.Body.Read(buf)
		if nr > 0 {
			now := time.Now()
			if chunks == 0 {
				first = msSince(reqAt)
			} else {
				gaps = append(gaps, float64(now.Sub(prev).Microseconds())/1000)
			}
			prev, chunks = now, chunks+1
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				if chunks == 0 {
					return 0, 0, nil, 0, 0, "empty response body"
				}
				mu.Lock()
				t := ttfb
				mu.Unlock()
				return t, first, gaps, msSince(reqAt), chunks, ""
			}
			return 0, 0, nil, 0, 0, sanitizeError(rerr, c.streamURL, c.streamAuth)
		}
	}
}
