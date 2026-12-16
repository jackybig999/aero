// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 带宽测量（ADR-0024）：用本机 httptest 服务器代替测速站，用可编程的网卡计数器代替真实网卡。

// slowServer 慢速读取请求体（让每条上传一直持续到测量结束，相当于“全程在传”）。
func slowServer(t *testing.T, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		buf := make([]byte, 32<<10)
		for {
			if _, err := r.Body.Read(buf); err != nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func fastServer(t *testing.T, code int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(code)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// counters 模拟网卡：tx/rx 按各自的速率（字节/秒）随时间增长，速率可随时改。
type counters struct {
	mu       sync.Mutex
	last     time.Time
	rx, tx   float64
	rxR, txR float64
}

func newCounters(rxRate, txRate float64) *counters {
	return &counters{last: time.Now(), rxR: rxRate, txR: txRate}
}

func (c *counters) set(rxRate, txRate float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advance()
	c.rxR, c.txR = rxRate, txRate
}

func (c *counters) advance() {
	now := time.Now()
	d := now.Sub(c.last).Seconds()
	c.rx += c.rxR * d
	c.tx += c.txR * d
	c.last = now
}

func (c *counters) stats() (uint64, uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advance()
	return uint64(c.rx), uint64(c.tx), nil
}

func quick(url string, c *counters) BWMeasureOptions {
	o := BWMeasureOptions{
		URL: url, Warm: 300 * time.Millisecond, Window: 600 * time.Millisecond,
		Tick: 100 * time.Millisecond, Idle: 300 * time.Millisecond, PerBytes: 200 << 20,
	}
	if c != nil {
		o.Stats = c.stats
	}
	return o
}

// 全程在传：取网卡稳态速率（2.5MB/s = 20 Mbit/s → 90% = 18），而不是各条传输被突发抬高的平均速率。
func TestMeasureUplinkUsesNICSteadyRate(t *testing.T) {
	var hits atomic.Int32
	srv := slowServer(t, &hits)
	c := newCounters(2.5e6*0.08, 2.5e6) // 发送 2.5MB/s，接收约 8%（比真实 ACK 的 2~3% 更多，仍须被 10% 余量容下）
	opt := quick(srv.URL, c)
	opt.Force = true
	got, err := MeasureUplinkMbps(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if got < 17 || got > 19 {
		t.Fatalf("got %d Mbit/s，期望约 18（网卡稳态 2.5MB/s 的 90%%）", got)
	}
	if hits.Load() != int32(bwDefaultStreams) {
		t.Fatalf("上传连接数 %d，期望 %d 条并发", hits.Load(), bwDefaultStreams)
	}
}

// 节点已有流量：拒绝测量，且一个请求都没发出（不拖慢在线用户）。
func TestMeasureUplinkRefusesWhenNodeBusy(t *testing.T) {
	var hits atomic.Int32
	srv := slowServer(t, &hits)
	c := newCounters(0, 1e6) // 8 Mbit/s 的现有流量
	_, err := MeasureUplinkMbps(context.Background(), quick(srv.URL, c))
	if !errors.Is(err, ErrNodeBusy) {
		t.Fatalf("err = %v，期望 ErrNodeBusy", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("拒绝测量时仍发出了 %d 个请求", hits.Load())
	}
}

// 空闲的小流量（<125KB/s，如 keepalive）不算有流量。
func TestMeasureUplinkAllowsTinyBackgroundTraffic(t *testing.T) {
	srv := fastServer(t, 200)
	c := newCounters(20e3, 20e3)
	if _, err := MeasureUplinkMbps(context.Background(), quick(srv.URL, c)); err != nil {
		t.Fatalf("小流量不应拒绝：%v", err)
	}
}

// 测量期间有用户上线（接收流量突增，发送不变）：立即中止并停掉全部上传，耗时远小于完整测量。
func TestMeasureUplinkAbortsWhenUserComesOnline(t *testing.T) {
	var hits atomic.Int32
	srv := slowServer(t, &hits)
	c := newCounters(0, 0)
	opt := quick(srv.URL, c)
	opt.Window = 3 * time.Second // 完整测量要 3.3s 以上；中止应在 ~0.5s 内
	go func() {
		time.Sleep(500 * time.Millisecond) // 过了空闲检查、传输开始后
		c.set(2e6, 0)                      // 突然有 2MB/s 的接收流量
	}()
	start := time.Now()
	_, err := MeasureUplinkMbps(context.Background(), opt)
	if !errors.Is(err, ErrBusyDuringMeasure) {
		t.Fatalf("err = %v，期望 ErrBusyDuringMeasure", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("中止太慢：%v", d)
	}
}

// 测速站返回错误状态码：结果没有意义。
func TestMeasureUplinkRejectsHTTPErrors(t *testing.T) {
	for _, code := range []int{302, 403, 404, 500} {
		srv := fastServer(t, code)
		opt := quick(srv.URL, nil)
		opt.PerBytes = 256 << 10 // 请求体小，响应码在测量窗口内一定到达（慢速 CI 机器上传不完 200MB 时会没有响应，被当成超时可用）
		opt.Stats = func() (uint64, uint64, error) { return 0, 0, errors.New("n/a") }
		opt.Client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		if _, err := MeasureUplinkMbps(context.Background(), opt); !errors.Is(err, ErrMeasureFailed) {
			t.Errorf("HTTP %d: err = %v，期望 ErrMeasureFailed", code, err)
		}
	}
}

// 快链路（传输在统计窗口前就结束）：用各条传输自己的平均速率；读不到网卡计数时只告警、仍可测量。
func TestMeasureUplinkFastLinkAndNoNICCounters(t *testing.T) {
	srv := fastServer(t, 200)
	var warned atomic.Bool
	opt := quick(srv.URL, nil)
	opt.PerBytes = 4 << 20
	opt.Stats = func() (uint64, uint64, error) { return 0, 0, errors.New("no counters") }
	opt.Logf = func(f string, a ...any) { warned.Store(true) }
	start := time.Now()
	got, err := MeasureUplinkMbps(context.Background(), opt)
	if err != nil || got < 10 {
		t.Fatalf("got %d, err %v：本机回环应测出很高的速率", got, err)
	}
	if !warned.Load() {
		t.Error("读不到网卡计数时应告警")
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("快链路不应等满统计窗口之外的时间：%v", time.Since(start))
	}
}

// 网卡计数器被重置（后一次读数更小）的那个周期直接跳过，不能被当成巨大的接收流量而误中止。
func TestMeasureUplinkIgnoresCounterReset(t *testing.T) {
	var hits atomic.Int32
	srv := slowServer(t, &hits)
	var n atomic.Int64
	opt := quick(srv.URL, nil)
	opt.Force = true
	opt.Stats = func() (uint64, uint64, error) {
		i := n.Add(1)
		if i >= 4 { // 第 4 次读数起计数器被重置，从 0 重新累加（发送 250KB/读、接收约 3%）
			j := uint64(i - 3)
			return j * 7_500, j * 250_000, nil
		}
		return uint64(i) * 7_500, uint64(i) * 250_000, nil
	}
	if _, err := MeasureUplinkMbps(context.Background(), opt); err != nil {
		t.Fatalf("计数器重置不应导致失败：%v", err)
	}
}

// 4 条上传必须是 4 条 TCP 连接：默认只用 HTTP/1.1，不让 HTTP/2 把它们复用成一条（服务端同时支持 h2，客户端不得协商到它）。
func TestMeasureUplinkUsesOneConnectionPerStream(t *testing.T) {
	var conns, h2 atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 {
			h2.Add(1)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(200)
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.EnableHTTP2 = true // 服务端支持 h2：如果客户端不禁用，4 条上传会复用一条连接
	srv.StartTLS()
	t.Cleanup(srv.Close)
	opt := quick(srv.URL, nil)
	opt.PerBytes = 1 << 20
	opt.Stats = func() (uint64, uint64, error) { return 0, 0, errors.New("n/a") }
	// 默认 Client 的证书校验会拒绝测试证书：复用默认 Transport 的 HTTP/1.1 设置，只加上信任测试 CA
	opt.Client = nil
	opt.defaults()
	tr := opt.Client.Transport.(*http.Transport)
	tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
	if _, err := MeasureUplinkMbps(context.Background(), opt); err != nil {
		t.Fatal(err)
	}
	if h2.Load() != 0 {
		t.Fatalf("%d 个请求走了 HTTP/2：4 条上传会复用同一条 TCP 连接，在有时延或丢包的链路上测低", h2.Load())
	}
	if got := conns.Load(); got != int32(bwDefaultStreams) {
		t.Fatalf("TCP 连接数 %d，期望 %d（每条上传各用一条）", got, bwDefaultStreams)
	}
}
