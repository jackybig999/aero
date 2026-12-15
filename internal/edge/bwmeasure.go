// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// 节点出口带宽测量（ADR-0024，`aero-edge bw measure`）：服务端自带，不依赖安装脚本。
//
// 思路与约束：
//   - 只测上行：代理的下行与上行载荷最后都从 VPS 网卡发出，出口带宽才是瓶颈。
//   - 很多 VPS 的限速是“先放行一小段突发、之后限到套餐带宽”，所以不取传输的平均速率，
//     而是采样网卡发送字节，只统计第 warm~warm+window 段（跳过突发）；传输在窗口结束前就结束的快链路
//     （没有限速可看）才用各条传输自己的平均速率相加。
//   - 不拖慢在线用户：开始前先确认节点空闲；测量期间每个采样周期检查接收流量，出现测量自己解释不了的量
//     （上传流的 ACK 约占发送量的 2~3%，阈值取发送量的 10% 加 125KB/s）说明有用户上线，立即中止。
//     注意：阈值有固定的 125KB/s 余量，百兆以上链路上小于该余量的用户流量不会触发中止；开始前的 3 秒空闲
//     检查只看平均值，间歇流量可能绕过，靠测量期间每个周期的检查兜底。

// 默认参数。
const (
	bwDefaultURL      = "https://speed.cloudflare.com/__up"
	bwDefaultStreams  = 4
	bwDefaultPerBytes = 50_000_000 // 每条上传最多发送的字节数（4 条共 200MB 上限）
	bwDefaultWarm     = 3 * time.Second
	bwDefaultWindow   = 7 * time.Second
	bwDefaultTick     = time.Second
	bwDefaultIdle     = 3 * time.Second
	bwIdleLimitBps    = 125_000 // 空闲判定：收发合计超过 125KB/s（≈1 Mbit/s）视为节点有流量
	bwBusyBaseBps     = 125_000 // 测量期间允许的额外接收流量（再加发送量的 10% 作为 ACK 余量）
)

var (
	// ErrNodeBusy 表示测量开始前节点已有流量，为不拖慢在线用户而拒绝测量。
	ErrNodeBusy = errors.New("node has traffic; measuring now would slow online users")
	// ErrBusyDuringMeasure 表示测量期间出现了测量自己解释不了的流量（有用户上线），已立即中止。
	ErrBusyDuringMeasure = errors.New("other traffic appeared during the measurement (a user came online); aborted")
	// ErrMeasureFailed 表示没有得到可用的速率（测速站不可达或返回错误）。
	ErrMeasureFailed = errors.New("measurement failed (speed test server unreachable or returned an error)")
)

// BWMeasureOptions 是测量参数；零值取默认。Stats 与 Client 可注入（测试用）。
type BWMeasureOptions struct {
	URL      string
	Streams  int
	PerBytes int64
	Warm     time.Duration // 跳过的起步段（含突发）
	Window   time.Duration // 统计窗口
	Tick     time.Duration // 采样与忙碌检查周期
	Idle     time.Duration // 开始前的空闲采样时长
	Force    bool          // 跳过空闲检查（测量期间的中止保护仍然有效）
	// Stats 返回默认网卡累计的接收与发送字节；nil 时用系统网卡。读不到时返回错误：此时没有保护，只告警。
	Stats  func() (rx, tx uint64, err error)
	Client *http.Client
	Logf   func(format string, args ...any)
}

func (o *BWMeasureOptions) defaults() {
	if o.URL == "" {
		o.URL = bwDefaultURL
	}
	if o.Streams <= 0 {
		o.Streams = bwDefaultStreams
	}
	if o.PerBytes <= 0 {
		o.PerBytes = bwDefaultPerBytes
	}
	if o.Warm <= 0 {
		o.Warm = bwDefaultWarm
	}
	if o.Window <= 0 {
		o.Window = bwDefaultWindow
	}
	if o.Tick <= 0 {
		o.Tick = bwDefaultTick
	}
	if o.Idle <= 0 {
		o.Idle = bwDefaultIdle
	}
	if o.Stats == nil {
		o.Stats = nicStats
	}
	if o.Client == nil {
		// 不走环境里的代理；只用 HTTP/1.1：HTTP/2 会让 4 条上传复用同一条 TCP 连接，在有时延或丢包的链路上测低
		o.Client = &http.Client{Transport: &http.Transport{
			Proxy: nil, DisableCompression: true, ForceAttemptHTTP2: false,
			TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
		}}
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
}

// zeroReader 产生至多 n 字节的零，并统计已交给传输层的字节数。
type zeroReader struct {
	left int64
	sent *atomic.Int64
}

func (z *zeroReader) Read(p []byte) (int, error) {
	if z.left <= 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > z.left {
		n = z.left
	}
	clear(p[:n])
	z.left -= n
	z.sent.Add(n)
	return int(n), nil
}

// bwStream 是一条上传的结果。
type bwStream struct {
	sent     atomic.Int64
	status   atomic.Int32 // 0 = 还没有响应（超时或被取消）
	finished atomic.Int64 // 结束时刻（UnixNano），0 = 仍在传
	start    time.Time
}

// MeasureUplinkMbps 测量节点出口带宽，返回建议写入 bw_total_mbps 的值（Mbit/s，实测稳态上行的 90%）。
func MeasureUplinkMbps(ctx context.Context, opt BWMeasureOptions) (int, error) {
	opt.defaults()

	// 1. 开始前确认节点空闲
	if !opt.Force {
		if rx0, tx0, err := opt.Stats(); err != nil {
			opt.Logf("cannot read NIC counters (%v): cannot confirm the node is idle; the test briefly saturates the uplink", err)
		} else {
			select {
			case <-time.After(opt.Idle):
			case <-ctx.Done():
				return 0, ctx.Err()
			}
			if rx1, tx1, err := opt.Stats(); err == nil && rx1 >= rx0 && tx1 >= tx0 {
				bps := float64(rx1-rx0+tx1-tx0) / opt.Idle.Seconds()
				if bps > bwIdleLimitBps {
					return 0, fmt.Errorf("%w (about %.1f Mbit/s)", ErrNodeBusy, bps*8/1e6)
				}
			}
		}
	}

	// 2. 并发上传
	total := opt.Warm + opt.Window
	tctx, cancel := context.WithTimeout(ctx, total+2*time.Second)
	defer cancel()
	streams := make([]*bwStream, opt.Streams)
	var wg sync.WaitGroup
	for i := range streams {
		st := &bwStream{start: time.Now()}
		streams[i] = st
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { st.finished.Store(time.Now().UnixNano()) }()
			req, err := http.NewRequestWithContext(tctx, http.MethodPost, opt.URL, &zeroReader{left: opt.PerBytes, sent: &st.sent})
			if err != nil {
				return
			}
			req.ContentLength = opt.PerBytes
			req.Header.Set("Content-Type", "application/octet-stream")
			resp, err := opt.Client.Do(req)
			if err != nil {
				return // 超时或被取消：已传部分的平均速率仍可用
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
			_ = resp.Body.Close()
			st.status.Store(int32(resp.StatusCode))
		}()
	}
	stop := func() { cancel(); wg.Wait() }

	// 3. 监视：每个周期检查接收流量（有人上线就中止），并记录窗口两端的发送字节
	begin := time.Now()
	var a, b uint64
	var ta, tb, tl time.Time
	var lastTx uint64
	var haveA, haveB bool
	prx, ptx, err := opt.Stats()
	haveStats := err == nil
	if !haveStats {
		opt.Logf("cannot read NIC counters (%v): the abort-on-new-traffic guard is OFF for this run", err)
	}
	ticker := time.NewTicker(opt.Tick)
	defer ticker.Stop()
monitor:
	for {
		select {
		case <-ctx.Done():
			stop()
			return 0, ctx.Err()
		case <-ticker.C:
		}
		el := time.Since(begin)
		if haveStats {
			rx, tx, err := opt.Stats()
			if err == nil && rx >= prx && tx >= ptx { // 计数器回绕或被重置的那个周期直接跳过
				extra := float64(rx-prx) - float64(tx-ptx)/10
				if extra > bwBusyBaseBps*opt.Tick.Seconds() {
					stop()
					return 0, ErrBusyDuringMeasure
				}
				if !haveA && el >= opt.Warm {
					a, ta, haveA = tx, time.Now(), true
				}
				lastTx, tl = tx, time.Now()
				if !haveB && el >= total {
					b, tb, haveB = tx, time.Now(), true
				}
			}
			if err == nil {
				prx, ptx = rx, tx
			}
		}
		if el >= total {
			break monitor
		}
	}

	// 4. 结算：窗口结束时仍在传（或只差不到一个周期就结束）的流算“全程在传”
	if !haveB && haveA && !tl.IsZero() && tl.After(ta) { // 最后一个周期的读数失败时，用最后一次成功的采样
		b, tb, haveB = lastTx, tl, true
	}
	long, ok := 0, 0
	var sentSum float64
	var first, last time.Time
	endAt := time.Now()
	for _, st := range streams {
		code := int(st.status.Load())
		if code != 0 && (code < 200 || code > 299) {
			continue // 3xx/4xx/5xx 的结果没有意义
		}
		done := endAt
		fin := st.finished.Load()
		if fin != 0 {
			done = time.Unix(0, fin)
		}
		sentSum += float64(st.sent.Load())
		if first.IsZero() || st.start.Before(first) {
			first = st.start
		}
		if done.After(last) {
			last = done
		}
		ok++
		if fin == 0 || time.Unix(0, fin).Sub(begin) >= total-opt.Tick {
			long++
		}
	}
	stop()
	var bps float64
	if span := last.Sub(first).Seconds(); span > 0 {
		bps = sentSum / span // 快链路回退：总发送量除以从最早开始到最晚结束的时间（各条结束时间不同时不会偏高）
	}
	if ok > 0 && long == ok && haveA && haveB && b > a {
		bps = float64(b-a) / tb.Sub(ta).Seconds() // 全程都在传：用网卡稳态速率（按两次采样的实际间隔）
	}
	if bps <= 0 {
		return 0, ErrMeasureFailed
	}
	mbps := int(bps * 8 * 9 / 10 / 1e6)
	return min(max(mbps, 1), maxBWTotalMbps), nil
}
