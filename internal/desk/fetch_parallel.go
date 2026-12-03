// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// 内核包的多线路并行下载。
//
// 单连接下载一个 150 MB 的内核包，在被限速或高延迟的链路上会长时间停在个位数百分比，而且“慢但没断”不会触发代理回退。
// 这里改为：先对每条线路（直连、经本机 Aero 代理、镜像）各试读 512 KiB 测速，按速度排序；
// 再把文件切成 2 MiB 的块，12 个工作线程并行用 Range 取块（头一次优先走够快的线路），每个块在 20 秒没有数据或失败时换下一条线路重试。
// 镜像线路需要先取到官方 MD5，这一步与其他线路的试读同时进行，不拖慢开始时间。
// 只用下载来源白名单里的主机（checkKernelRedirect 仍然生效）；备用镜像线路见 kernel_mirror.go，只在取到官方 MD5 时加入。

const (
	kdlChunk        = 2 << 20
	kdlWorkers      = 12
	kdlProbeBytes   = 512 << 10
	kdlProbeTimeout = 6 * time.Second
	kdlChunkTries   = 6
)

// kdlSlowRatio：速度低于最快线路 1/kdlSlowRatio 的线路，头一次取块时不用（失败重试才会轮到）；测试里调大以便全部线路都参与。
var kdlSlowRatio = 3.0

// kdlIdleTimeout 是块内无数据的容忍时间；测试里缩短。
var kdlIdleTimeout = 20 * time.Second

// kdlRoutesFn 返回候选线路；测试里替换。
var kdlRoutesFn = kdlRoutes

type kdlRoute struct {
	label  string
	client *http.Client
	speed  float64 // 试读测得的字节/秒
	// url 非空时该线路用它代替下载地址（镜像线路）；wantSize>0 时试读得到的文件总长必须与之相等，否则丢弃该线路。
	url      string
	wantSize int64
}

// urlOr 返回该线路实际使用的地址。
func (r *kdlRoute) urlOr(def string) string {
	if r.url != "" {
		return r.url
	}
	return def
}

// kdlRoutes 返回可用的线路：直连一定有；本机 Aero 代理可连时再加一条。
func kdlRoutes() []*kdlRoute {
	routes := []*kdlRoute{{label: "直连", client: createKernelHTTPClient(false)}}
	if c, err := net.DialTimeout("tcp", MixedProxyAddr(), 2*time.Second); err == nil {
		_ = c.Close() // 只探测本机代理是否在监听
		routes = append(routes, &kdlRoute{label: "Aero 代理 " + MixedProxyAddr(), client: createKernelHTTPClient(true)})
	}
	return routes
}

// kdlGetRange 取 [start,end] 字节，返回响应（调用方负责关闭）与文件总长（从 Content-Range 读）。
func kdlGetRange(ctx context.Context, c *http.Client, url string, start, end int64) (*http.Response, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode != http.StatusPartialContent {
		_ = resp.Body.Close() // 状态不对，丢弃响应
		return nil, 0, fmt.Errorf("服务器未按 Range 返回（状态 %d）", resp.StatusCode)
	}
	var total int64 = -1
	if cr := resp.Header.Get("Content-Range"); cr != "" {
		if i := strings.LastIndexByte(cr, '/'); i >= 0 {
			if n, err := strconv.ParseInt(cr[i+1:], 10, 64); err == nil {
				total = n
			}
		}
	}
	return resp, total, nil
}

// kdlProbe 试读 1 MiB 测速；失败返回错误。
func kdlProbe(ctx context.Context, r *kdlRoute, url string) (total int64, err error) {
	ctx, cancel := context.WithTimeout(ctx, kdlProbeTimeout)
	defer cancel()
	start := time.Now()
	resp, total, err := kdlGetRange(ctx, r.client, url, 0, kdlProbeBytes-1)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, kdlProbeBytes))
	if err != nil && n == 0 {
		return 0, err
	}
	el := time.Since(start).Seconds()
	if el <= 0 {
		el = 0.001
	}
	r.speed = float64(n) / el
	if total <= 0 {
		return 0, errors.New("无法得知文件大小")
	}
	return total, nil
}

// downloadParallelLazy 多线路并行下载（先试读测速、再按块并行取回）；额外线路由 extraFn 提供（在后台协程调用，可阻塞如先取官方 MD5），
// 期间直连与本机代理线路已经在试读，两者并行。extraFn 为 nil 表示没有额外线路。
func downloadParallelLazy(ctx context.Context, url, dest string, progress func(pct int), extraFn func() []*kdlRoute) error {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var ok []*kdlRoute
	var total int64
	var lastErr, sizeMismatch error
	probe := func(r *kdlRoute) {
		defer wg.Done()
		t, err := kdlProbe(ctx, r, r.urlOr(url))
		if err == nil && r.wantSize > 0 && t != r.wantSize {
			err = fmt.Errorf("文件大小 %d 与官方 %d 不一致", t, r.wantSize)
		}
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", r.label, err)
			log.Printf("[KERNEL-FETCH] 线路 %s 试读失败: %v", r.label, err)
			return
		}
		if total > 0 && t != total {
			sizeMismatch = fmt.Errorf("各线路文件大小不一致: 已有 %d，%s 返回 %d", total, r.label, t)
			log.Printf("[KERNEL-FETCH] %v", sizeMismatch)
			return
		}
		log.Printf("[KERNEL-FETCH] 线路 %s 试读速度 %.0f KB/s", r.label, r.speed/1024)
		ok = append(ok, r)
		total = t
	}
	routes := kdlRoutesFn()
	var routesMu sync.Mutex
	defer func() { // 下载结束（无论成败）关闭各线路传输层的空闲连接，不留后台连接
		routesMu.Lock()
		defer routesMu.Unlock()
		for _, r := range routes {
			if r != nil && r.client != nil {
				r.client.CloseIdleConnections()
			}
		}
	}()
	for _, r := range routes {
		wg.Add(1)
		go probe(r)
	}
	if extraFn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			extra := extraFn()
			routesMu.Lock()
			routes = append(routes, extra...)
			routesMu.Unlock()
			for _, r := range extra {
				wg.Add(1) // 此时 wg 计数还含着本协程，Wait 不会提前返回
				go probe(r)
			}
		}()
	}
	wg.Wait()
	if sizeMismatch != nil {
		return sizeMismatch
	}
	if len(ok) == 0 {
		return fmt.Errorf("所有线路试读失败: %v", lastErr)
	}
	sort.Slice(ok, func(i, j int) bool { return ok[i].speed > ok[j].speed })
	if total <= 0 || total > 2<<30 {
		return fmt.Errorf("文件大小异常: %d", total)
	}

	f, err := os.OpenFile(dest, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("打开临时安装包失败: %w", err)
	}
	defer f.Close()
	if err := f.Truncate(total); err != nil {
		return fmt.Errorf("预分配磁盘空间失败（可能空间不足）: %w", err)
	}

	nChunks := int((total + kdlChunk - 1) / kdlChunk)
	jobs := make(chan int, nChunks)
	for i := 0; i < nChunks; i++ {
		jobs <- i
	}
	close(jobs)

	var done atomic.Int64
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var firstErr atomic.Value
	var pmu sync.Mutex // 多个工作线程同时汇报，回调不一定线程安全
	report := func() {
		if progress == nil {
			return
		}
		pct := int(float64(done.Load()) / float64(total) * 70)
		pmu.Lock()
		progress(min(max(pct, 1), 70))
		pmu.Unlock()
	}

	fast := fastRoutes(ok)
	var wwg sync.WaitGroup
	workers := min(kdlWorkers, nChunks)
	for w := 0; w < workers; w++ {
		wwg.Add(1)
		go func(w int) {
			defer wwg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				start := int64(idx) * kdlChunk
				end := min(start+kdlChunk, total) - 1
				var err error
				for try := 0; try < kdlChunkTries; try++ {
					// 头一次只用够快的线路（速度不低于最快的 1/3，见 kdlSlowRatio），失败后依次换下一条，实现“慢线路自动让位”。
					r := pickRoute(ok, fast, w, try)
					if err = kdlFetchChunk(ctx, r, r.urlOr(url), f, start, end, total, &done, report); err == nil {
						break
					}
					if ctx.Err() != nil {
						return
					}
					log.Printf("[KERNEL-FETCH] 块 %d 经 %s 失败（第 %d 次）: %v", idx, r.label, try+1, err)
				}
				if err != nil {
					firstErr.CompareAndSwap(nil, err)
					cancel()
					return
				}
			}
		}(w)
	}
	wwg.Wait()
	if e := firstErr.Load(); e != nil {
		return e.(error)
	}
	if err := ctx.Err(); err != nil && done.Load() < total {
		return err
	}
	if done.Load() != total {
		return fmt.Errorf("下载不完整: %d / %d", done.Load(), total)
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return nil
}

// fastRoutes 返回速度不低于最快线路 1/kdlSlowRatio 的线路（ok 已按速度从快到慢排序，且非空）。
func fastRoutes(ok []*kdlRoute) []*kdlRoute {
	cut := ok[0].speed / kdlSlowRatio
	n := 1
	for n < len(ok) && ok[n].speed >= cut {
		n++
	}
	return ok[:n]
}

// pickRoute 为第 w 号工作线程的第 try 次尝试选线路：第一次在够快的线路里轮流，之后依次轮换到全部线路。
func pickRoute(ok, fast []*kdlRoute, w, try int) *kdlRoute {
	if try == 0 {
		return fast[w%len(fast)]
	}
	return ok[(w+try)%len(ok)]
}

// kdlFetchChunk 取一个块并写到文件对应位置；20 秒没有新数据就放弃本次（由调用方换线路重试）。
// 失败时已写入的字节从计数里扣回，保证进度不会超过真实完成量。
func kdlFetchChunk(ctx context.Context, r *kdlRoute, url string, f *os.File, start, end, total int64, done *atomic.Int64, report func()) error {
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	idle := time.AfterFunc(kdlIdleTimeout, cancel)
	defer idle.Stop()

	resp, gotTotal, err := kdlGetRange(cctx, r.client, url, start, end)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if gotTotal > 0 && gotTotal != total {
		return fmt.Errorf("下载中途文件大小变化: %d -> %d", total, gotTotal)
	}

	var wrote int64
	buf := make([]byte, 64<<10)
	pos := start
	for pos <= end {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			idle.Reset(kdlIdleTimeout)
			if int64(n) > end-pos+1 {
				n = int(end - pos + 1)
			}
			if _, werr := f.WriteAt(buf[:n], pos); werr != nil {
				done.Add(-wrote)
				return fmt.Errorf("写入失败（可能磁盘空间不足）: %w", werr)
			}
			pos += int64(n)
			wrote += int64(n)
			done.Add(int64(n))
			report()
		}
		if rerr != nil {
			if rerr == io.EOF && pos > end {
				return nil
			}
			done.Add(-wrote)
			if rerr == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return rerr
		}
	}
	return nil
}
