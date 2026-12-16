// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"errors"
	"fmt"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TUN 内终结 TCP 的运行诊断（ADR-0029）。真机上“浏览器转圈、新连接慢”这类问题不能靠猜：这里把每个新连接的几个关键时延与失败原因
// 汇总成一行日志（每 termStatEvery 一次，没有活动不输出），用户把 client.log 发来就能定位是哪一段慢：
//   SYN→SYN-ACK：应用的 SYN 经数据泵回注给内核、内核回 SYN-ACK 的时延（本机这一段应是毫秒级；上百毫秒或要重传说明包在本机丢了）
//   接受→首字节：内核接受连接到收到远端第一个字节的时延（含节点拨号与远端响应；是用户感知“转圈”的主要部分）
//   远端拒绝/无响应：节点回 4xx/5xx、或连接没收到任何数据就结束——以前这些失败完全静默。

const (
	termStatEvery   = 15 * time.Second
	termReinjectMax = 2
)

// SYN 回注后迟迟没有内核的 SYN-ACK：补发（内核把重复的 SYN 当重传，无害）。把应用 1 秒以上的重传等待压到几百毫秒。
// 声明为变量只是为了让测试缩短等待；生产不修改。
var (
	termReinjectFirst  = 150 * time.Millisecond
	termReinjectSecond = 400 * time.Millisecond
)

type termStats struct {
	mu sync.Mutex
	// 窗口内累计（输出后清零）
	synNew, synRetrans, reinjected int
	synAck                         durStat
	ttfb                           durStat
	finished                       int
	noResponse                     int            // 结束时一个字节也没收到
	rejects                        map[string]int // 节点拒绝：状态码与原因
	dialErr                        map[string]int // 其他拨号错误（超时、会话关闭等）
	bytesUp, bytesDown             uint64
}

type durStat struct {
	n        int
	sum, max time.Duration
}

func (d *durStat) add(v time.Duration) {
	d.n++
	d.sum += v
	if v > d.max {
		d.max = v
	}
}

func (d durStat) String() string {
	if d.n == 0 {
		return "-"
	}
	return fmt.Sprintf("%d/%dms", (d.sum / time.Duration(d.n)).Milliseconds(), d.max.Milliseconds())
}

func bump(m *map[string]int, k string) {
	if *m == nil {
		*m = map[string]int{}
	}
	(*m)[k]++
}

func (s *termStats) with(f func(*termStats)) {
	s.mu.Lock()
	f(s)
	s.mu.Unlock()
}

// reasonOf 把拨号/转发错误归类成短标签：节点的拒绝带状态码与原因码，其余按类型。
func reasonOf(err error) (label string, rejected bool) {
	var rej *EdgeRejectError
	if errors.As(err, &rej) {
		if rej.Code != "" {
			return fmt.Sprintf("%d %s", rej.Status, rej.Code), true
		}
		return fmt.Sprintf("%d", rej.Status), true
	}
	var ne net.Error
	switch {
	case errors.Is(err, errors.ErrUnsupported):
		return "unsupported", false
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout", false
	}
	msg := err.Error()
	if i := strings.IndexByte(msg, ':'); i > 0 && i < 40 {
		msg = msg[:i]
	}
	return msg, false
}

func fmtCounts(m map[string]int) string {
	if len(m) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s×%d", k, m[k]))
	}
	return strings.Join(parts, ",")
}

// resetLocked 清零窗口内的累计值（不能整体赋值 termStats{}：那会把正持有的互斥锁一起清零）。
func (s *termStats) resetLocked() {
	s.synNew, s.synRetrans, s.reinjected = 0, 0, 0
	s.synAck, s.ttfb = durStat{}, durStat{}
	s.finished, s.noResponse = 0, 0
	s.rejects, s.dialErr = nil, nil
	s.bytesUp, s.bytesDown = 0, 0
}

// line 取出窗口摘要并清零；没有任何活动返回空串。active 是当前仍在转发的连接数。
func (s *termStats) line(active int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.synNew == 0 && s.finished == 0 && len(s.rejects) == 0 && len(s.dialErr) == 0 && s.synRetrans == 0 {
		return ""
	}
	out := fmt.Sprintf("[TERM-STAT] %ds: 新连接 %d（SYN 重传 %d，补发 %d）| SYN→SYN-ACK 平均/最大 %s | 接受→远端首字节 平均/最大 %s | 完成 %d（其中没收到任何数据 %d，含应用自己预连接后不用就关的）活跃 %d | 远端拒绝 %s | 其他拨号错误 %s | 上行 %dKB 下行 %dKB",
		int(termStatEvery.Seconds()), s.synNew, s.synRetrans, s.reinjected, s.synAck, s.ttfb, s.finished, s.noResponse, active,
		fmtCounts(s.rejects), fmtCounts(s.dialErr), s.bytesUp>>10, s.bytesDown>>10)
	s.resetLocked()
	return out
}

// statConn 包住远端流，记录首个字节的到达时间、方向字节数与首个读错误（供 serve 归类）。
type statConn struct {
	net.Conn
	firstRd  atomic.Int64 // 第一次读到数据的时间（UnixNano）
	up, down atomic.Uint64
	rdErr    atomic.Pointer[error]
}

func (c *statConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.down.Add(uint64(n))
		c.firstRd.CompareAndSwap(0, time.Now().UnixNano())
	}
	if err != nil && !errors.Is(err, net.ErrClosed) {
		if c.rdErr.Load() == nil {
			e := err
			c.rdErr.CompareAndSwap(nil, &e)
		}
	}
	return n, err
}

func (c *statConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.up.Add(uint64(n))
	return n, err
}

// CloseWrite 透传（relayTraffic 需要它做 TCP 半关闭）；内层不支持时保持 relayTraffic 原有的 30 秒兜底。
func (c *statConn) CloseWrite() error { return closeWriteOrDeadline(c.Conn) }

var termRejectLogMu sync.Mutex
var termRejectLogged = map[string]time.Time{}

// logTermReject 记录节点拒绝（同一原因 10 秒内只记一条）：终结连接的失败对应用只是“连接被关闭”，没有这条日志就看不到原因。
func logTermReject(label, target string, dial time.Duration) {
	termRejectLogMu.Lock()
	defer termRejectLogMu.Unlock()
	if t, ok := termRejectLogged[label]; ok && time.Since(t) < 10*time.Second {
		return
	}
	termRejectLogged[label] = time.Now()
	if len(termRejectLogged) > 64 {
		clear(termRejectLogged)
	}
	log.Printf("[TERM] 节点拒绝 %s（例 %s，拨号用时 %dms）", label, target, dial.Milliseconds())
}
