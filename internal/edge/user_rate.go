// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"sync"
	"sync/atomic"
	"time"
)

// 每 uid 的实时速率与最近在线时间（ADR-0031 D5、第 4 部分）。
//
// 与 C6 计量独立：计量只在“有配额账户或 usage_api 开启”时运行，而控制台随时要看速度，所以这里始终统计。
// 热路径只做两次原子加法（和计量同一个调用点、同一口径：payload 字节，每条数据面每个方向只计一次）；
// 后台每 rateSampleInterval 取一次差值得到字节/秒。全部在内存里，不落盘，进程重启后清零。

// rateSampleInterval 是采样间隔（测试可缩短）。
var rateSampleInterval = 5 * time.Second

const (
	// 离线且无流量超过这么久的 uid 从内存里清掉（sub 用户会随时间增减，不清会无界增长）；之后 last_seen 回到 0。
	rateIdleRetention = 30 * 24 * time.Hour
)

// rateCell 是某 uid 的累计字节与最近一次采样结果。
type rateCell struct {
	up, down         atomic.Int64 // 累计字节，只增
	rateUp, rateDown atomic.Int64 // 上次采样得到的字节/秒
	lastSeen         atomic.Int64 // 最近一次在线或有流量的 Unix 秒（采样粒度）
	// 以下只由采样协程访问
	prevUp, prevDown int64
}

func (c *rateCell) add(up, down int64) {
	if up > 0 {
		c.up.Add(up)
	}
	if down > 0 {
		c.down.Add(down)
	}
}

// rateTracker 汇总各 uid 的 rateCell。零值不可用，用 newRateTracker；nil 接收者的方法都是安全的空操作。
type rateTracker struct {
	mu       sync.Mutex
	cells    map[string]*rateCell
	lastTick time.Time
	now      func() time.Time
}

func newRateTracker() *rateTracker {
	return &rateTracker{cells: make(map[string]*rateCell), now: time.Now}
}

// cell 返回 uid 的计数单元（没有就建）。会话开始时调用，同时记为“刚见过”（连接几秒就结束的用户也不会错过采样）。
func (t *rateTracker) cell(uid string) *rateCell {
	if t == nil || uid == "" {
		return nil
	}
	nowSec := t.now().Unix()
	t.mu.Lock()
	defer t.mu.Unlock()
	c, ok := t.cells[uid]
	if !ok {
		c = &rateCell{}
		t.cells[uid] = c
	}
	c.lastSeen.Store(nowSec) // 在锁内：否则 sample 可能在取出与记录之间把它当作闲置单元清掉
	return c
}

// rateSnap 是某 uid 当前的速率与最近在线时间。
type rateSnap struct {
	UpBps, DownBps int64
	LastSeen       int64
}

// snapshot 返回所有 uid 的最近一次采样结果（只读，不影响采样）。
func (t *rateTracker) snapshot() map[string]rateSnap {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]rateSnap, len(t.cells))
	for uid, c := range t.cells {
		out[uid] = rateSnap{UpBps: c.rateUp.Load(), DownBps: c.rateDown.Load(), LastSeen: c.lastSeen.Load()}
	}
	return out
}

// sample 做一次采样：速率 = 自上次采样以来的增量 / 实际间隔；在线（online[uid] > 0）或有流量的 uid 记为刚见过；
// 离线、无流量且超过保留期的单元清掉。第一次调用只建立基线（间隔未知，速率记 0）。
func (t *rateTracker) sample(now time.Time, online map[string]int) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	elapsed := now.Sub(t.lastTick).Seconds()
	first := t.lastTick.IsZero()
	t.lastTick = now
	nowSec := now.Unix()
	for uid, c := range t.cells {
		up, down := c.up.Load(), c.down.Load()
		dUp, dDown := up-c.prevUp, down-c.prevDown
		c.prevUp, c.prevDown = up, down
		if first || elapsed <= 0 {
			c.rateUp.Store(0)
			c.rateDown.Store(0)
		} else {
			c.rateUp.Store(int64(float64(dUp) / elapsed))
			c.rateDown.Store(int64(float64(dDown) / elapsed))
		}
		switch {
		case online[uid] > 0 || dUp > 0 || dDown > 0:
			c.lastSeen.Store(nowSec)
		case nowSec-c.lastSeen.Load() > int64(rateIdleRetention/time.Second):
			delete(t.cells, uid)
		}
	}
}

// startRateSampler 启动后台采样（只启动一次，随 Close 退出）。在线数用与用户列表相同的口径（含 sub 不透明 token 经账户表解析）。
func (s *QUICServer) startRateSampler() {
	if s == nil || s.rates == nil || s.connTracker == nil {
		return
	}
	s.rateSamplerOnce.Do(func() {
		ticker := time.NewTicker(rateSampleInterval)
		s.rateSamplerWG.Add(1)
		go func() {
			defer s.rateSamplerWG.Done()
			defer ticker.Stop()
			for {
				select {
				case <-s.stopCh:
					return
				case now := <-ticker.C:
					var resolve func(string) (string, bool)
					if acct := s.accounts.Load(); acct != nil {
						resolve = acct.UIDForToken
					}
					s.rates.sample(now, s.connTracker.CountByAccount(resolve))
				}
			}
		}()
	})
}
