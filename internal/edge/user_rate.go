// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// 每 uid 的实时速率与最近在线时间（ADR-0031 D5、第 4 部分）。
//
// 与 C6 计量独立：计量只在“有配额账户或 usage_api 开启”时运行，而控制台随时要看速度，所以这里始终统计。
// 热路径只做两次原子加法（和计量同一个调用点、同一口径：payload 字节，每条数据面每个方向只计一次）；
// 后台每 rateSampleInterval 取一次差值得到字节/秒；速率只在内存里，不落盘（重启后清零是对的：没有连接就没有速度）。
// last_seen（最近在线）是要跨重启的事实：每 rateFlushInterval 把有变化的 uid 批量写进节点库 last_seen 表，关闭时再落一次，
// 启动时读回；崩溃最多丢最后一个落盘间隔（不是计费数据，只影响显示）。

// rateSampleInterval 是采样间隔、rateFlushInterval 是 last_seen 落盘间隔（测试可缩短）。
var (
	rateSampleInterval = 5 * time.Second
	rateFlushInterval  = time.Minute
)

// lastSeenStore 是 last_seen 的持久化后端（节点库）。
type lastSeenStore interface {
	loadLastSeen(minAt int64) (map[string]int64, error)
	saveLastSeen(upserts map[string]int64, deletes []string) error
}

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

	// last_seen 持久化（store 为 nil 则不持久化）。persisted 是库里已有的值，与单元的 lastSeen 不同即“脏”；
	// pendingDel 是被清理出内存、库里还有记录的 uid。flushMu 串行化落盘（采样协程与关闭时各调用一次）。
	store      lastSeenStore
	persisted  map[string]int64
	pendingDel []string
	flushMu    sync.Mutex
	lastFlush  time.Time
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

// attach 接上持久化后端并读回 last_seen（超过保留期的记录同时从库里删掉）。读失败返回错误（调用方记日志后照常运行），此时仍接上后端，只是最近在线从空开始。
func (t *rateTracker) attach(store lastSeenStore) error {
	if t == nil || store == nil {
		return nil
	}
	now := t.now()
	loaded, err := store.loadLastSeen(now.Add(-rateIdleRetention).Unix())
	t.mu.Lock()
	defer t.mu.Unlock()
	t.store = store // 读失败也接上：本次运行见到的 uid 照常落盘（只是读不回旧记录），不能因为一次读失败整次运行都不持久化
	if err != nil {
		t.persisted = make(map[string]int64)
		t.lastFlush = now
		return err
	}
	t.persisted = make(map[string]int64, len(loaded))
	t.lastFlush = now
	for uid, at := range loaded {
		c, ok := t.cells[uid]
		if !ok {
			c = &rateCell{}
			t.cells[uid] = c
		}
		if c.lastSeen.Load() < at {
			c.lastSeen.Store(at)
		}
		t.persisted[uid] = at
	}
	return nil
}

// flush 把有变化的 last_seen 与被清理的 uid 一次事务写进库；失败时保持“脏”，下次重试。没接后端时是空操作。
func (t *rateTracker) flush() error {
	if t == nil {
		return nil
	}
	t.flushMu.Lock()
	defer t.flushMu.Unlock()
	t.mu.Lock()
	store := t.store
	if store == nil {
		t.mu.Unlock()
		return nil
	}
	upserts := make(map[string]int64)
	for uid, c := range t.cells {
		if at := c.lastSeen.Load(); at > 0 && at != t.persisted[uid] {
			upserts[uid] = at
		}
	}
	deletes := append([]string(nil), t.pendingDel...)
	t.mu.Unlock()
	if len(upserts) == 0 && len(deletes) == 0 {
		return nil
	}
	if err := store.saveLastSeen(upserts, deletes); err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for uid, at := range upserts {
		if _, alive := t.cells[uid]; alive { // 写库期间被清理的 uid 已在待删里，下次落盘删掉，不再记为“已持久化”
			t.persisted[uid] = at
		}
	}
	for _, uid := range deletes {
		if _, back := t.cells[uid]; !back { // 期间又出现的 uid 不删（它的新值会在下次落盘时写入）
			delete(t.persisted, uid)
		}
	}
	t.pendingDel = t.pendingDel[len(deletes):] // 本次写入期间新增的待删项（只会追加）留给下一次
	return nil
}

// flushIfDue 距上次落盘满 every 才落盘；失败只记日志（每个间隔最多一条），不影响采样。
func (t *rateTracker) flushIfDue(now time.Time, every time.Duration) {
	t.mu.Lock()
	due := t.store != nil && now.Sub(t.lastFlush) >= every
	if due {
		t.lastFlush = now
	}
	t.mu.Unlock()
	if due {
		if err := t.flush(); err != nil {
			log.Printf("[EDGE] [WARN] persist last_seen: %v", err)
		}
	}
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
			// 无条件记待删：落盘正在进行时它可能刚被写进库、persisted 里还没有；多删一条不存在的记录无害
			t.pendingDel = append(t.pendingDel, uid)
		}
	}
}

// startRateSampler 启动后台采样（只启动一次，随 Close 退出）。在线数用与用户列表相同的口径（含 sub 不透明 token 经账户表解析）。
func (s *QUICServer) startRateSampler() {
	if s == nil || s.rates == nil || s.connTracker == nil {
		return
	}
	s.rateSamplerOnce.Do(func() {
		sampleEvery, flushEvery := rateSampleInterval, rateFlushInterval // 启动时各读一次：包级变量只给测试缩短用，协程运行期间不再读（否则与测试恢复它竞争）
		ticker := time.NewTicker(sampleEvery)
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
					s.rates.flushIfDue(now, flushEvery)
				}
			}
		}()
	})
}
