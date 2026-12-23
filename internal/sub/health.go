// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"errors"
	"log"
	"runtime/debug"
	"slices"
	"sync"
	"time"
)

// 节点健康探测（ADR-0034 批次 4）。单次失败不改状态：连续 healthFailAfter 次记故障（不再分新账户），
// 连续 healthOKAfter 次恢复。阈值都是估算值，未实测。
const (
	healthEvery     = time.Minute
	healthFailAfter = 3
	healthOKAfter   = 2
	healthWorkers   = 5 // 同时探测的节点数上限
	// healthTimeout 是单个节点一轮的总预算：C13 请求本身限 8 秒，其余留给按端口表找主端口。
	healthTimeout = 20 * time.Second
)

// DownNode 是一台已确认故障的节点。
type DownNode struct {
	VPSID  uint64
	Since  time.Time // 确认故障的时刻
	Reason string
}

type nodeHealth struct {
	fails, oks int
	down       bool
	since      time.Time
	reason     string
}

// HealthMonitor 周期探测节点；状态只在内存，中台重启后重新累计。
type HealthMonitor struct {
	svc *VPSService
	// pulledAt 返回节点最近一次拉取账户数据的时刻；nil 时不参考
	pulledAt func(vpsID uint64) time.Time
	now      func() time.Time

	mu    sync.Mutex
	nodes map[uint64]*nodeHealth
	total int
}

// NewHealthMonitor 创建探测器；feed 为 nil 时只看管理接口。
func NewHealthMonitor(svc *VPSService, feed *FeedService) *HealthMonitor {
	h := &HealthMonitor{svc: svc, now: time.Now, nodes: map[uint64]*nodeHealth{}}
	if feed != nil {
		h.pulledAt = feed.pulledAt
	}
	return h
}

// Run 每分钟探测一轮，ctx 结束即退出；after 在每轮之后调用（迁移、告警）。
func (h *HealthMonitor) Run(ctx context.Context, after ...func(context.Context)) {
	t := time.NewTicker(healthEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		recovered("health-check", func() { h.Check(ctx) })
		for _, f := range after {
			recovered("health-after", func() { f(ctx) })
		}
	}
}

// recovered 执行 fn 并兜住 panic：一处出错不能带垮中台，也不能让探测循环静默停掉。
func recovered(name string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[PANIC RECOVER] %s panicked: %v\n%s", name, r, debug.Stack())
		}
	}()
	fn()
}

// Check 探测一轮所有已安装节点，全部返回后才结束。
func (h *HealthMonitor) Check(ctx context.Context) {
	if h.svc == nil || h.svc.eps == nil {
		return
	}
	var ids []uint64
	for _, ep := range h.svc.eps.List() {
		if ep.Installed {
			ids = append(ids, ep.VPSID)
		}
	}
	h.mu.Lock()
	h.total = len(ids)
	for id := range h.nodes { // 卸载或删除的节点不再记着
		if !slices.Contains(ids, id) {
			delete(h.nodes, id)
		}
	}
	h.mu.Unlock()

	sem := make(chan struct{}, healthWorkers)
	var wg sync.WaitGroup
	for _, id := range ids {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			recovered("health-node", func() { h.checkNode(ctx, id) })
		}()
	}
	wg.Wait()
}

func (h *HealthMonitor) checkNode(ctx context.Context, id uint64) {
	host, err := h.svc.store.Get(id)
	if err != nil {
		return // VPS 资产已删除
	}
	probeCtx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	met, latency, err := h.svc.probeStatus(probeCtx, id)
	if ctx.Err() != nil {
		return // 中台在退出，这次结果不算数
	}
	// 有应答但管理接口用不了（密钥失效、接口未开），而节点还在拉账户数据：节点是活的，按成功计
	alive := err != nil && !errors.Is(err, errEdgeUnreachable) && h.pulledAt != nil && h.now().Sub(h.pulledAt(id)) <= feedFresh
	if alive {
		log.Printf("[HEALTH] vps %d: management API unusable but the node still pulls accounts: %v", id, err)
	}

	h.mu.Lock()
	n := h.nodes[id]
	if n == nil {
		n = &nodeHealth{}
		h.nodes[id] = n
	}
	var write bool
	if err != nil && !alive {
		n.fails, n.oks = n.fails+1, 0
		if n.fails >= healthFailAfter {
			if !n.down {
				n.down, n.since = true, h.now()
				log.Printf("[HEALTH] vps %d is down: %v", id, err)
			}
			n.reason, write = err.Error(), true
		}
	} else {
		n.fails, n.oks = 0, n.oks+1
		if alive { // 没有新指标：只在要把它从离线改回来时写
			write = n.oks >= healthOKAfter && (n.down || host.Status == "offline")
		} else { // 本来就在线的节点每次都刷新指标；否则要连续成功才恢复
			write = (!n.down && host.Status == "online") || n.oks >= healthOKAfter
		}
		if write && n.down {
			n.down = false
			log.Printf("[HEALTH] vps %d recovered", id)
		}
	}
	down := n.down || n.fails >= healthFailAfter
	h.mu.Unlock()

	if !write {
		return
	}
	msg := ""
	if err != nil {
		met, msg = nil, err.Error()
	}
	if !down && alive { // 沿用上次的指标，状态改回在线
		met = &HostMetrics{}
		if host.Metrics != nil {
			copied := *host.Metrics
			met = &copied
		}
	}
	if err := h.svc.store.UpdateMetrics(id, met, met != nil, msg, latency); err != nil {
		log.Printf("[HEALTH] vps %d: save status: %v", id, err)
	}
}

// Down 返回已确认故障的节点（按 VPS ID 排序）与上一轮探测的节点总数。
func (h *HealthMonitor) Down() (down []DownNode, total int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, n := range h.nodes {
		if n.down {
			down = append(down, DownNode{VPSID: id, Since: n.since, Reason: n.reason})
		}
	}
	slices.SortFunc(down, func(a, b DownNode) int { return int(a.VPSID) - int(b.VPSID) })
	return down, h.total
}
