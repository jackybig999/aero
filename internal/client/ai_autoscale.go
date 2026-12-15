// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"log"
	"os"
	"strings"
	"time"
)

// ADR-0025：客户端按活跃 TCP 连接数自动增减 ai 会话（R）的条数。
//
// 节点订阅里的 r_sessions 只是上限（节点允许的最大条数）。连上时按上限开满（首次打开网页的连接突发全落在
// 已有会话上，加开只影响之后新建的连接，所以不能“从少起步”）；设备空闲久了自动回收到最少 autoMinR 条，
// 之后连接多了再加开，节点不必给空闲设备一直预留会话与地址。老客户端（不认这个逻辑）仍按上限开满，行为不变。
//
// 回收只在“最高槽位上没有任何固定的流”且所需条数持续偏低一段时间时进行，绝不会让还在传输的连接收到 RST。
// AERO_R_AUTO=0 关闭自动，退回到“按上限开满、不回收”（回退开关）。

// rAutoEnv 是回退开关：取 0、false、off、no 时关闭自动增减，会话数固定为上限（ADR-0023 的行为）。
const rAutoEnv = "AERO_R_AUTO"

func autoRSessionsEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(rAutoEnv))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

// 自动增减的参数。取值依据：ADR-0023 实验里 8~32 条并行下载时 N=4~6 已把吞吐提高到约 2 倍；
// 每条会话承载约 4 条活跃连接，一次打开网页常见 10~25 条连接，对应 3~6 条会话；本机 e2e（往返 190ms、每向 1.5% 丢包）8 条并行下载 3 条会话与 6 条吞吐相同。待真机数据校正（估算，待实测）。
var (
	autoScaleTick   = 250 * time.Millisecond // 检查周期：回收后连接数再次上来时 1 秒内可以加开
	autoFlowsPerR   = 4                      // 每条会话承载的活跃连接数
	autoMinR        = 3                      // 回收的下限条数（不超过上限）
	autoActiveWin   = 5 * time.Second        // 最近这段时间有包的连接才算“活跃”
	autoShrinkQuiet = tcpFlowIdle            // 最高槽位上的流（含空闲但未过期的）全部过期（与流表空闲超时一致），才允许回收它：没过期的流下一个包还会走这条链路
	autoShrinkGap   = 30 * time.Second       // 两次回收之间的最小间隔，避免来回抖动、反复占用节点的地址租约
	autoShrinkRetry = 10 * time.Second       // 回收被固定的流挡住后，隔多久再查（遍历流表有开销）
	autoShrinkHold  = 60 * time.Second       // 所需条数持续低于当前条数这么久才回收：突发之间的短暂回落不触发（否则 6→5→6 来回抖动）
)

// desiredSlots 按活跃连接数算出应有的会话条数：ceil(active/perSlot)，夹在 [minSlots, maxSlots] 里。
func desiredSlots(active, perSlot, minSlots, maxSlots int) int {
	if perSlot < 1 {
		perSlot = 1
	}
	want := (active + perSlot - 1) / perSlot
	return min(max(want, minSlots), maxSlots)
}

// activeCount 返回 window 内有过包、且已固定到 R/AI 链路的流数。
func (t *tcpFlowTable) activeCount(window time.Duration) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	n := 0
	for el := t.ll.Front(); el != nil; el = el.Next() {
		e := el.Value.(*tcpFlowEntry)
		if now.Sub(e.last) > window { // 链表按最近使用排序，越往后越旧
			break
		}
		if e.class != flowDefault && e.gen != 0 {
			n++
		}
	}
	return n
}

// pinnedCount 返回固定在链路 gen 上、且 window 内有过包的流数（含空闲但还没过期的流）。
func (t *tcpFlowTable) pinnedCount(gen uint64, window time.Duration) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	n := 0
	for el := t.ll.Front(); el != nil; el = el.Next() {
		e := el.Value.(*tcpFlowEntry)
		if now.Sub(e.last) > window {
			break
		}
		if e.gen == gen {
			n++
		}
	}
	return n
}

// slotGen 返回槽位 idx 当前链路的代次，没有链路返回 0。
func (m *ipMux) slotGen(idx int) uint64 {
	if idx < 0 || idx >= muxMaxLinks {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.slots[idx]; l != nil {
		return l.gen
	}
	return 0
}

// SetDraining 把槽位 idx 的链路标记为“回收中”（on=true）或恢复（on=false）。回收中的链路不再被选给新连接，
// 但已固定在它上面的流照常收发，所以标记本身不会让任何连接收到 RST；返回槽位上是否有链路。
func (m *ipMux) SetDraining(idx int, on bool) bool {
	if idx <= 0 || idx >= muxMaxLinks {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.slots[idx]
	if l == nil {
		return false
	}
	l.draining = on
	m.publishLocked()
	return true
}

// RemoveSlot 主动撤下槽位 idx 的链路（不触发 onAIDown 回调，也不重拨）。调用方须保证没有流固定在它上面。
func (m *ipMux) RemoveSlot(idx int) {
	if idx <= 0 || idx >= muxMaxLinks { // 槽位 0 是必须成功的那条，不能被撤
		return
	}
	m.mu.Lock()
	l := m.slots[idx]
	if l != nil {
		m.slots[idx] = nil
		m.publishLocked()
	}
	m.mu.Unlock()
	if l != nil {
		m.dropLink(l)
	}
}

// allSlotsUp 报告槽位 0..n-1 是否都已接入。
func (m *ipMux) allSlotsUp(n int) bool {
	for i := 0; i < n; i++ {
		if !m.AILinkUp(i) {
			return false
		}
	}
	return true
}

// startAIAutoScale 为复用层 m 启动自动增减协程；复用层关闭、被替换或不再是当前复用层时退出。
// 各项参数在启动时复制一份（运行中不再读包级变量）。
//
// 回收分两步，避免“查到没有固定的流”到“撤下链路”之间新连接被固定上去而收到 RST：
// 先把最高槽位标记为回收中（不再接新连接，已固定的流照常走），等过至少两个检查周期（在途的写入都已结束）
// 再查一次，仍没有固定的流才真正撤下；否则恢复。两个周期不是硬保证：极少数拿着旧快照、迟到的纯 SYN 可能被排进已撤下链路的
// 队列而被丢弃，后果只是这个 SYN 重传一次（约 1 秒），不会让已建立的连接收到 RST。
func (e *Engine) startAIAutoScale(m *ipMux) {
	tick, perR, minR, activeWin, quiet, gap, hold, retry := autoScaleTick, autoFlowsPerR, autoMinR, autoActiveWin, autoShrinkQuiet, autoShrinkGap, autoShrinkHold, autoShrinkRetry
	go func() {
		tk := time.NewTicker(tick)
		defer tk.Stop()
		var lastShrink, lowSince, drainSince, nextTry time.Time
		drainIdx, drainGen := -1, uint64(0) // 回收中的槽位及其链路代次（槽位被重拨替换成新链路时不能撤掉新链路）
		abortDrain := func() {
			if drainIdx > 0 {
				m.SetDraining(drainIdx, false)
			}
			drainIdx = -1
		}
		for {
			select {
			case <-m.closeCh:
				return
			case <-tk.C:
			}
			e.ai.mu.Lock()
			current, cur, capN := e.ai.mux == m, e.ai.slots, e.ai.cap
			e.ai.mu.Unlock()
			if !current {
				return
			}
			if !e.ai.enabled.Load() || !m.AILinkUp(0) { // 槽位 0 没起来之前不增减（它接入后会带起其余槽位）
				abortDrain()
				continue
			}
			active := m.cls.flows.activeCount(activeWin)
			want := desiredSlots(active, perR, min(capN, minR), capN)
			if want >= cur {
				lowSince = time.Time{}
			} else if lowSince.IsZero() {
				lowSince = time.Now()
			}

			if drainIdx >= 0 { // 第二步：回收中的槽位
				top := cur - 1
				switch {
				case want >= cur || drainIdx != top || !m.AILinkUp(drainIdx) || m.slotGen(drainIdx) != drainGen:
					abortDrain() // 需求回来了、槽位失败或已被重拨成新链路：恢复
				case time.Since(drainSince) < 2*tick:
					// 等在途的写入结束
				case m.cls.flows.pinnedCount(m.slotGen(drainIdx), quiet) > 0:
					abortDrain() // 回收期间又有流固定上去：恢复，过一阵再试
					nextTry = time.Now().Add(retry)
				default:
					e.ai.mu.Lock()
					ok := e.ai.mux == m && e.ai.slots == cur
					if ok {
						e.ai.slots = top
					}
					e.ai.mu.Unlock()
					if !ok {
						abortDrain()
						break
					}
					m.RemoveSlot(top)
					drainIdx = -1
					lastShrink = time.Now()
					log.Printf("[AI] auto-scale down: %d active flows, ai sessions %d -> %d (cap %d)", active, cur, top, capN)
				}
				continue
			}

			switch {
			case want > cur:
				e.ai.mu.Lock()
				if e.ai.mux == m && e.ai.slots < want {
					e.ai.slots = want
				}
				e.ai.mu.Unlock()
				log.Printf("[AI] auto-scale up: %d active flows, ai sessions %d -> %d (cap %d)", active, cur, want, capN)
				e.startAIExtraSlots(m)
			case want < cur && time.Since(lowSince) >= hold && time.Since(lastShrink) >= gap && !time.Now().Before(nextTry):
				if !m.allSlotsUp(cur) { // 有槽位还在拨号或重拨：先等它们稳定，不在恢复期回收
					continue
				}
				top := cur - 1
				if gen := m.slotGen(top); gen != 0 && m.cls.flows.pinnedCount(gen, quiet) > 0 {
					nextTry = time.Now().Add(retry) // 还有流固定在它上面：过一阵再查（遍历流表有开销，不每个周期都查）
					continue
				}
				if m.SetDraining(top, true) {
					drainIdx, drainGen, drainSince = top, m.slotGen(top), time.Now()
				}
			}
		}
	}()
}
