// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"encoding/binary"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// D 会话的两级发送队列（ADR-0028 步骤 1，落实 ADR-0017 决定 5）。
//
// 背景：D 会话把 IP 包放进 QUIC DATAGRAM。quic-go 的数据报发送队列只有 32 帧且先进先出，所有包共用；
// RFC 9297 §2.1 没有定义数据报的优先级，所以优先要在实现层做。没有这一层时，大流量（下载、HTTP/3）会占满队列，
// 游戏、DNS 等小包排在后面，延迟被拉高。
//
// 做法：写入前分两级。高优先级：ICMP、小 UDP 包（含 DNS、游戏常见的小包）、命中 isHigh 钩子的包；其余为低优先级。
// 发送协程高优先级先发，但每连续发 prioHiBurst 个高优先级包就让一个低优先级包插进来，低优先级不会被饿死。
// 两级队列都有长度上限，满了丢新包（丢尾）：对内层 TCP 这是正常的拥塞信号，也避免无限排队（RFC 9484 §10 要求不要增加突发性）。
//
// 不改线上契约；与 R 会话无关（R 会话的包不经过这里）。
const (
	// 以下数值是估算，待实测校正。
	prioHiCap    = 256 // 高优先级队列长度（包数）
	prioLoCap    = 128 // 低优先级队列长度；128 个 1200 字节的包在 5 Mbit/s 下约 250ms，再长只会增加延迟
	prioSmallUDP = 300 // IP 总长度不超过它的 UDP 包算小包
	prioHiBurst  = 8   // 连续发这么多高优先级包后，让一个低优先级包插进来
	prioICMPCap  = 8   // 底层写入返回的 ICMP 回包（如 Packet Too Big）的暂存条数
	// 同一条 UDP 流里出现过大包，它的小包也按低优先级排（避免小包越过同流里排队的大包造成乱序，
	// 内层 QUIC 会把被越过的大包误判为丢失）。登记保留这么久、最多这么多条。
	prioBulkLinger = 10 * time.Second
	prioBulkMax    = 1024
)

// prioCloseWait 是 Close 等待发送协程退出的上限：D 会话与 Session 共用 QUIC 连接，关底层不一定能唤醒
// 卡在 quic-go 数据报队列里的写入（路径已断、连接未到空闲超时时），不能无限等（L0 §8.1/§9.2）。
const prioCloseWait = time.Second

// 发送队列的缓冲池：包缓冲 2048 字节（TUN MTU 1280 以内都放得下），更大的包直接分配。
const prioBufSize = 2048

var prioBufPool = sync.Pool{New: func() any { b := make([]byte, prioBufSize); return &b }}

// prioGetBuf 返回长度为 n 的缓冲；n 不超过 prioBufSize 时来自池。
func prioGetBuf(n int) []byte {
	if n <= prioBufSize {
		b := *(prioBufPool.Get().(*[]byte))
		return b[:n]
	}
	return make([]byte, n)
}

func prioPutBuf(b []byte) {
	if cap(b) == prioBufSize {
		b = b[:prioBufSize]
		prioBufPool.Put(&b)
	}
}

// prioConn 在 IPPacketConn 外加两级发送队列。读方向不变。
type prioConn struct {
	inner IPPacketConn
	// game 判断一个包是否命中游戏名单（ADR-0028 步骤 2）；命中的包一律高优先级，不受“大流量流”降级影响。
	// 原子指针：重连后由引擎在新连接上设置，设置与写入可并发。
	game atomic.Pointer[func([]byte) bool]

	hi, lo  chan []byte
	icmp    chan []byte // 底层 WritePacket 返回的回写包，下一次 WritePacket 时带回给泵
	closeCh chan struct{}
	failCh  chan struct{} // 底层写失败后关闭
	once    sync.Once
	failMu  sync.Mutex
	failErr error
	wg      sync.WaitGroup

	hiDropped atomic.Uint64
	loDropped atomic.Uint64

	bulkMu  sync.Mutex
	bulkUDP map[uint64]time.Time // 出现过大包的 IPv4 UDP 流 → 登记到期时间
	now     func() time.Time
}

var _ IPPacketConn = (*prioConn)(nil)

// newPrioConn 创建带两级队列的连接并启动发送协程；Close 时退出。
func newPrioConn(inner IPPacketConn) *prioConn {
	q := &prioConn{
		inner:   inner,
		hi:      make(chan []byte, prioHiCap),
		lo:      make(chan []byte, prioLoCap),
		icmp:    make(chan []byte, prioICMPCap),
		closeCh: make(chan struct{}),
		failCh:  make(chan struct{}),
		bulkUDP: make(map[uint64]time.Time),
		now:     time.Now,
	}
	q.wg.Add(1)
	go q.run()
	return q
}

// latencySensitive 是缺省的高优先级判定：ICMP / ICMPv6、总长度不超过 prioSmallUDP 的 UDP。
func latencySensitive(b []byte) bool {
	if len(b) < 20 {
		return false
	}
	switch b[0] >> 4 {
	case 4:
		switch b[9] {
		case 1: // ICMP
			return true
		case 17: // UDP
			return len(b) <= prioSmallUDP
		}
	case 6:
		if len(b) < 40 {
			return false
		}
		switch b[6] {
		case 58: // ICMPv6
			return true
		case 17:
			return len(b) <= prioSmallUDP
		}
	}
	return false
}

// setGameMatcher 设置游戏名单判定函数（nil 表示不用）。
func (q *prioConn) setGameMatcher(f func([]byte) bool) {
	if f == nil {
		q.game.Store(nil)
		return
	}
	q.game.Store(&f)
}

func (q *prioConn) ReadPacket(b []byte) (int, error) { return q.inner.ReadPacket(b) }

// WritePacket 把包放进对应优先级的队列后立即返回（不等底层写完）。队列满时丢掉这个包。
// 底层写入的失败与 ICMP 回包在这里带回：失败就返回错误（泵据此断开重拨），ICMP 回包原样交给泵写回 TUN。
func (q *prioConn) WritePacket(b []byte) ([]byte, error) {
	if err := q.failure(); err != nil {
		return nil, err
	}
	select {
	case <-q.closeCh:
		return nil, net.ErrClosed
	default:
	}
	p := prioGetBuf(len(b))
	copy(p, b)
	ch, dropped := q.lo, &q.loDropped
	bulk := q.bulkFlow(b) // 先登记（大包会登记它所在的流），再决定优先级
	game := false
	if m := q.game.Load(); m != nil {
		game = (*m)(b)
	}
	if game || (latencySensitive(b) && !bulk) {
		ch, dropped = q.hi, &q.hiDropped
	}
	select {
	case ch <- p:
	default:
		dropped.Add(1)
		prioPutBuf(p)
	}
	select {
	case ic := <-q.icmp:
		return ic, nil
	default:
		return nil, nil
	}
}

// bulkFlow 只看 IPv4 UDP：包超过 prioSmallUDP 就登记这条流（源端口、目的地址与端口）；返回这条流此刻是否在登记里。
// 其他包返回 false。表满时清空重来（登记只影响优先级，不影响正确性）。
func (q *prioConn) bulkFlow(b []byte) bool {
	ihl := ipv4Header(b)
	if ihl == 0 || b[9] != 17 || len(b) < ihl+4 {
		return false
	}
	key := uint64(binary.BigEndian.Uint32(b[16:20]))<<32 |
		uint64(binary.BigEndian.Uint16(b[ihl:ihl+2]))<<16 | uint64(binary.BigEndian.Uint16(b[ihl+2:ihl+4]))
	now := q.now()
	q.bulkMu.Lock()
	defer q.bulkMu.Unlock()
	if len(b) > prioSmallUDP {
		if len(q.bulkUDP) >= prioBulkMax {
			clear(q.bulkUDP)
		}
		q.bulkUDP[key] = now.Add(prioBulkLinger)
		return true
	}
	until, ok := q.bulkUDP[key]
	if !ok {
		return false
	}
	if now.After(until) {
		delete(q.bulkUDP, key)
		return false
	}
	return true
}

func (q *prioConn) failure() error {
	select {
	case <-q.failCh:
		q.failMu.Lock()
		defer q.failMu.Unlock()
		return q.failErr
	default:
		return nil
	}
}

// run 是唯一的发送协程：高优先级先发，连续 prioHiBurst 个后让一个低优先级插入。
func (q *prioConn) run() {
	defer q.wg.Done()
	streak := 0
	for {
		var p []byte
		if streak < prioHiBurst {
			select {
			case p = <-q.hi:
				streak++
			default:
			}
		}
		if p == nil {
			select {
			case p = <-q.lo:
				streak = 0
			default:
				select {
				case p = <-q.hi:
					streak++
				case p = <-q.lo:
					streak = 0
				case <-q.closeCh:
					return
				}
			}
		}
		ic, err := q.inner.WritePacket(p)
		prioPutBuf(p)
		if err != nil {
			q.failMu.Lock()
			q.failErr = err
			q.failMu.Unlock()
			close(q.failCh)
			return
		}
		if ic != nil {
			select {
			case q.icmp <- ic:
			default: // 暂存已满：丢弃回包，发送方会按自己的重传处理
			}
		}
	}
}

// Close 停止发送协程、释放未发出的包并关闭底层连接。可重复调用。
func (q *prioConn) Close() error {
	var err error
	q.once.Do(func() {
		close(q.closeCh)
		err = q.inner.Close() // 先关底层，让可能阻塞在写入里的发送协程尽快返回
		done := make(chan struct{})
		go func() { q.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(prioCloseWait):
			log.Printf("[QUEUE] D 发送协程在 %v 内没有退出（底层写入卡住），继续关闭", prioCloseWait)
		}
		for _, ch := range []chan []byte{q.hi, q.lo} {
			for drained := false; !drained; {
				select {
				case p := <-ch:
					prioPutBuf(p)
				default:
					drained = true
				}
			}
		}
		if h, l := q.hiDropped.Load(), q.loDropped.Load(); h+l > 0 {
			log.Printf("[QUEUE] D 发送队列丢包：高优先级 %d，低优先级 %d", h, l)
		}
	})
	return err
}
