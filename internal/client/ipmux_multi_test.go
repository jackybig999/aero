// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// ADR-0023：多条 ai 链路。夹具在槽位 0..n-1 各接入一条链路，地址互不相同。
type multiLinkFixture struct {
	*muxFixture
	conns []*fakeConn
	addrs []netip.Addr
	down  chan int // aiDown 回调收到的槽位序号
}

func newMultiLinkFixture(t *testing.T, n int) *multiLinkFixture {
	t.Helper()
	f := &multiLinkFixture{muxFixture: newMuxFixture(t), down: make(chan int, 32)}
	f.cls.reliableTCP.Store(true)
	f.m.SetAIDownHandler(func(idx int, _ error) { f.down <- idx })
	for i := 0; i < n; i++ {
		c := newFakeConn()
		addr := netip.AddrFrom4([4]byte{10, 88, 128, byte(10 + i)})
		if err := f.m.AttachAI(i, c, addr); err != nil {
			t.Fatal(err)
		}
		f.conns, f.addrs = append(f.conns, c), append(f.addrs, addr)
	}
	return f
}

// linkUps 返回各槽位上行包计数（空槽位为 0）。
func (f *multiLinkFixture) linkUps() []uint64 {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	out := make([]uint64, len(f.conns))
	for i := range out {
		if l := f.m.slots[i]; l != nil {
			out[i] = l.up.Load()
		}
	}
	return out
}

// send 写一个包，返回它被排入的槽位（-1 表示没有进任何 ai 链路：default、RST 或丢弃）和 WritePacket 的返回包。
func (f *multiLinkFixture) send(t *testing.T, pkt []byte) (slot int, reply []byte) {
	t.Helper()
	before := f.linkUps()
	reply, err := f.m.WritePacket(pkt)
	if err != nil {
		t.Fatal(err)
	}
	slot = -1
	for i, a := range f.linkUps() {
		if a != before[i] {
			if slot != -1 {
				t.Fatalf("one packet queued on two links")
			}
			slot = i
		}
	}
	return slot, reply
}

func isRST(p []byte) bool { return p != nil && len(p) >= 34 && p[20+13]&0x04 != 0 }

// 新连接按五元组哈希分摊到各条链路；每条流的后续包始终走同一条；源地址是所在链路的地址。
func TestMuxMultiLinkSpreadsAndPinsFlows(t *testing.T) {
	const links, flows = 4, 400
	f := newMultiLinkFixture(t, links)
	pinned := make(map[uint16]int, flows)
	for i := 0; i < flows; i++ {
		sport := uint16(40000 + i)
		slot, _ := f.send(t, tcpWithFlags(natTun, otherHost, sport, 443, fSYN, 0))
		if slot < 0 {
			t.Fatalf("flow %d did not go to R", i)
		}
		pinned[sport] = slot
	}
	ups := f.linkUps()
	for i, n := range ups {
		if n < flows/links/2 { // 期望每条约 100；不到一半说明哈希严重偏斜
			t.Errorf("link %d got only %d of %d flows (all: %v)", i, n, flows, ups)
		}
	}
	// 后续包留在同一条链路上，且不随时间漂移。
	for round := 0; round < 3; round++ {
		for sport, want := range pinned {
			if slot, reply := f.send(t, tcpWithFlags(natTun, otherHost, sport, 443, fACK, 100)); slot != want || reply != nil {
				t.Fatalf("flow %d moved from link %d to %d (reply %v)", sport, want, slot, reply)
			}
		}
	}
	// 每条链路收到的包源地址都是它自己的地址。
	for i, c := range f.conns {
		for n := 0; n < 5; n++ {
			p := c.recv(t)
			if got := netip.AddrFrom4([4]byte(p[12:16])); got != f.addrs[i] {
				t.Fatalf("link %d carried a packet with source %v, want %v", i, got, f.addrs[i])
			}
		}
	}
	f.d.expectNothing(t) // 没有流漏到 default
}

// 链路数量变化不让已有的流漂移：流记着自己的链路代次；新连接只在当时可用的链路里选。
func TestMuxMultiLinkFailureOnlyAffectsItsFlows(t *testing.T) {
	f := newMultiLinkFixture(t, 3)
	pinned := map[uint16]int{}
	for i := 0; i < 90; i++ {
		sport := uint16(41000 + i)
		slot, _ := f.send(t, tcpWithFlags(natTun, otherHost, sport, 443, fSYN, 0))
		pinned[sport] = slot
	}
	for slot := 0; slot < 3; slot++ {
		found := false
		for _, s := range pinned {
			found = found || s == slot
		}
		if !found {
			t.Fatalf("no flow landed on link %d; distribution broke", slot)
		}
	}
	// 槽位 1 的链路读失败。
	f.conns[1].readErr <- errors.New("boom")
	select {
	case idx := <-f.down:
		if idx != 1 {
			t.Fatalf("aiDown idx = %d, want 1", idx)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("aiDown not called")
	}
	if !f.m.AIAvailable() {
		t.Fatal("R must stay available while other links are up")
	}
	if got := f.m.stats.aiLinksFailed.Load(); got != 1 {
		t.Fatalf("aiLinksFailed = %d", got)
	}
	select {
	case <-f.conns[1].closed:
	case <-time.After(3 * time.Second):
		t.Fatal("failed link was not closed")
	}
	// 固定在槽位 1 上的流收到 RST（不改走别的链路，也不漏到 default）；其他流照常。
	for sport, was := range pinned {
		slot, reply := f.send(t, tcpWithFlags(natTun, otherHost, sport, 443, fACK, 100))
		if was == 1 {
			if slot != -1 || !isRST(reply) {
				t.Fatalf("flow %d on the failed link: slot=%d reply=%v, want RST", sport, slot, reply)
			}
		} else if slot != was || reply != nil {
			t.Fatalf("flow %d on healthy link %d: slot=%d reply=%v", sport, was, slot, reply)
		}
	}
	f.d.expectNothing(t)
	// 新连接不会再选到失败的槽位。
	for i := 0; i < 60; i++ {
		slot, _ := f.send(t, tcpWithFlags(natTun, otherHost, uint16(42000+i), 443, fSYN, 0))
		if slot != 0 && slot != 2 {
			t.Fatalf("new flow went to slot %d, want 0 or 2", slot)
		}
	}
}

// 槽位被替换（重拨后地址变了）：只有固定在旧链路上的流收到 RST；新连接可以用新链路。
func TestMuxMultiLinkReplaceSlot(t *testing.T) {
	f := newMultiLinkFixture(t, 3)
	pinned := map[uint16]int{}
	for i := 0; i < 60; i++ {
		sport := uint16(43000 + i)
		slot, _ := f.send(t, tcpWithFlags(natTun, otherHost, sport, 443, fSYN, 0))
		pinned[sport] = slot
	}
	newConn := newFakeConn()
	newAddr := netip.MustParseAddr("10.88.128.99")
	if err := f.m.AttachAI(2, newConn, newAddr); err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.conns[2].closed: // 旧链路被关闭
	case <-time.After(3 * time.Second):
		t.Fatal("replaced link was not closed")
	}
	for sport, was := range pinned {
		slot, reply := f.send(t, tcpWithFlags(natTun, otherHost, sport, 443, fACK, 100))
		if was == 2 {
			if slot != -1 || !isRST(reply) {
				t.Fatalf("flow %d on the replaced link: slot=%d reply=%v, want RST", sport, slot, reply)
			}
		} else if slot != was || reply != nil {
			t.Fatalf("flow %d on untouched link %d: slot=%d reply=%v", sport, was, slot, reply)
		}
	}
	// 新连接里有的落到新链路，源地址是新地址。
	hit := false
	for i := 0; i < 60 && !hit; i++ {
		if slot, _ := f.send(t, tcpWithFlags(natTun, otherHost, uint16(44000+i), 443, fSYN, 0)); slot == 2 {
			hit = true
		}
	}
	if !hit {
		t.Fatal("no new flow used the replacement link")
	}
	if got := netip.AddrFrom4([4]byte(newConn.recv(t)[12:16])); got != newAddr {
		t.Fatalf("replacement link source = %v, want %v", got, newAddr)
	}
}

// 全部链路都没了：与单链路时一致（fail-closed）：已固定的普通 TCP 流 RST，新的 AI 连接 ICMP 不可达，新普通连接留在 default。
func TestMuxMultiLinkAllGoneFailsClosed(t *testing.T) {
	f := newMultiLinkFixture(t, 3)
	for i := 0; i < 20; i++ {
		f.send(t, tcpWithFlags(natTun, otherHost, uint16(45000+i), 443, fSYN, 0))
	}
	f.m.DetachAI()
	if f.m.AIAvailable() {
		t.Fatal("AIAvailable after DetachAI")
	}
	for i, c := range f.conns {
		select {
		case <-c.closed:
		case <-time.After(3 * time.Second):
			t.Fatalf("link %d not closed by DetachAI", i)
		}
	}
	if _, reply := f.send(t, tcpWithFlags(natTun, otherHost, 45000, 443, fACK, 100)); !isRST(reply) {
		t.Fatalf("pinned flow after all links gone: %v, want RST", reply)
	}
	if _, reply := f.send(t, tcpWithFlags(natTun, aiHost, 46000, 443, fSYN, 0)); reply == nil || reply[9] != 1 {
		t.Fatalf("new AI connection must get ICMP unreachable, got %v", reply)
	}
	if _, reply := f.send(t, tcpWithFlags(natTun, otherHost, 46001, 443, fSYN, 0)); reply != nil {
		t.Fatalf("new ordinary connection must stay on default, got %v", reply)
	}
	f.d.recv(t)
}

func TestMuxAttachAISlotRange(t *testing.T) {
	f := newMuxFixture(t)
	for _, idx := range []int{-1, muxMaxLinks, muxMaxLinks + 5} {
		c := newFakeConn()
		if err := f.m.AttachAI(idx, c, natAI); err == nil {
			t.Fatalf("slot %d accepted", idx)
		}
		select {
		case <-c.closed:
		default:
			t.Fatalf("conn of rejected slot %d was not closed (ownership must transfer)", idx)
		}
	}
	if f.m.AIAvailable() {
		t.Fatal("a rejected attach made R available")
	}
	// 最后一个合法槽位可用。
	if err := f.m.AttachAI(muxMaxLinks-1, newFakeConn(), natAI); err != nil {
		t.Fatal(err)
	}
	if !f.m.AIAvailable() {
		t.Fatal("last slot not available")
	}
	// 复用层关闭后接入被拒，连接被关闭。
	_ = f.m.Close()
	c := newFakeConn()
	if err := f.m.AttachAI(1, c, natAI); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("attach after close: %v", err)
	}
	select {
	case <-c.closed:
	default:
		t.Fatal("conn passed to a closed mux was not closed (ownership must transfer)")
	}
}

// 多个槽位同时接入、替换、失败、整体断开，同时有多个写协程发包（-race）：不 panic、不死锁、不返回错误，
// 结束后复用层能正常关闭，没有协程泄漏（Close 等待内部协程退出）。
func TestMuxMultiLinkConcurrentChurn(t *testing.T) {
	f := newMuxFixture(t)
	f.cls.reliableTCP.Store(true)
	f.m.SetAIDownHandler(func(int, error) {})
	stop := make(chan struct{})
	var bg sync.WaitGroup
	drain := func(c *fakeConn) {
		defer bg.Done()
		for {
			select {
			case <-c.out:
			case <-c.closed:
				return
			case <-stop:
				return
			}
		}
	}
	bg.Add(1)
	go drain(f.d)
	var churn sync.WaitGroup
	for slot := 0; slot < 4; slot++ { // 每个槽位一个协程：反复接入（替换）、偶尔让链路读失败
		churn.Add(1)
		go func(slot int) {
			defer churn.Done()
			addr := netip.AddrFrom4([4]byte{10, 88, 128, byte(20 + slot)})
			for i := 0; i < 80; i++ {
				c := newFakeConn()
				bg.Add(1)
				go drain(c)
				if err := f.m.AttachAI(slot, c, addr); err != nil {
					t.Errorf("slot %d attach: %v", slot, err)
					return
				}
				if i%4 == 1 {
					select {
					case c.readErr <- errors.New("churn"):
					default:
					}
				}
				time.Sleep(200 * time.Microsecond)
			}
		}(slot)
	}
	churn.Add(1)
	go func() { // 偶尔整体断开
		defer churn.Done()
		for i := 0; i < 15; i++ {
			time.Sleep(2 * time.Millisecond)
			f.m.DetachAI()
		}
	}()
	var writers sync.WaitGroup
	for g := 0; g < 4; g++ {
		writers.Add(1)
		go func(g int) {
			defer writers.Done()
			for i := 0; i < 600; i++ {
				port := uint16(47000 + g*1000 + i%60)
				flags := byte(fACK)
				if i%20 == 0 {
					flags = fSYN
				}
				if _, err := f.m.WritePacket(tcpWithFlags(natTun, otherHost, port, 443, flags, 100)); err != nil {
					t.Errorf("WritePacket: %v", err)
					return
				}
			}
		}(g)
	}
	writers.Wait()
	churn.Wait()
	close(stop)
	done := make(chan struct{})
	go func() { _ = f.m.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return")
	}
	bg.Wait()
}

// 分类器：同一五元组的选择稳定；单链路时就是那条；多链路时 1000 个端口大致均匀。
func TestPickGenStableAndBalanced(t *testing.T) {
	k := tcpFlowKey{dst: otherHost, sport: 40000, dport: 443}
	if got := pickGen([]uint64{7}, k); got != 7 {
		t.Fatalf("single link: %d", got)
	}
	gens := []uint64{11, 12, 13, 14, 15, 16, 17, 18}
	first := pickGen(gens, k)
	for i := 0; i < 5; i++ {
		if pickGen(gens, k) != first {
			t.Fatal("pickGen not deterministic")
		}
	}
	for _, n := range []int{2, 3, 4, 8, 16} {
		gs := make([]uint64, n)
		for i := range gs {
			gs[i] = uint64(100 + i)
		}
		count := map[uint64]int{}
		const total = 4000
		for p := 0; p < total; p++ {
			count[pickGen(gs, tcpFlowKey{dst: otherHost, sport: uint16(32768 + p), dport: 443})]++
		}
		for _, g := range gs {
			if c := count[g]; c < total/n/2 || c > total/n*3/2 {
				t.Errorf("n=%d: link %d got %d of %d (want about %d)", n, g, c, total, total/n)
			}
		}
	}
}

// ADR-0025：回收中的链路不接新连接，但已固定在它上面的流照常收发（不 RST）；撤下之后那些流才收到 RST。
func TestMuxDrainingLinkKeepsExistingFlowsButTakesNoNewOnes(t *testing.T) {
	f := newMultiLinkFixture(t, 3)
	// 先让一批流固定下来
	pinned := map[uint16]int{}
	for i := 0; i < 90; i++ {
		sport := uint16(46000 + i)
		slot, _ := f.send(t, tcpWithFlags(natTun, otherHost, sport, 443, fSYN, 0))
		pinned[sport] = slot
	}
	if !f.m.SetDraining(2, true) {
		t.Fatal("SetDraining 找不到槽位 2")
	}
	// 新连接一条也不会去槽位 2
	for i := 0; i < 120; i++ {
		slot, _ := f.send(t, tcpWithFlags(natTun, otherHost, uint16(47000+i), 443, fSYN, 0))
		if slot == 2 || slot < 0 {
			t.Fatalf("新连接 %d 落到了 %d（回收中的槽位 2 不应接新连接）", i, slot)
		}
	}
	// 已固定在槽位 2 上的流照常走，不 RST
	n := 0
	for sport, slot := range pinned {
		if slot != 2 {
			continue
		}
		n++
		if got, reply := f.send(t, tcpWithFlags(natTun, otherHost, sport, 443, fACK, 100)); got != 2 || reply != nil {
			t.Fatalf("回收中槽位上的流 %d 被改道或 RST：slot=%d reply=%v", sport, got, reply)
		}
	}
	if n == 0 {
		t.Fatal("夹具里没有流落在槽位 2 上，用例无效")
	}
	// 恢复后又能接新连接
	f.m.SetDraining(2, false)
	got2 := false
	for i := 0; i < 200 && !got2; i++ {
		slot, _ := f.send(t, tcpWithFlags(natTun, otherHost, uint16(48000+i), 443, fSYN, 0))
		got2 = slot == 2
	}
	if !got2 {
		t.Fatal("恢复后槽位 2 应重新接新连接")
	}
	// 撤下之后，固定在它上面的老流收到 RST（这就是为什么撤下前必须确认没有固定的流）
	f.m.RemoveSlot(2)
	for sport, slot := range pinned {
		if slot == 2 {
			if _, reply := f.send(t, tcpWithFlags(natTun, otherHost, sport, 443, fACK, 100)); !isRST(reply) {
				t.Fatalf("撤下后老流 %d 应收到 RST", sport)
			}
			break
		}
	}
}
