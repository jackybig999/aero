// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// mkTCPFlow 造带目的端口的 IPv4 TCP 包。
func mkTCPFlow(dstLast byte, sport, dport uint16, total int, tag byte) []byte {
	b := mkPkt(6, total, tag)
	b[16], b[17], b[18], b[19] = 8, 8, 8, dstLast
	binary.BigEndian.PutUint16(b[20:22], sport)
	binary.BigEndian.PutUint16(b[22:24], dport)
	return b
}

func TestParseGameRulesSample(t *testing.T) {
	b, err := os.ReadFile("../../api/gamedata.sample.txt")
	if err != nil {
		t.Fatal(err)
	}
	s := parseGameRules(b)
	if s == nil || s.count != 5 {
		t.Fatalf("契约样例应解析出 5 条规则，得到 %+v", s)
	}
	if !s.matchProc("examplegame.EXE") {
		t.Fatal("进程名应不区分大小写匹配")
	}
	if s.matchProc("other.exe") || (*gameRuleSet)(nil).matchProc("x") {
		t.Fatal("不在名单里的进程不应命中")
	}
}

func TestParseGameRulesRejectsInvalid(t *testing.T) {
	if parseGameRules([]byte("# only comments\n\nfoo bar\nudp 0\nudp 1-2000\ncidr 10.0.0.0/8\nproc bad name\n")) != nil {
		t.Fatal("没有任何有效规则时应整体拒绝（返回 nil）")
	}
	s := parseGameRules([]byte("garbage\nudp 3074\r\nudp 99999\n"))
	if s == nil || s.count != 1 {
		t.Fatalf("无效行应被忽略、有效行保留，得到 %+v", s)
	}
	// 总量上限
	var sb strings.Builder
	for i := 0; i < gameRulesMaxRules+100; i++ {
		sb.WriteString("proc X.exe\n")
	}
	if s := parseGameRules([]byte(sb.String())); s == nil || s.count != gameRulesMaxRules {
		t.Fatalf("规则总数应被限制在 %d，得到 %+v", gameRulesMaxRules, s)
	}
}

func TestGameRuleMatchPacket(t *testing.T) {
	s := parseGameRules([]byte("udp 3074\nudp 27000-27100\ntcp 25565\ncidr 203.0.113.0/24\n"))
	frag := mkUDPFlow(1, 1000, 80, 100, 'f')
	binary.BigEndian.PutUint16(frag[6:8], 0x0008) // 非首片（片偏移非 0）
	inCIDR := mkUDPFlow(1, 1000, 80, 100, 'c')
	copy(inCIDR[16:20], []byte{203, 0, 113, 7})
	fragInCIDR := append([]byte(nil), inCIDR...)
	binary.BigEndian.PutUint16(fragInCIDR[6:8], 0x0008)
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"UDP 端口命中", mkUDPFlow(1, 1000, 3074, 100, 'a'), true},
		{"UDP 端口段内", mkUDPFlow(1, 1000, 27050, 100, 'a'), true},
		{"UDP 端口段边界", mkUDPFlow(1, 1000, 27100, 100, 'a'), true},
		{"UDP 端口段外", mkUDPFlow(1, 1000, 27101, 100, 'a'), false},
		{"TCP 端口命中", mkTCPFlow(1, 1000, 25565, 100, 'a'), true},
		{"UDP 规则不命中 TCP 同端口", mkTCPFlow(1, 1000, 3074, 100, 'a'), false},
		{"TCP 规则不命中 UDP 同端口", mkUDPFlow(1, 1000, 25565, 100, 'a'), false},
		{"只按目的端口：源端口命中不算", mkUDPFlow(1, 3074, 80, 100, 'a'), false},
		{"目的地址在段内（UDP）", inCIDR, true},
		{"非首片只按地址段：端口命中的非首片不算", func() []byte {
			f := mkUDPFlow(1, 1000, 3074, 100, 'x')
			binary.BigEndian.PutUint16(f[6:8], 0x0008)
			return f
		}(), false},
		{"非首片在地址段内仍命中", fragInCIDR, true},
		{"非首片未命中", frag, false},
		{"过短的包", []byte{0x45, 0, 0}, false},
		{"IPv6 包不匹配", append([]byte{0x60}, make([]byte, 60)...), false},
	}
	for _, c := range cases {
		if got := s.matchPacket(c.pkt); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	if (*gameRuleSet)(nil).matchPacket(mkUDPFlow(1, 1, 3074, 100, 'a')) {
		t.Fatal("nil 名单不应命中")
	}
}

func TestLoadGameRuleSetMergesDownloadedAndLocal(t *testing.T) {
	dir := t.TempDir()
	if s, err := loadGameRuleSet(dir); s != nil || err != nil {
		t.Fatalf("没有任何文件：期望 (nil, nil)，得到 %v %v", s, err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(gameRulesFileName, "udp 3074\n")
	write(gameLocalFileName, "# 我自己的\nudp 9000\nproc MyGame.exe\n")
	s, err := loadGameRuleSet(dir)
	if err != nil || s == nil || s.count != 3 {
		t.Fatalf("下发与本地补充应合并为 3 条，得到 %+v %v", s, err)
	}
	if !s.matchPacket(mkUDPFlow(1, 1, 3074, 100, 'a')) || !s.matchPacket(mkUDPFlow(1, 1, 9000, 100, 'a')) || !s.matchProc("mygame.exe") {
		t.Fatal("两个来源的规则都应生效")
	}
	// 只有本地补充时也生效（下发文件还没同步）
	if err := os.Remove(filepath.Join(dir, gameRulesFileName)); err != nil {
		t.Fatal(err)
	}
	s, _ = loadGameRuleSet(dir)
	if s == nil || s.matchPacket(mkUDPFlow(1, 1, 3074, 100, 'a')) || !s.matchPacket(mkUDPFlow(1, 1, 9000, 100, 'a')) {
		t.Fatalf("只剩本地补充时应只含本地规则，得到 %+v", s)
	}
	// 超过大小上限的文件被忽略并报错，另一个文件仍生效
	write(gameRulesFileName, strings.Repeat("# x\n", gameRulesMaxBytes/4+10))
	s, err = loadGameRuleSet(dir)
	if err == nil || s == nil || !s.matchPacket(mkUDPFlow(1, 1, 9000, 100, 'a')) {
		t.Fatalf("超限文件应报错但不影响另一个文件，得到 %+v %v", s, err)
	}
}

// 发送队列接入：命中名单的包即使是大 TCP 包、且属于“大流量流”，也走高优先级。
func TestPrioConnGameMatcherOverridesBulk(t *testing.T) {
	g := newGateConn()
	q := newPrioConn(g)
	defer q.Close()
	set := parseGameRules([]byte("tcp 25565\nudp 40000\n"))
	q.setGameMatcher(set.matchPacket)

	q.WritePacket(mkTCPFlow(1, 5000, 80, 1200, '0')) // 卡住发送协程
	prioWaitFor(t, "第一个包到达底层", func() bool { return g.count() == 1 })
	q.WritePacket(mkTCPFlow(1, 5001, 80, 1200, 'L'))    // 普通大 TCP：低
	q.WritePacket(mkTCPFlow(1, 5002, 25565, 1200, 'G')) // 命中 TCP 规则的大包：高
	q.WritePacket(mkUDPFlow(2, 6000, 40000, 1200, 'U')) // 命中 UDP 规则的大包：高（本身是大流量流）
	for range 4 {
		g.gate <- struct{}{}
	}
	prioWaitFor(t, "全部发出", func() bool { return g.count() == 4 })
	if got := g.tags(); got != "0GUL" {
		t.Fatalf("发送顺序 = %q，期望 0GUL（命中名单的大包先于普通大包）", got)
	}

	// 取消名单后不再命中
	q.setGameMatcher(nil)
	if q.game.Load() != nil {
		t.Fatal("setGameMatcher(nil) 应清除判定函数")
	}
}

// 覆盖总量上限（契约 C15）：防止“全覆盖”名单使优先级失效。
func TestGameRulesCoverageBudgets(t *testing.T) {
	// 每协议端口总宽度 ≤ 4096：4 条 1000 宽可以，第 5 条（再 1000）超过 4096，被忽略；但窄的仍能放进剩余额度
	var sb strings.Builder
	for i := 0; i < 5; i++ {
		lo := 1000 + i*1000
		sb.WriteString("udp " + strconv.Itoa(lo) + "-" + strconv.Itoa(lo+999) + "\n")
	}
	sb.WriteString("udp 60000-60095\n") // 4000 + 96 = 4096，恰好放得下
	sb.WriteString("udp 61000\n")       // 再 1 个就超了
	s := parseGameRules([]byte(sb.String()))
	if s == nil || s.udpN != 4096 {
		t.Fatalf("udp 端口总宽度应恰为 4096，得到 %+v", s)
	}
	if s.matchPacket(mkUDPFlow(1, 1, 5500, 100, 'a')) {
		t.Error("第 5 条宽端口规则超限，应被忽略")
	}
	if !s.matchPacket(mkUDPFlow(1, 1, 60050, 100, 'a')) || s.matchPacket(mkUDPFlow(1, 1, 61000, 100, 'a')) {
		t.Error("恰好放得下的规则应生效，再多一个应被忽略")
	}
	if s.tcpN != 0 {
		t.Error("tcp 与 udp 的额度互相独立")
	}

	// cidr：条数 ≤ 256
	sb.Reset()
	for i := 0; i < 300; i++ {
		sb.WriteString("cidr 10." + strconv.Itoa(i%256) + ".0.0/24\n")
	}
	if s := parseGameRules([]byte(sb.String())); s == nil || len(s.cidrs) != gameMaxCIDRs {
		t.Fatalf("cidr 条数应被限制在 %d，得到 %+v", gameMaxCIDRs, s)
	}
	// cidr：地址数之和 ≤ 2^22（5 个 /12 = 5×2^20 超限，只收前 4 个）
	sb.Reset()
	for i := 0; i < 5; i++ {
		sb.WriteString("cidr " + strconv.Itoa(16+i*16) + ".0.0.0/12\n")
	}
	s = parseGameRules([]byte(sb.String()))
	if s == nil || len(s.cidrs) != 4 {
		t.Fatalf("5 个 /12 应只收 4 个，得到 %+v", s)
	}
	if s.matchPacket(func() []byte { p := mkUDPFlow(1, 1, 80, 100, 'a'); copy(p[16:20], []byte{96, 0, 0, 1}); return p }()) {
		t.Error("超限的第 5 个地址段不应命中")
	}
}

// 每个文件单独计上限：下发名单把条数用满，本地补充仍然生效（不被静默挤掉）。
func TestLoadGameRuleSetPerFileCaps(t *testing.T) {
	dir := t.TempDir()
	var sb strings.Builder
	for i := 0; i < gameRulesMaxRules+10; i++ {
		sb.WriteString("proc P.exe\n")
	}
	if err := os.WriteFile(filepath.Join(dir, gameRulesFileName), []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, gameLocalFileName), []byte("udp 9000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := loadGameRuleSet(dir)
	if err != nil || s == nil || !s.matchPacket(mkUDPFlow(1, 1, 9000, 100, 'a')) {
		t.Fatalf("下发名单用满条数后，本地补充仍应生效，得到 %+v %v", s, err)
	}
}

// 并发重载与发布不会让旧结果覆盖新结果（reloadGameRules 在锁内读盘并发布）。
func TestReloadGameRulesConcurrent(t *testing.T) {
	dir := geoTestEnv(t)
	if err := os.WriteFile(filepath.Join(dir, gameLocalFileName), []byte("udp 9000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	eng := NewEngine()
	t.Cleanup(func() { _ = eng.Close() })
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, _ = eng.reloadGameRules()
				_ = eng.gameMatch(mkUDPFlow(1, 1, 9000, 100, 'a'))
			}
		}()
	}
	wg.Wait()
	if !eng.gameMatch(mkUDPFlow(1, 1, 9000, 100, 'a')) {
		t.Fatal("并发重载后名单应有效")
	}
}

// 应急开关 AERO_DISABLE_GEODATA=1 同时关闭游戏名单：接入发送队列时不读盘、不设置判定。
func TestAttachGameHookRespectsDisableEnv(t *testing.T) {
	dir := geoTestEnv(t)
	if err := os.WriteFile(filepath.Join(dir, gameLocalFileName), []byte("udp 9000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	eng := NewEngine()
	t.Cleanup(func() { _ = eng.Close() })
	g := newGateConn()
	q := newPrioConn(g)
	defer q.Close()

	t.Setenv("AERO_DISABLE_GEODATA", "1")
	eng.attachGameHook(q)
	if eng.gameMatch(mkUDPFlow(1, 1, 9000, 100, 'a')) || q.game.Load() != nil {
		t.Fatal("应急开关打开时不应加载游戏名单")
	}
	t.Setenv("AERO_DISABLE_GEODATA", "")
	eng.attachGameHook(q)
	if !eng.gameMatch(mkUDPFlow(1, 1, 9000, 100, 'a')) || q.game.Load() == nil {
		t.Fatal("关闭应急开关后应加载并接入")
	}
}
