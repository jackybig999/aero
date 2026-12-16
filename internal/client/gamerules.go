// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// 游戏名单（契约 C15，ADR-0028）：命中的包在 D 会话发送队列里按高优先级发送。
// 下发名单（geodata_game.txt，节点提供）与本地补充文件（game_local.txt，用户编辑）合并。
// 只影响发送顺序，不影响出口、地址与安全属性。解析规则与节点一致（组件隔离，各写一份；格式以 api/gamedata.md 为准，
// 两边的测试都读 api/gamedata.sample.txt 防漂移）。
const (
	gameRulesFileName = "geodata_game.txt" // 下发名单（落盘）
	gameETagFileName  = "geodata_game.etag"
	gameLocalFileName = "game_local.txt" // 本地补充
	gameRulesMaxBytes = 256 << 10
	gameRulesMaxRules = 4096
	gameRulesMaxLine  = 128
	gameMaxPortSpan   = 1000
	gameMinCIDRPrefix = 12
	gameMaxProcName   = 64
	// 覆盖总量上限（契约 C15）：每个文件内按出现顺序先到先得，超出的规则忽略。
	// 防止被入侵的节点下发“全覆盖”名单让所有包都变成高优先级（优先级失效）。
	gameMaxPortsPerProto = 4096    // 每个协议所有端口规则宽度之和
	gameMaxCIDRs         = 256     // cidr 规则条数
	gameMaxCIDRAddrs     = 1 << 22 // cidr 地址数之和（约 4 个 /12）
)

// gameRuleSet 是解析后的名单：端口用位图，匹配每包 O(1)；地址段线性比较（条数很少）。
type gameRuleSet struct {
	udp, tcp   [65536 / 8]byte
	udpN, tcpN int                 // 各协议已登记的端口总宽度（对照 gameMaxPortsPerProto）
	cidrs      []gameNet           // 地址段，已转成“网络地址+掩码”，匹配只需一次与运算
	cidrAddrs  uint64              // cidr 覆盖的地址数之和
	procs      map[string]struct{} // 小写进程名（Windows 客户端使用，见步骤 2d）
	count      int                 // 有效规则条数
}

// gameNet 是一个 IPv4 地址段：addr&mask == net 即命中。
type gameNet struct{ net, mask uint32 }

func (s *gameRuleSet) setPort(bm *[65536 / 8]byte, lo, hi int) {
	for p := lo; p <= hi; p++ {
		bm[p>>3] |= 1 << (p & 7)
	}
}

func hasPort(bm *[65536 / 8]byte, p int) bool { return bm[p>>3]&(1<<(p&7)) != 0 }

// parseGameRules 解析名单文本；无效行忽略；没有任何有效规则返回 nil（调用方据此拒绝整份文件）。
func parseGameRules(data []byte) *gameRuleSet {
	s := &gameRuleSet{procs: map[string]struct{}{}}
	s.add(data)
	if s.count == 0 {
		return nil
	}
	return s
}

// add 把 data 里的有效规则并入 s（受 gameRulesMaxRules 总量限制）。
func (s *gameRuleSet) add(data []byte) {
	for _, line := range strings.Split(string(data), "\n") {
		if s.count >= gameRulesMaxRules {
			return
		}
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || len(line) > gameRulesMaxLine {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		switch f[0] {
		case "udp", "tcp":
			lo, hi, ok := parseGamePortRange(f[1])
			if !ok || hi-lo+1 > gameMaxPortSpan {
				continue
			}
			w := hi - lo + 1
			if f[0] == "udp" {
				if s.udpN+w > gameMaxPortsPerProto {
					continue
				}
				s.udpN += w
				s.setPort(&s.udp, lo, hi)
			} else {
				if s.tcpN+w > gameMaxPortsPerProto {
					continue
				}
				s.tcpN += w
				s.setPort(&s.tcp, lo, hi)
			}
			s.count++
		case "cidr":
			p, err := netip.ParsePrefix(f[1])
			if err != nil || !p.Addr().Is4() || p.Bits() < gameMinCIDRPrefix {
				continue
			}
			n := uint64(1) << (32 - p.Bits())
			if len(s.cidrs) >= gameMaxCIDRs || s.cidrAddrs+n > gameMaxCIDRAddrs {
				continue
			}
			a4 := p.Masked().Addr().As4()
			mask := ^uint32(0) << (32 - p.Bits())
			s.cidrs = append(s.cidrs, gameNet{net: binary.BigEndian.Uint32(a4[:]), mask: mask})
			s.cidrAddrs += n
			s.count++
		case "proc":
			if !validGameProcName(f[1]) {
				continue
			}
			s.procs[strings.ToLower(f[1])] = struct{}{}
			s.count++
		}
	}
}

// geoDisabledByEnv 报告应急开关 AERO_DISABLE_GEODATA=1 是否打开（直连名单与游戏名单共用）。
func geoDisabledByEnv() bool { return os.Getenv("AERO_DISABLE_GEODATA") == "1" }

func validGameProcName(n string) bool {
	if n == "" || len(n) > gameMaxProcName {
		return false
	}
	for _, c := range n {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func parseGamePortRange(s string) (lo, hi int, ok bool) {
	a, b, isRange := strings.Cut(s, "-")
	l, err := strconv.Atoi(a)
	if err != nil || l < 1 || l > 65535 {
		return 0, 0, false
	}
	if !isRange {
		return l, l, true
	}
	h, err := strconv.Atoi(b)
	if err != nil || h < l || h > 65535 {
		return 0, 0, false
	}
	return l, h, true
}

// matchPacket 判断一个 IPv4 包是否命中：目的地址在地址段内（任意协议），或 UDP/TCP 目的端口命中。
// 分片只有首片带端口：非首片只能按地址段匹配。nil 接收者返回 false。
func (s *gameRuleSet) matchPacket(pkt []byte) bool {
	if s == nil {
		return false
	}
	ihl := ipv4Header(pkt)
	if ihl == 0 {
		return false
	}
	if len(s.cidrs) > 0 {
		dst := binary.BigEndian.Uint32(pkt[16:20])
		for _, c := range s.cidrs {
			if dst&c.mask == c.net {
				return true
			}
		}
	}
	if binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 || len(pkt) < ihl+4 {
		return false
	}
	switch pkt[9] {
	case 17:
		return hasPort(&s.udp, int(binary.BigEndian.Uint16(pkt[ihl+2:ihl+4])))
	case 6:
		return hasPort(&s.tcp, int(binary.BigEndian.Uint16(pkt[ihl+2:ihl+4])))
	}
	return false
}

// matchProc 判断进程名（不含路径，不区分大小写）是否在名单里。
func (s *gameRuleSet) matchProc(name string) bool {
	if s == nil {
		return false
	}
	_, ok := s.procs[strings.ToLower(name)]
	return ok
}

// readGameFile 读一份名单文件，限制大小；文件不存在返回 (nil, nil)。
func readGameFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, gameRulesMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > gameRulesMaxBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes limit", filepath.Base(path), gameRulesMaxBytes)
	}
	return b, nil
}

// merge 把 o 的规则并入 s（并集）。两个来源各自已按上限解析，所以下发名单的大小不会挤掉用户的本地补充。
func (s *gameRuleSet) merge(o *gameRuleSet) {
	for i := range s.udp {
		s.udp[i] |= o.udp[i]
		s.tcp[i] |= o.tcp[i]
	}
	s.cidrs = append(s.cidrs, o.cidrs...)
	for k := range o.procs {
		s.procs[k] = struct{}{}
	}
	s.count += o.count
}

// loadGameRuleSet 读取目录下的下发名单与本地补充并合并；两者都没有有效规则返回 (nil, nil)。
// 每个文件单独解析、单独计上限；某个文件读失败只忽略它并把错误带回（另一个文件仍生效）。
func loadGameRuleSet(dir string) (*gameRuleSet, error) {
	merged := &gameRuleSet{procs: map[string]struct{}{}}
	var firstErr error
	for _, name := range []string{gameRulesFileName, gameLocalFileName} {
		b, err := readGameFile(filepath.Join(dir, name))
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("game rules %s: %w", name, err)
			}
			continue
		}
		one := &gameRuleSet{procs: map[string]struct{}{}}
		one.add(b)
		if one.count > 0 {
			merged.merge(one)
		}
	}
	if merged.count == 0 {
		return nil, firstErr
	}
	return merged, firstErr
}

// reloadGameRules 从数据目录重新加载并生效（启动时、同步成功后调用）；返回有效规则条数。
func (e *Engine) reloadGameRules() (int, error) {
	e.gameReloadMu.Lock() // 读盘与发布在同一把锁内：并发的重连与同步不会让旧结果覆盖新结果
	defer e.gameReloadMu.Unlock()
	s, err := loadGameRuleSet(geoDataDir())
	e.gameRules.Store(s) // nil 表示没有名单：只剩缺省的小包优先
	if s == nil {
		return 0, err
	}
	return s.count, err
}

// gameMatch 供发送队列判断一个包是否命中游戏名单。
func (e *Engine) gameMatch(pkt []byte) bool { return e.gameRules.Load().matchPacket(pkt) }

// attachGameHook 把游戏名单接到 D 会话的发送队列上（conn 不是发送队列时什么也不做，例如测试替换了拨号函数）。
// 每次接入（含重连）都重新读一遍名单文件：本地补充文件的修改在下次连接时生效，读盘量很小（上限 256 KiB）。
func (e *Engine) attachGameHook(conn IPPacketConn) {
	pc, ok := conn.(*prioConn)
	if !ok {
		return
	}
	if geoDisabledByEnv() { // AERO_DISABLE_GEODATA=1 同时关闭游戏名单（与直连名单同一个应急开关）
		return
	}
	if n, err := e.reloadGameRules(); err != nil {
		log.Printf("[GAMEDATA] 加载游戏名单有问题（已忽略出错的文件）: %v", err)
	} else if n > 0 {
		log.Printf("[GAMEDATA] 游戏名单生效：%d 条规则", n)
	}
	pc.setGameMatcher(e.gameMatch)
}
