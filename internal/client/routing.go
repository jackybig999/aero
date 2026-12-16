// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// 出站与路由规则文件（docs/routing-rules.md）：决定一条经隧道的 TCP 连接从哪个出口出去。
//   - 出站有两个：vps（从 VPS 直接出网，缺省）与 chain（经 VPS 再从住宅网关出网，网关在 chain_proxy.json / 主页里配置）。
//     chain 一定先经过 VPS，不是直连；直连（国内分流）由分流引擎另行决定，不在这里。
//   - 规则写在数据目录的 routing_rules.txt：每行一条，按文件顺序匹配，第一条命中的生效；没有命中用 default。
//   - 没有这个文件（或没有任何有效规则、也没有 default）时保持原行为：主页里开了链式就全部走 chain，没开就全部走 vps。
//   - 规则要求 chain 而链式出站没有配置好时，连接直接失败（fail-closed），绝不回落到 VPS 出口。
const (
	routingFileName    = "routing_rules.txt"
	routingMaxBytes    = 256 << 10
	routingMaxRules    = 4096
	routingMaxLine     = 256
	routingReloadEvery = 5 * time.Second // 检查文件是否变化的最小间隔（只 stat，不读盘）
)

type outbound uint8

const (
	outLegacy outbound = iota // 没有规则决定：沿用主页里的链式开关
	outVPS                    // 从 VPS 直接出网
	outChain                  // 经 VPS 再从住宅网关出网
)

func (o outbound) String() string {
	switch o {
	case outVPS:
		return "vps"
	case outChain:
		return "chain"
	}
	return "legacy"
}

func parseOutbound(s string) (outbound, bool) {
	switch strings.ToLower(s) {
	case "vps":
		return outVPS, true
	case "chain":
		return outChain, true
	}
	return outLegacy, false
}

type routingKind uint8

const (
	rkSuffix routingKind = iota
	rkKeyword
	rkExact
	rkCIDR
	rkPort
)

type routingRule struct {
	kind routingKind
	text string // 小写的域名后缀/关键字/完整域名
	cidr netip.Prefix
	port uint16
	out  outbound
}

// routingRules 是解析后的规则集。
type routingRules struct {
	rules []routingRule
	def   outbound // default 行；outLegacy 表示没写
	// chainByDomain：有“域名规则 → chain”。目标是 IP 而反查不到域名时，这类规则无法判断（CDN 一个 IP 多个域名、
	// 应用自带 DoH、写死 IP、IPv6 目标都查不到名字），此时宁可走 chain，也不能悄悄走 VPS 出口暴露机房 IP。
	chainByDomain bool
}

// parseRoutingRules 解析规则文件；无效行被忽略并作为警告返回。没有任何有效规则也没有 default 返回 nil。
func parseRoutingRules(data []byte) (*routingRules, []string) {
	rs := &routingRules{}
	var warns []string
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if h := strings.IndexByte(line, '#'); h >= 0 {
			line = strings.TrimSpace(line[:h])
		}
		if line == "" {
			continue
		}
		bad := func(why string) { warns = append(warns, fmt.Sprintf("line %d: %s", i+1, why)) }
		if len(line) > routingMaxLine {
			bad("too long")
			continue
		}
		f := strings.Fields(line)
		if f[0] == "default" {
			if len(f) != 2 {
				bad("default needs one outbound (vps|chain)")
				continue
			}
			o, ok := parseOutbound(f[1])
			if !ok {
				bad("unknown outbound " + strconv.Quote(f[1]))
				continue
			}
			rs.def = o
			continue
		}
		if len(f) != 3 {
			bad("expected: <type> <value> <vps|chain>")
			continue
		}
		o, ok := parseOutbound(f[2])
		if !ok {
			bad("unknown outbound " + strconv.Quote(f[2]))
			continue
		}
		if len(rs.rules) >= routingMaxRules {
			if len(rs.rules) == routingMaxRules {
				bad("too many rules; ignoring the rest (default lines are still honored)")
				rs.rules = append(rs.rules, routingRule{}) // 只为避免重复告警；末尾会去掉
			}
			continue // 超过上限的规则忽略，但后面的 default 行仍要解析（否则 default chain 被丢掉会失败开放）
		}
		r := routingRule{out: o}
		val := strings.ToLower(f[1])
		switch f[0] {
		case "domain-suffix":
			r.kind, r.text = rkSuffix, strings.TrimPrefix(val, ".")
		case "domain-keyword":
			r.kind, r.text = rkKeyword, val
		case "domain":
			r.kind, r.text = rkExact, val
		case "ip-cidr":
			p, err := netip.ParsePrefix(f[1])
			if err != nil || !p.Addr().Is4() {
				bad("invalid IPv4 CIDR " + strconv.Quote(f[1]))
				continue
			}
			r.kind, r.cidr = rkCIDR, p.Masked()
		case "port":
			n, err := strconv.ParseUint(f[1], 10, 16)
			if err != nil || n == 0 {
				bad("invalid port " + strconv.Quote(f[1]))
				continue
			}
			r.kind, r.port = rkPort, uint16(n)
		default:
			bad("unknown rule type " + strconv.Quote(f[0]))
			continue
		}
		if (r.kind == rkSuffix || r.kind == rkKeyword || r.kind == rkExact) && r.text == "" {
			bad("empty value")
			continue
		}
		if r.out == outChain && (r.kind == rkSuffix || r.kind == rkKeyword || r.kind == rkExact) {
			rs.chainByDomain = true
		}
		rs.rules = append(rs.rules, r)
	}
	if len(rs.rules) > routingMaxRules { // 去掉上面的占位项
		rs.rules = rs.rules[:routingMaxRules]
	}
	if len(rs.rules) == 0 && rs.def == outLegacy {
		return nil, warns
	}
	return rs, warns
}

// decide 返回目的地用哪个出站。host 是拨号目标里的主机（域名或 IP 字面量），name 是 IP 反查到的最近解析过的域名（可空）。
func (rs *routingRules) decide(host string, port uint16, name string) outbound {
	if rs == nil {
		return outLegacy
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	var ip netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		ip = a.Unmap()
	}
	names := [2]string{}
	if !ip.IsValid() {
		names[0] = host
	}
	names[1] = name
	for _, r := range rs.rules {
		switch r.kind {
		case rkPort:
			if r.port == port {
				return r.out
			}
		case rkCIDR:
			if ip.IsValid() && r.cidr.Contains(ip) {
				return r.out
			}
		default:
			for _, n := range names {
				if n == "" {
					continue
				}
				switch r.kind {
				case rkSuffix:
					if n == r.text || strings.HasSuffix(n, "."+r.text) {
						return r.out
					}
				case rkKeyword:
					if strings.Contains(n, r.text) {
						return r.out
					}
				case rkExact:
					if n == r.text {
						return r.out
					}
				}
			}
		}
	}
	if ip.IsValid() && name == "" && rs.chainByDomain {
		return outChain // 查不到域名的 IP：域名规则无法判断，宁可走 chain（见 chainByDomain）
	}
	return rs.def
}

func (e *Engine) routingPath() string { return filepath.Join(GetDataDir(), routingFileName) }

// reloadRouting 读取规则文件并生效；文件不存在表示没有规则（回到原行为）。读失败或文件过大时保留现有规则并报错。
func (e *Engine) reloadRouting() error {
	read := e.routingRead
	if read == nil {
		read = readGameFile // 同一个限量读取（超过 routingMaxBytes 报错）
	}
	b, err := read(e.routingPath())
	if err != nil {
		return fmt.Errorf("routing rules: %w", err)
	}
	if len(b) > routingMaxBytes {
		return fmt.Errorf("routing rules exceed %d bytes", routingMaxBytes)
	}
	rs, warns := parseRoutingRules(b)
	e.routing.Store(rs)
	for _, w := range warns {
		logRoutingWarn(w)
	}
	return nil
}

func logRoutingWarn(w string) { log.Printf("[ROUTING] ignored rule: %s", w) }

// routingMaybeReload 在拨号路径上调用：至多每 routingReloadEvery 检查一次文件是否变化（只 stat），变化才重读。
// 修改时间与大小分别比较；重读成功后才记下签名，失败（文件被编辑器锁住、过大）下个周期继续重试，同一个失败只告警一次。
func (e *Engine) routingMaybeReload() {
	now := time.Now().UnixNano()
	last := e.routingChecked.Load()
	if now-last < int64(routingReloadEvery) || !e.routingChecked.CompareAndSwap(last, now) {
		return
	}
	var mod, size int64
	if fi, err := os.Stat(e.routingPath()); err == nil {
		mod, size = fi.ModTime().UnixNano(), fi.Size()
	}
	if mod == e.routingMod.Load() && size == e.routingSize.Load() {
		return
	}
	if err := e.reloadRouting(); err != nil {
		if mod != e.routingFailMod.Load() || size != e.routingFailSize.Load() {
			e.routingFailMod.Store(mod)
			e.routingFailSize.Store(size)
			log.Printf("[ROUTING] %v（保留现有规则，稍后重试）", err)
		}
		return
	}
	e.routingMod.Store(mod)
	e.routingSize.Store(size)
}

// outboundFor 决定一条连接的出站；useChain 为真表示走链式。规则要求 chain 而链式没有配置好时返回错误（fail-closed）。
func (e *Engine) outboundFor(host string, port uint16) (useChain bool, err error) {
	e.routingMaybeReload()
	rs := e.routing.Load()
	name := ""
	if rs != nil && e.dnsHandler != nil {
		if a, perr := netip.ParseAddr(host); perr == nil {
			name = e.dnsHandler.NameOf(a.Unmap())
		}
	}
	chainOK := e.chain != nil && e.chain.Enabled()
	switch rs.decide(host, port, name) {
	case outChain:
		if !chainOK {
			return false, fmt.Errorf("routing rule requires the chain outbound but the chain proxy is not configured or disabled (refusing to fall back to the VPS exit)")
		}
		return true, nil
	case outVPS:
		return false, nil
	default:
		return chainOK, nil // 没有规则决定：沿用主页里的链式开关
	}
}
