// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseRoutingRules(t *testing.T) {
	rs, warns := parseRoutingRules([]byte(`
# 注释与空行忽略
default vps
domain-suffix OpenAI.com chain     # 行尾注释
domain-suffix .anthropic.com chain
domain-keyword chatgpt chain
domain exact.example.org vps
ip-cidr 203.0.113.0/24 chain
port 22 vps
bogus line here
domain-suffix example.com wan
ip-cidr 2001:db8::/32 chain
port 0 chain
default
`))
	if rs == nil || len(rs.rules) != 6 || rs.def != outVPS {
		t.Fatalf("rules=%+v", rs)
	}
	if len(warns) != 5 {
		t.Fatalf("应有 5 条警告（未知类型、未知出站、IPv6 CIDR、端口 0、default 缺参数），得到 %d: %v", len(warns), warns)
	}
	if rs, _ := parseRoutingRules([]byte("# 只有注释\n\n")); rs != nil {
		t.Fatal("没有任何有效规则也没有 default 应返回 nil（回到原行为）")
	}
	if rs, _ := parseRoutingRules([]byte("default chain\n")); rs == nil || rs.def != outChain || len(rs.rules) != 0 {
		t.Fatalf("只有 default 也算有效: %+v", rs)
	}
}

func TestRoutingDecide(t *testing.T) {
	rs, _ := parseRoutingRules([]byte(`
domain-suffix openai.com chain
domain-keyword claude chain
domain exact.example.org vps
ip-cidr 203.0.113.0/24 chain
port 25565 vps
port 443 chain
default vps
`))
	cases := []struct {
		host string
		port uint16
		name string
		want outbound
	}{
		{"api.openai.com", 443, "", outChain},          // 后缀
		{"OPENAI.COM", 443, "", outChain},              // 大小写、本身
		{"notopenai.com", 80, "", outVPS},              // 后缀必须在点边界上
		{"x.claude-code.dev", 80, "", outChain},        // 关键字
		{"exact.example.org", 443, "", outVPS},         // 完整域名先于后面的 port 443 规则（按文件顺序）
		{"203.0.113.9", 80, "", outChain},              // CIDR
		{"198.51.100.1", 25565, "", outVPS},            // 端口
		{"198.51.100.1", 443, "", outChain},            // 端口 443
		{"198.51.100.1", 80, "", outChain},             // 都不命中，但 IP 查不到域名而规则里有“域名 → chain”：宁可走 chain
		{"104.18.1.1", 80, "api.openai.com", outChain}, // IP 目标靠 DNS 反查到的域名匹配
		{"104.18.1.1", 80, "", outChain},               // 同上
		{"::1", 80, "", outChain},                      // IPv6 目标查不到名字：同上
		{"198.51.100.1", 80, "other.example", outVPS},  // 查到了域名且不命中：default
	}
	for _, c := range cases {
		if got := rs.decide(c.host, c.port, c.name); got != c.want {
			t.Errorf("%s:%d name=%q: got %v want %v", c.host, c.port, c.name, got, c.want)
		}
	}
	var none *routingRules
	if none.decide("a.com", 1, "") != outLegacy {
		t.Fatal("nil 规则集应返回 legacy")
	}
	noDefault, _ := parseRoutingRules([]byte("domain-suffix a.com chain\n"))
	if noDefault.decide("b.com", 80, "") != outLegacy {
		t.Fatal("没写 default 且无命中：沿用主页里的链式开关（legacy）")
	}
}

// fakeSocks 是假的住宅网关（SOCKS5）：握手成功后回一段固定数据。
func fakeSocks(t *testing.T, hits *atomic.Int32) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 512)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte{0x05, 0x02})
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte{0x01, 0x00})
				_, _ = c.Read(buf)
				hits.Add(1)
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
				_, _ = c.Write([]byte("VIA_CHAIN"))
			}()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	pn := 0
	for _, ch := range p {
		pn = pn*10 + int(ch-'0')
	}
	return h, pn
}

func newRoutingEngine(t *testing.T) (*Engine, *atomic.Int32, *atomic.Int32, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AERO_DATA_DIR", dir)
	var vps, chain atomic.Int32
	eng := &Engine{
		splitEngine: NewSplitEngine(),
		vpsDial: func(ctx context.Context, target string) (net.Conn, error) {
			vps.Add(1)
			a, b := net.Pipe()
			go func() { _, _ = b.Write([]byte("VIA_VPS")); _ = b.Close() }()
			return a, nil
		},
	}
	eng.ensureChain().dialUpstream = func(ctx context.Context, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	gh, gp := fakeSocks(t, &chain)
	if err := eng.SetChainProxyConfig(ChainProxyConfig{Enabled: true, Protocol: "socks5", Host: gh, Port: gp}); err != nil {
		t.Fatal(err)
	}
	return eng, &vps, &chain, dir
}

func dialRead(t *testing.T, e *Engine, target string) (string, error) {
	t.Helper()
	c, err := e.DialTCP(context.Background(), target)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, _ := io.ReadAll(c)
	return string(b), nil
}

// 按规则选出站：同一个引擎里，openai.com 走链式（经 VPS 再从住宅网关出去），其他走 VPS 出口。
func TestEngineRoutesByRulesFile(t *testing.T) {
	eng, vps, chain, dir := newRoutingEngine(t)
	if err := os.WriteFile(filepath.Join(dir, routingFileName), []byte("default vps\ndomain-suffix openai.com chain\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := dialRead(t, eng, "api.openai.com:443"); err != nil || got != "VIA_CHAIN" {
		t.Fatalf("api.openai.com 应走链式: %q %v", got, err)
	}
	if got, err := dialRead(t, eng, "example.net:443"); err != nil || got != "VIA_VPS" {
		t.Fatalf("其他域名应走 VPS 出口（default vps，即使主页开了链式）: %q %v", got, err)
	}
	if vps.Load() != 1 || chain.Load() != 1 {
		t.Fatalf("vps=%d chain=%d", vps.Load(), chain.Load())
	}
}

// 规则要求 chain 而链式没配置好：失败，绝不回落到 VPS 出口。
func TestEngineRuleRequiresChainFailsClosed(t *testing.T) {
	eng, vps, _, dir := newRoutingEngine(t)
	if err := eng.SetChainProxyConfig(ChainProxyConfig{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, routingFileName), []byte("domain-suffix openai.com chain\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := dialRead(t, eng, "api.openai.com:443"); err == nil || !strings.Contains(err.Error(), "chain") {
		t.Fatalf("链式未配置时规则要求 chain 应失败: %v", err)
	}
	if vps.Load() != 0 {
		t.Fatal("fail-closed：不得回落到 VPS 出口")
	}
	if got, err := dialRead(t, eng, "example.net:443"); err != nil || got != "VIA_VPS" {
		t.Fatalf("未命中规则的连接保持原行为（链式关闭 → VPS）: %q %v", got, err)
	}
}

// 没有规则文件：保持原行为（主页开了链式就全部走链式）。
func TestEngineWithoutRulesFileKeepsLegacySwitch(t *testing.T) {
	eng, vps, chain, _ := newRoutingEngine(t)
	if got, err := dialRead(t, eng, "example.net:443"); err != nil || got != "VIA_CHAIN" {
		t.Fatalf("没有规则文件且链式开启：全部走链式: %q %v", got, err)
	}
	if vps.Load() != 0 || chain.Load() != 1 {
		t.Fatalf("vps=%d chain=%d", vps.Load(), chain.Load())
	}
}

// 规则文件改动后自动重读（至多每 routingReloadEvery 检查一次）。
func TestEngineReloadsRulesFileOnChange(t *testing.T) {
	eng, _, _, dir := newRoutingEngine(t)
	path := filepath.Join(dir, routingFileName)
	if got, _ := dialRead(t, eng, "example.net:443"); got != "VIA_CHAIN" {
		t.Fatalf("初始（无文件）应走链式: %q", got)
	}
	if err := os.WriteFile(path, []byte("default vps\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, _ := dialRead(t, eng, "example.net:443"); got != "VIA_CHAIN" {
		t.Fatalf("检查间隔内不应重读: %q", got)
	}
	eng.routingChecked.Store(0) // 跳过节流
	if got, _ := dialRead(t, eng, "example.net:443"); got != "VIA_VPS" {
		t.Fatalf("文件改动后应按新规则走 VPS: %q", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	eng.routingChecked.Store(0)
	if got, _ := dialRead(t, eng, "example.net:443"); got != "VIA_CHAIN" {
		t.Fatalf("文件删除后回到原行为: %q", got)
	}
}

// 域名规则无法判断“查不到域名的 IP”：有 chain 域名规则时宁可走 chain，不悄悄走 VPS 出口。
func TestRoutingUnknownNameIPFavorsChainWhenDomainRulesExist(t *testing.T) {
	rs, _ := parseRoutingRules([]byte("default vps\ndomain-suffix openai.com chain\nport 22 vps\n"))
	if got := rs.decide("104.18.1.1", 443, ""); got != outChain {
		t.Fatalf("查不到域名的 IP 应走 chain，得到 %v", got)
	}
	if got := rs.decide("104.18.1.1", 22, ""); got != outVPS {
		t.Fatalf("端口规则是确定的，仍按它走：%v", got)
	}
	if got := rs.decide("104.18.1.1", 443, "example.net"); got != outVPS {
		t.Fatalf("查到了域名且不命中规则：走 default：%v", got)
	}
	if got := rs.decide("example.net", 443, ""); got != outVPS {
		t.Fatalf("目标本身是域名且不命中：走 default：%v", got)
	}
	// 没有 chain 域名规则时不受影响
	rs2, _ := parseRoutingRules([]byte("default vps\nip-cidr 203.0.113.0/24 chain\n"))
	if got := rs2.decide("104.18.1.1", 443, ""); got != outVPS {
		t.Fatalf("没有 chain 域名规则时查不到域名的 IP 走 default：%v", got)
	}
}

// 规则数超限：多余的规则被忽略，但后面的 default 行仍要生效。
func TestParseRoutingRulesOverflowStillHonorsDefault(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < routingMaxRules+50; i++ {
		sb.WriteString("port 1 vps\n")
	}
	sb.WriteString("default chain\n")
	rs, warns := parseRoutingRules([]byte(sb.String()))
	if rs == nil || len(rs.rules) != routingMaxRules || rs.def != outChain || len(warns) != 1 {
		t.Fatalf("rules=%d def=%v warns=%v", len(rs.rules), rs.def, warns)
	}
}

// 重读失败（文件过大）：保留旧规则；文件修好后下一个周期自动恢复，不会因为签名已记下而一直不重试。
func TestRoutingReloadFailureKeepsOldRulesAndRetries(t *testing.T) {
	eng, _, _, dir := newRoutingEngine(t)
	path := filepath.Join(dir, routingFileName)
	if err := os.WriteFile(path, []byte("default vps\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, _ := dialRead(t, eng, "example.net:443"); got != "VIA_VPS" {
		t.Fatalf("初始规则应生效: %q", got)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("#", routingMaxBytes+10)), 0o644); err != nil {
		t.Fatal(err)
	}
	eng.routingChecked.Store(0)
	if got, _ := dialRead(t, eng, "example.net:443"); got != "VIA_VPS" {
		t.Fatalf("文件过大：保留现有规则: %q", got)
	}
	if err := os.WriteFile(path, []byte("default chain\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	eng.routingChecked.Store(0)
	if got, _ := dialRead(t, eng, "example.net:443"); got != "VIA_CHAIN" {
		t.Fatalf("文件修好后应重新生效: %q", got)
	}
}

// 瞬时读失败（Windows 上文件被编辑器短暂锁住）：文件没有再变化，也必须在下个周期重试成功，不能因为签名已记下而一直不重试。
func TestRoutingTransientReadFailureIsRetried(t *testing.T) {
	eng, _, _, dir := newRoutingEngine(t)
	if err := os.WriteFile(filepath.Join(dir, routingFileName), []byte("default vps\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	failures := 1
	eng.routingRead = func(path string) ([]byte, error) {
		if failures > 0 {
			failures--
			return nil, os.ErrPermission
		}
		return readGameFile(path)
	}
	if got, _ := dialRead(t, eng, "example.net:443"); got != "VIA_CHAIN" {
		t.Fatalf("读失败时保留现有规则（没有规则=原行为，链式开启走链式）: %q", got)
	}
	eng.routingChecked.Store(0) // 下一个检查周期：文件没变，但上次失败了，必须重试
	if got, _ := dialRead(t, eng, "example.net:443"); got != "VIA_VPS" {
		t.Fatalf("瞬时失败之后应重试并生效 default vps: %q", got)
	}
}
