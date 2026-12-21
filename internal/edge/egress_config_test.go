// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const egressTakeoverJSON = `{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "socks", "tag": "warp", "server": "127.0.0.1", "server_port": 40000}
  ],
  "route": {"final": "warp"}
}`

func mustParseEgress(t *testing.T, s string) *EgressConfig {
	t.Helper()
	c, err := ParseEgressConfig([]byte(s))
	if err != nil {
		t.Fatalf("ParseEgressConfig: %v", err)
	}
	return c
}

// 合法配置：两种模式（final=direct 关闭、final=warp 接管）都能解析，字段原样保留。
func TestParseEgressConfigValid(t *testing.T) {
	c := mustParseEgress(t, egressTakeoverJSON)
	if c.Route.Final != "warp" || len(c.Outbounds) != 2 {
		t.Fatalf("解析结果不对: %+v", c)
	}
	ob, ok := c.Outbound("warp")
	if !ok || ob.Type != "socks" || ob.Server != "127.0.0.1" || ob.ServerPort != 40000 {
		t.Fatalf("warp 出站不对: %+v", ob)
	}
	if c.DirectTag() != "direct" {
		t.Fatalf("DirectTag=%q", c.DirectTag())
	}
	// IPv6 回环、127.0.0.0/8 内其他地址也算本地插件
	for _, srv := range []string{"::1", "127.1.2.3"} {
		s := strings.Replace(egressTakeoverJSON, "127.0.0.1", srv, 1)
		if _, err := ParseEgressConfig([]byte(s)); err != nil {
			t.Errorf("回环地址 %q 应被接受: %v", srv, err)
		}
	}
}

// 严格校验：每个非法写法都必须被拒绝（未知 type、未知字段、远端/主机名 server、缺 direct、final 悬空、重名 tag 等）。
func TestParseEgressConfigRejects(t *testing.T) {
	cases := map[string]string{
		"空文件":               ``,
		"不是 JSON":           `not json`,
		"尾随内容":              egressTakeoverJSON + `{}`,
		"未知 type":           `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"vmess","tag":"x"}],"route":{"final":"direct"}}`,
		"未知字段":              `{"outbounds":[{"type":"direct","tag":"direct","bogus":1}],"route":{"final":"direct"}}`,
		"顶层未知字段":            `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"dns":{}}`,
		"route 未知字段":        `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct","rules":[]}}`,
		"没有 direct":         `{"outbounds":[{"type":"socks","tag":"warp","server":"127.0.0.1","server_port":40000}],"route":{"final":"warp"}}`,
		"没有出站":              `{"outbounds":[],"route":{"final":"direct"}}`,
		"final 为空":          `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":""}}`,
		"final 悬空":          `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"warp"}}`,
		"tag 重名":            `{"outbounds":[{"type":"direct","tag":"a"},{"type":"direct","tag":"a"}],"route":{"final":"a"}}`,
		"tag 为空":            `{"outbounds":[{"type":"direct","tag":""}],"route":{"final":""}}`,
		"tag 大写":            `{"outbounds":[{"type":"direct","tag":"Direct"}],"route":{"final":"Direct"}}`,
		"tag 太长":            `{"outbounds":[{"type":"direct","tag":"` + strings.Repeat("a", 33) + `"}],"route":{"final":"` + strings.Repeat("a", 33) + `"}}`,
		"socks 远端地址":        `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"socks","tag":"w","server":"203.0.113.9","server_port":1080}],"route":{"final":"direct"}}`,
		"socks 主机名":         `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"socks","tag":"w","server":"localhost","server_port":1080}],"route":{"final":"direct"}}`,
		"socks 私网地址":        `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"socks","tag":"w","server":"10.0.0.2","server_port":1080}],"route":{"final":"direct"}}`,
		"socks 缺 server":    `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"socks","tag":"w","server_port":1080}],"route":{"final":"direct"}}`,
		"socks 端口 0":        `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"socks","tag":"w","server":"127.0.0.1","server_port":0}],"route":{"final":"direct"}}`,
		"socks 端口越界":        `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"socks","tag":"w","server":"127.0.0.1","server_port":65536}],"route":{"final":"direct"}}`,
		"direct 带 server":   `{"outbounds":[{"type":"direct","tag":"direct","server":"127.0.0.1"}],"route":{"final":"direct"}}`,
		"socks 占用 direct 名": `{"outbounds":[{"type":"direct","tag":"d2"},{"type":"socks","tag":"direct","server":"127.0.0.1","server_port":1080}],"route":{"final":"direct"}}`,
		"键名大写 Final":        `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"Final":"direct"}}`,
		"键名大写 Server_Port":  `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"socks","tag":"w","server":"127.0.0.1","Server_Port":1080}],"route":{"final":"direct"}}`,
		"键名大写 OUTBOUNDS":    `{"OUTBOUNDS":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`,
		"direct 带端口":        `{"outbounds":[{"type":"direct","tag":"direct","server_port":1}],"route":{"final":"direct"}}`,
	}
	for name, in := range cases {
		if c, err := ParseEgressConfig([]byte(in)); err == nil {
			t.Errorf("%s: 应被拒绝，却解析成功: %+v", name, c)
		}
	}
	// 出站数量上限
	var obs []string
	for i := 0; i <= egressMaxOutbounds; i++ {
		obs = append(obs, fmt.Sprintf(`{"type":"direct","tag":"t%d"}`, i))
	}
	big := `{"outbounds":[` + strings.Join(obs, ",") + `],"route":{"final":"t0"}}`
	if _, err := ParseEgressConfig([]byte(big)); err == nil {
		t.Error("出站数量超过上限应被拒绝")
	}
	// 文件大小上限
	if _, err := ParseEgressConfig([]byte(strings.Repeat(" ", egressMaxFileBytes+1))); err == nil {
		t.Error("超大文件应被拒绝")
	}
}

// 旧键迁移：线上 VPS 现状必须仍是接管；旧 AI 模式、关闭、空、非回环代理都推导为关闭。
func TestLegacyEgressMigration(t *testing.T) {
	cases := []struct {
		name      string
		proxy     string
		all       bool
		wantFinal string
		wantWarp  bool // 出站里是否保留 warp
		wantWarn  bool
	}{
		{"VPS 现状：接管", "127.0.0.1:40000", true, "warp", true, false},
		{"旧 AI 模式", "127.0.0.1:40000", false, "direct", true, false},
		{"关闭", "", false, "direct", false, false},
		{"关闭但 all 残留", "", true, "direct", false, false},
		{"空白代理", "   ", true, "direct", false, false},
		{"非回环代理 + all", "203.0.113.9:1080", true, "direct", false, true},
		{"主机名代理", "localhost:40000", true, "direct", false, true},
		{"坏格式", "40000", true, "direct", false, true},
		{"坏端口", "127.0.0.1:99999", true, "direct", false, true},
		{"IPv6 回环接管", "[::1]:40000", true, "warp", true, false},
		{"首尾空白仍接管", "  127.0.0.1:40000 ", true, "warp", true, false},
		{"映射回环 IPv6", "[::ffff:127.0.0.1]:40000", true, "warp", true, false},
	}
	for _, tc := range cases {
		c, warns := LegacyEgress(tc.proxy, tc.all)
		if c == nil {
			t.Errorf("%s: 返回 nil", tc.name)
			continue
		}
		if err := c.Validate(); err != nil {
			t.Errorf("%s: 推导结果自身必须合法: %v", tc.name, err)
		}
		if c.Route.Final != tc.wantFinal {
			t.Errorf("%s: final=%q 期望 %q", tc.name, c.Route.Final, tc.wantFinal)
		}
		if _, has := c.Outbound("warp"); has != tc.wantWarp {
			t.Errorf("%s: 是否保留 warp 出站=%v 期望 %v", tc.name, has, tc.wantWarp)
		}
		if (len(warns) > 0) != tc.wantWarn {
			t.Errorf("%s: warnings=%v 期望有警告=%v", tc.name, warns, tc.wantWarn)
		}
	}
	// 快照：VPS 现状的完整推导结果
	c, _ := LegacyEgress("127.0.0.1:40000", true)
	got, _ := json.Marshal(c)
	want := `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"socks","tag":"warp","server":"127.0.0.1","server_port":40000}],"route":{"final":"warp"}}`
	if string(got) != want {
		t.Fatalf("VPS 现状推导结果变了:\n got %s\nwant %s", got, want)
	}
}

// 保存：先校验、原子写、权限 0600、读回一致；非法配置不落盘；镜像键与 egress.json 在同一把锁内写入。
func TestSaveEgressConfig(t *testing.T) {
	dir := t.TempDir()
	edgeCfg := filepath.Join(dir, "edge.json")
	egressPath := filepath.Join(dir, "egress.json")
	if err := os.WriteFile(edgeCfg, []byte(`{"domain":"x.example","warp_proxy":"","admin_key":"k"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c := mustParseEgress(t, egressTakeoverJSON)
	mirror := map[string]any{"warp_proxy": "127.0.0.1:40000", "warp_all": true}
	if err := SaveEgressConfig(edgeCfg, egressPath, c, mirror); err != nil {
		t.Fatalf("SaveEgressConfig: %v", err)
	}
	fi, err := os.Stat(egressPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("egress.json 权限应为 0600: %v %v", fi, err)
	}
	back, _, err := ReadEgressFile(egressPath)
	if err != nil || back.Route.Final != "warp" {
		t.Fatalf("读回不一致: %+v %v", back, err)
	}
	m, err := readConfigMap(edgeCfg)
	if err != nil || m["warp_proxy"] != "127.0.0.1:40000" || m["warp_all"] != true || m["admin_key"] != "k" || m["domain"] != "x.example" {
		t.Fatalf("镜像键应写入且其余键保持: %v %v", m, err)
	}
	// 非法配置：拒绝，且不改 egress.json 与 edge.json
	before, _ := os.ReadFile(egressPath)
	beforeEdge, _ := os.ReadFile(edgeCfg)
	bad := &EgressConfig{Outbounds: []EgressOutbound{{Type: "vmess", Tag: "x"}}, Route: EgressRoute{Final: "x"}}
	if err := SaveEgressConfig(edgeCfg, egressPath, bad, map[string]any{"warp_proxy": "", "warp_all": false}); err == nil {
		t.Fatal("非法配置不应保存")
	}
	after, _ := os.ReadFile(egressPath)
	afterEdge, _ := os.ReadFile(edgeCfg)
	if string(before) != string(after) || string(beforeEdge) != string(afterEdge) {
		t.Fatal("非法配置不得改动任何文件")
	}
	// 目录里不得残留临时文件
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("残留临时文件 %s", e.Name())
		}
	}
}

// 并发保存与 persistServerConfig 互斥：两边各写自己的键，最终两边的键都在（不互相覆盖）。
func TestSaveEgressConfigConcurrentWithConfigWrites(t *testing.T) {
	dir := t.TempDir()
	edgeCfg := filepath.Join(dir, "edge.json")
	egressPath := filepath.Join(dir, "egress.json")
	if err := os.WriteFile(edgeCfg, []byte(`{"domain":"x.example"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c := mustParseEgress(t, egressTakeoverJSON)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := SaveEgressConfig(edgeCfg, egressPath, c, map[string]any{"warp_all": true}); err != nil {
				t.Errorf("SaveEgressConfig: %v", err)
			}
		}()
		go func(i int) {
			defer wg.Done()
			if err := persistServerConfig(edgeCfg, map[string]any{"usage_api": i%2 == 0}); err != nil {
				t.Errorf("persistServerConfig: %v", err)
			}
		}(i)
	}
	wg.Wait()
	m, err := readConfigMap(edgeCfg)
	if err != nil || m["warp_all"] != true || m["domain"] != "x.example" {
		t.Fatalf("并发后键丢失: %v %v", m, err)
	}
	if _, ok := m["usage_api"]; !ok {
		t.Fatalf("并发后 usage_api 丢失: %v", m)
	}
}

func newTestEgressStore(t *testing.T, path string, proxy *string, all *bool) *egressStore {
	t.Helper()
	s := newEgressStore(path, func() (string, bool) { return *proxy, *all })
	t.Cleanup(s.Close)
	return s
}

// 没有 egress.json：由旧键推导（来源 legacy）；旧键运行期变化后下一次 Reload 跟随；文件不会被自动创建。
func TestEgressStoreLegacyFallback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "egress.json")
	proxy, all := "127.0.0.1:40000", true
	s := newTestEgressStore(t, path, &proxy, &all)
	s.Reload()
	c, src := s.Current()
	if src != egressSourceLegacy || c.Route.Final != "warp" {
		t.Fatalf("应由旧键推导为接管: src=%v %+v", src, c)
	}
	all = false
	s.Reload()
	if c, _ := s.Current(); c.Route.Final != "direct" {
		t.Fatalf("旧键改为非接管后应跟随: %+v", c)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("A1 不得自动创建 egress.json: %v", err)
	}
}

// 文件存在且有效：以文件为准，旧键被忽略；文件内容变化后 Reload 生效；变成非法后沿用上一份并记录错误；修复后恢复。
func TestEgressStoreFileWinsAndKeepsLastGood(t *testing.T) {
	path := filepath.Join(t.TempDir(), "egress.json")
	proxy, all := "127.0.0.1:40000", true // 旧键说接管
	closed := strings.Replace(egressTakeoverJSON, `"final": "warp"`, `"final": "direct"`, 1)
	if err := os.WriteFile(path, []byte(closed), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newTestEgressStore(t, path, &proxy, &all)
	s.Reload()
	c, src := s.Current()
	if src != egressSourceFile || c.Route.Final != "direct" {
		t.Fatalf("文件应优先于旧键: src=%v %+v", src, c)
	}
	// 改成接管
	if err := os.WriteFile(path, []byte(egressTakeoverJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	s.Reload()
	if c, _ := s.Current(); c.Route.Final != "warp" {
		t.Fatalf("文件改动应生效: %+v", c)
	}
	if s.LastError() != "" {
		t.Fatalf("有效配置不应有错误: %q", s.LastError())
	}
	// 写坏：沿用上一份
	if err := os.WriteFile(path, []byte(`{"outbounds":[{"type":"vmess"`), 0o600); err != nil {
		t.Fatal(err)
	}
	s.Reload()
	c, src = s.Current()
	if src != egressSourceFile || c.Route.Final != "warp" {
		t.Fatalf("写坏后应沿用上一份可用配置: src=%v %+v", src, c)
	}
	if s.LastError() == "" {
		t.Fatal("写坏后应记录错误")
	}
	// 修复
	if err := os.WriteFile(path, []byte(closed), 0o600); err != nil {
		t.Fatal(err)
	}
	s.Reload()
	if c, _ := s.Current(); c.Route.Final != "direct" || s.LastError() != "" {
		t.Fatalf("修复后应恢复: %+v err=%q", c, s.LastError())
	}
}

// 第一次加载就遇到坏文件：不能退成“没配置”，而是回到旧键推导（VPS 现状仍是接管），同时记录错误。
func TestEgressStoreInvalidFileFirstLoadUsesLegacy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "egress.json")
	if err := os.WriteFile(path, []byte(`{broken`), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy, all := "127.0.0.1:40000", true
	s := newTestEgressStore(t, path, &proxy, &all)
	s.Reload()
	c, src := s.Current()
	if src != egressSourceLegacy || c.Route.Final != "warp" {
		t.Fatalf("首次加载遇坏文件应回到旧键推导: src=%v %+v", src, c)
	}
	if s.LastError() == "" {
		t.Fatal("应记录错误")
	}
}

// 热加载：Start 后改文件，≤5 秒内生效；Close 后协程退出，不再读文件。
func TestEgressStoreHotReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "egress.json")
	closed := strings.Replace(egressTakeoverJSON, `"final": "warp"`, `"final": "direct"`, 1)
	if err := os.WriteFile(path, []byte(closed), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy, all := "", false
	s := newEgressStore(path, func() (string, bool) { return proxy, all })
	s.pollInterval = 20 * time.Millisecond
	s.Start()
	if c, _ := s.Current(); c.Route.Final != "direct" {
		t.Fatalf("Start 应先同步加载一次: %+v", c)
	}
	if err := os.WriteFile(path, []byte(egressTakeoverJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if c, _ := s.Current(); c.Route.Final == "warp" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("5 秒内没有热加载")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.Close()
	s.Close() // 重复 Close 不得 panic
	if err := os.WriteFile(path, []byte(closed), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if c, _ := s.Current(); c.Route.Final != "warp" {
		t.Fatalf("Close 之后不应再加载: %+v", c)
	}
}

// 默认轮询间隔不得超过 5 秒（用户要求“改后 ≤5 秒热加载”）。
func TestEgressStoreDefaultPollWithinFiveSeconds(t *testing.T) {
	s := newEgressStore(filepath.Join(t.TempDir(), "egress.json"), func() (string, bool) { return "", false })
	defer s.Close()
	if s.pollInterval <= 0 || s.pollInterval > 5*time.Second {
		t.Fatalf("pollInterval=%v", s.pollInterval)
	}
}

func TestEgressConfigPath(t *testing.T) {
	if got := egressConfigPath("/etc/aero/edge.json"); got != "/etc/aero/egress.json" {
		t.Fatalf("egressConfigPath=%q", got)
	}
	if got := egressConfigPath(""); got != "" {
		t.Fatalf("空配置路径应返回空: %q", got)
	}
}

// 没有 edge.json 路径却要镜像旧键：必须报错，不能静默丢掉镜像（那正是“降级后接管变关闭”的路径）。
func TestSaveEgressConfigMirrorNeedsEdgePath(t *testing.T) {
	egressPath := filepath.Join(t.TempDir(), "egress.json")
	c := mustParseEgress(t, egressTakeoverJSON)
	if err := SaveEgressConfig("", egressPath, c, map[string]any{"warp_all": true}); err == nil {
		t.Fatal("有镜像键却没有 edge.json 路径应报错")
	}
	if _, err := os.Stat(egressPath); !os.IsNotExist(err) {
		t.Fatal("报错时不得写 egress.json")
	}
	if err := SaveEgressConfig("", egressPath, c, nil); err != nil {
		t.Fatalf("没有镜像键时允许只写 egress.json: %v", err)
	}
}

// 读不到内容（raw=nil）之后文件变成空文件：必须重新评估，不能因为 nil 与空切片相等而停在旧错误上。
func TestEgressStoreEmptyFileAfterUnreadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "egress.json")
	if err := os.WriteFile(path, []byte(egressTakeoverJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy, all := "", false
	s := newTestEgressStore(t, path, &proxy, &all)
	s.Reload() // lastGood 有了
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s.Reload()
	if s.LastError() == "" {
		t.Fatal("空文件应记录错误（解析失败）")
	}
	c, _ := s.Current()
	if c.Route.Final != "warp" {
		t.Fatalf("空文件应沿用上一份可用配置: %+v", c)
	}
}

// 内容不变时不重复打日志：坏文件连续 Reload 只记一次警告。
func TestEgressStoreNoRepeatedWarnings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "egress.json")
	if err := os.WriteFile(path, []byte(egressTakeoverJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy, all := "", false
	s := newTestEgressStore(t, path, &proxy, &all)
	s.Reload()
	if err := os.WriteFile(path, []byte(`{bad`), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	prevW, prevF := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prevW); log.SetFlags(prevF) }()
	for i := 0; i < 5; i++ {
		s.Reload()
	}
	if n := strings.Count(buf.String(), "is invalid"); n != 1 {
		t.Fatalf("坏文件应只警告一次，实际 %d 次: %q", n, buf.String())
	}
}
