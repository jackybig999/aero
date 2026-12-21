// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newCLIConfig(t *testing.T, body string) (edgePath, egressPath string) {
	t.Helper()
	dir := t.TempDir()
	edgePath = filepath.Join(dir, "edge.json")
	if err := os.WriteFile(edgePath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return edgePath, filepath.Join(dir, "egress.json")
}

// config set warp：写 egress.json 并镜像旧键；不动其他键；off 保留 warp 出站；运行中的 edge 读同一个文件。
func TestConfigSetWarpWritesEgressFile(t *testing.T) {
	edgePath, egressPath := newCLIConfig(t, `{"domain":"n.example.com","admin_key":"k"}`)
	if v, err := ConfigSet(edgePath, "warp", "all"); err != nil || v != "all" {
		t.Fatalf("%q %v", v, err)
	}
	c, _, err := ReadEgressFile(egressPath)
	if err != nil || c.Route.Final != "warp" {
		t.Fatalf("egress.json: %+v %v", c, err)
	}
	if ob, _ := c.Outbound("warp"); ob.Server != "127.0.0.1" || ob.ServerPort != 40000 {
		t.Fatalf("默认应指向官方 proxy 模式 127.0.0.1:40000: %+v", ob)
	}
	m := readJSONFile(t, edgePath)
	if m["warp_proxy"] != warpLocalProxy || m["warp_all"] != true || m["domain"] != "n.example.com" || m["admin_key"] != "k" {
		t.Fatalf("edge.json: %v", m)
	}
	if _, err := ConfigSet(edgePath, "warp", "off"); err != nil {
		t.Fatal(err)
	}
	c, _, _ = ReadEgressFile(egressPath)
	if c.Route.Final != "direct" {
		t.Fatal("off 应回到 direct")
	}
	if _, ok := c.Outbound("warp"); !ok {
		t.Fatal("off 后 warp 出站应保留")
	}
}

// 升级场景：edge.json 里只有旧键（VPS 现状），第一次 config set 其他键不碰出站；`aero-edge config get warp` 读到 all。
func TestConfigGetWarpFromLegacyKeys(t *testing.T) {
	edgePath, egressPath := newCLIConfig(t, `{"warp_proxy":"127.0.0.1:40000","warp_all":true}`)
	if v, _ := ConfigGet(edgePath, "warp"); v != "all" {
		t.Fatalf("VPS 现状应读到 all: %q", v)
	}
	if _, err := ConfigSet(edgePath, "domain", "n.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(egressPath); !os.IsNotExist(err) {
		t.Fatal("改其他键不应创建 egress.json")
	}
	if v, _ := ConfigGet(edgePath, "warp"); v != "all" {
		t.Fatalf("仍应是 all: %q", v)
	}
	// 旧“仅 AI”：读到 off
	edge2, _ := newCLIConfig(t, `{"warp_proxy":"127.0.0.1:40000","warp_all":false}`)
	if v, _ := ConfigGet(edge2, "warp"); v != "off" {
		t.Fatalf("旧 ai 应读到 off: %q", v)
	}
}

// egress.json 被写坏：config set warp 拒绝并保持原文件（不悄悄覆盖运维的内容）；check 报 FAIL。
func TestConfigSetWarpRefusesInvalidEgressFile(t *testing.T) {
	edgePath, egressPath := newCLIConfig(t, `{"domain":"n.example.com"}`)
	if err := os.WriteFile(egressPath, []byte(`{"outbounds":[`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ConfigSet(edgePath, "warp", "all"); err == nil {
		t.Fatal("egress.json 无效时应拒绝")
	}
	if b, _ := os.ReadFile(egressPath); string(b) != `{"outbounds":[` {
		t.Fatal("不得覆盖运维写坏的文件")
	}
	if _, err := EgressShow(edgePath); err == nil {
		t.Fatal("show 也应报错")
	}
	var level string
	checkEgress(edgePath, map[string]any{}, func(l, n, f string, a ...any) { level = l })
	if level != "FAIL" {
		t.Fatalf("check 应 FAIL: %q", level)
	}
}

func TestEgressSetFinalAndShow(t *testing.T) {
	edgePath, _ := newCLIConfig(t, `{"warp_proxy":"127.0.0.1:40000","warp_all":false}`)
	if err := EgressSetFinal(edgePath, "nope"); err == nil {
		t.Fatal("未知 tag 应报错")
	}
	if err := EgressSetFinal(edgePath, "warp"); err != nil {
		t.Fatal(err)
	}
	out, err := EgressShow(edgePath)
	if err != nil || !strings.Contains(out, "final:  warp") || !strings.Contains(out, "socks  127.0.0.1:40000") || !strings.Contains(out, "source: file") {
		t.Fatalf("show: %q %v", out, err)
	}
	if m := readJSONFile(t, edgePath); m["warp_proxy"] != warpLocalProxy || m["warp_all"] != true {
		t.Fatalf("set-final 应镜像旧键: %v", m)
	}
}

// import：四种写法都能解析；带凭据与远端地址明确拒绝；可覆盖同 tag 的 socks 出站；direct 保留。
func TestEgressImport(t *testing.T) {
	ok := map[string]EgressOutbound{
		"socks5://127.0.0.1:1080": {Type: "socks", Server: "127.0.0.1", ServerPort: 1080},
		"127.0.0.1:1081":          {Type: "socks", Server: "127.0.0.1", ServerPort: 1081},
		`{"type":"socks","tag":"sb","server":"127.0.0.1","server_port":1082}`: {Type: "socks", Tag: "sb", Server: "127.0.0.1", ServerPort: 1082},
		`{"name":"cl","type":"socks5","server":"127.0.0.1","port":1083}`:      {Type: "socks", Tag: "cl", Server: "127.0.0.1", ServerPort: 1083},
		`{name: cl2, type: socks5, server: 127.0.0.1, port: 1084}`:            {Type: "socks", Tag: "cl2", Server: "127.0.0.1", ServerPort: 1084},
	}
	for spec, want := range ok {
		got, creds, err := ParseEgressImport(spec)
		if err != nil || creds || got != want {
			t.Errorf("%q: got %+v creds=%v err=%v, want %+v", spec, got, creds, err, want)
		}
	}
	for _, spec := range []string{"socks5://u:p@127.0.0.1:1080", "127.0.0.1:1080:u:p", `{"type":"socks","server":"127.0.0.1","server_port":1,"username":"u","password":"p"}`, `{name: x, type: socks5, server: 127.0.0.1, port: 1, username: u, password: p}`} {
		if _, creds, err := ParseEgressImport(spec); err != nil || !creds {
			t.Errorf("%q 应识别出凭据: creds=%v err=%v", spec, creds, err)
		}
	}
	for _, bad := range []string{"", "nonsense", `{"type":"vmess","server":"x","server_port":1}`, "127.0.0.1:abc", "a:b:c"} {
		if _, _, err := ParseEgressImport(bad); err == nil {
			t.Errorf("%q 应报错", bad)
		}
	}

	edgePath, egressPath := newCLIConfig(t, `{}`)
	ob, err := EgressImport(edgePath, "socks5://127.0.0.1:1080", "plugin", true)
	if err != nil || ob.Tag != "plugin" {
		t.Fatalf("%+v %v", ob, err)
	}
	c, _, _ := ReadEgressFile(egressPath)
	if c.Route.Final != "plugin" || len(c.Outbounds) != 2 {
		t.Fatalf("%+v", c)
	}
	// 覆盖同 tag
	if _, err := EgressImport(edgePath, "127.0.0.1:2080", "plugin", false); err != nil {
		t.Fatal(err)
	}
	c, _, _ = ReadEgressFile(egressPath)
	if o, _ := c.Outbound("plugin"); o.ServerPort != 2080 || len(c.Outbounds) != 2 {
		t.Fatalf("应覆盖: %+v", c)
	}
	// 拒绝：凭据、远端地址、direct 保留名、覆盖 direct 出站
	if _, err := EgressImport(edgePath, "socks5://u:p@127.0.0.1:1080", "x", false); err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Fatalf("带凭据应拒绝: %v", err)
	}
	if _, err := EgressImport(edgePath, "socks5://203.0.113.9:1080", "remote", false); err == nil {
		t.Fatal("远端地址应拒绝")
	}
	if _, err := EgressImport(edgePath, "127.0.0.1:1", "direct", false); err == nil {
		t.Fatal("direct 保留")
	}
	if b, _ := os.ReadFile(egressPath); !strings.Contains(string(b), `"server_port": 2080`) {
		t.Fatal("被拒绝的导入不得改动文件")
	}
}

// check：接管且代理连不上 → WARN（节点会回落直连），不是 FAIL。
func TestCheckEgressLevels(t *testing.T) {
	edgePath, _ := newCLIConfig(t, `{"warp_proxy":"127.0.0.1:59994","warp_all":true}`)
	var level, msg string
	checkEgress(edgePath, map[string]any{"warp_proxy": "127.0.0.1:59994", "warp_all": true}, func(l, n, f string, a ...any) { level, msg = l, f })
	if level != "WARN" || !strings.Contains(msg, "fall back to direct") {
		t.Fatalf("接管且连不上应 WARN: %s %s", level, msg)
	}
	checkEgress(edgePath, map[string]any{}, func(l, n, f string, a ...any) { level = l })
	if level != "OK" {
		t.Fatalf("关闭应 OK: %s", level)
	}
}

// 接管目标的选择：优先 tag 为 warp 的 socks 出站，其次第一个 socks 出站，都没有才按官方默认新增；
// 可达性检查针对实际选中的出站（不是写死的 40000）。
func TestTakeoverTargetSelection(t *testing.T) {
	c := &EgressConfig{Outbounds: []EgressOutbound{
		{Type: "direct", Tag: "direct"},
		{Type: "socks", Tag: "proxy", Server: "127.0.0.1", ServerPort: 1080},
		{Type: "socks", Tag: "warp", Server: "127.0.0.1", ServerPort: 40001},
	}, Route: EgressRoute{Final: "direct"}}
	if ob, ok := takeoverTarget(c); !ok || ob.Tag != "warp" || ob.ServerPort != 40001 {
		t.Fatalf("应优先 tag=warp: %+v %v", ob, ok)
	}
	c.Outbounds = c.Outbounds[:2] // 去掉 warp
	if ob, ok := takeoverTarget(c); !ok || ob.Tag != "proxy" {
		t.Fatalf("没有 warp 时用第一个 socks: %+v %v", ob, ok)
	}
	c.Outbounds = c.Outbounds[:1] // 只剩 direct
	if ob, ok := takeoverTarget(c); ok || ob.Tag != "warp" || ob.ServerPort != 40000 {
		t.Fatalf("都没有时按官方默认新增: %+v %v", ob, ok)
	}

	// 端到端：已导入 tag=proxy 的出站（1080）时，`config set warp all` 接管的是它，不会新增指向 40000 的 warp
	edgePath, egressPath := newCLIConfig(t, `{}`)
	if _, err := EgressImport(edgePath, "socks5://127.0.0.1:1080", "proxy", false); err != nil {
		t.Fatal(err)
	}
	if _, err := ConfigSet(edgePath, "warp", "all"); err != nil {
		t.Fatal(err)
	}
	c, _, _ = ReadEgressFile(egressPath)
	if c.Route.Final != "proxy" || len(c.Outbounds) != 2 {
		t.Fatalf("应接管已有的 proxy 出站: %+v", c)
	}
	if m := readJSONFile(t, edgePath); m["warp_proxy"] != "127.0.0.1:1080" || m["warp_all"] != true {
		t.Fatalf("镜像应指向实际接管的出站: %v", m)
	}
}

// import 严格：带凭据的各种写法（含嵌套块、非字符串值）、未知字段都报错而不是静默丢弃。
func TestEgressImportStrictFields(t *testing.T) {
	credCases := []string{
		`{"type":"socks","server":"127.0.0.1","server_port":1,"password":{"x":1}}`,
		`{"type":"socks","server":"127.0.0.1","server_port":1,"username":["u"]}`,
		`{"type":"socks","server":"127.0.0.1","server_port":1,"auth":true}`,
		`{name: x, type: socks5, server: 127.0.0.1, port: 1, plugin-opts: {password: x}}`,
		"socks5://:p@127.0.0.1:1", "socks5://u@127.0.0.1:1",
	}
	for _, spec := range credCases {
		if _, creds, err := ParseEgressImport(spec); err == nil && !creds {
			t.Errorf("%q 应识别为带凭据或报错", spec)
		}
	}
	for _, spec := range []string{
		`{"type":"socks","server":"127.0.0.1","server_port":1,"version":"5"}`,
		`{"type":"socks","server":"127.0.0.1","server_port":1,"network":"udp"}`,
		`{name: x, type: socks5, server: 127.0.0.1, port: 1, skip-cert-verify: true}`,
	} {
		if _, _, err := ParseEgressImport(spec); err == nil || !strings.Contains(err.Error(), "unsupported field") {
			t.Errorf("%q 应因未知字段报错: %v", spec, err)
		}
	}
	// 经 Clash 流式 YAML 试图占用保留 tag
	edgePath, _ := newCLIConfig(t, `{}`)
	if _, err := EgressImport(edgePath, `{type: socks5, server: 127.0.0.1, port: 1, tag: direct}`, "", false); err == nil {
		t.Fatal("tag direct 应被拒绝")
	}
	// IPv6 回环写法可解析
	if ob, creds, err := ParseEgressImport("socks5://[::1]:1080"); err != nil || creds || ob.Server != "::1" || ob.ServerPort != 1080 {
		t.Fatalf("[::1]: %+v %v %v", ob, creds, err)
	}
}
