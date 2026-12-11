// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveCongestionControl(t *testing.T) {
	t.Setenv(CongestionControlEnv, "")
	cases := []struct{ env, cfg, want string }{
		{"", "", "lossy"}, // 服务端默认（ADR-0019 方案 B；节点用 aero cc cubic 回退）
		{"", "lossy", "lossy"},
		{"", "cubic", "cubic"},
		{"", "bogus", "lossy"},      // 无效配置回落到默认
		{"cubic", "lossy", "cubic"}, // 环境变量优先
		{"lossy", "cubic", "lossy"},
		{"bogus", "lossy", "lossy"}, // 无效环境变量被忽略
	}
	for _, c := range cases {
		t.Setenv(CongestionControlEnv, c.env)
		if got := ResolveCongestionControl(c.cfg); got != c.want {
			t.Errorf("env=%q cfg=%q: got %q, want %q", c.env, c.cfg, got, c.want)
		}
	}
}

func TestConfigSetCongestionControl(t *testing.T) {
	path := filepath.Join(t.TempDir(), "edge.json")
	for _, v := range []string{"lossy", "cubic"} {
		if _, err := ConfigSet(path, "congestion_control", v); err != nil {
			t.Fatalf("set %q: %v", v, err)
		}
		if got, err := ConfigGet(path, "congestion_control"); err != nil || got != v {
			t.Fatalf("get after set %q: %q %v", v, got, err)
		}
	}
	for _, bad := range []string{"", "bbr", "CUBIC ", "true"} {
		if _, err := ConfigSet(path, "congestion_control", bad); err == nil {
			t.Errorf("set %q 应被拒绝", bad)
		}
	}
	if got, _ := ConfigGet(path, "congestion_control"); got != "cubic" {
		t.Errorf("非法输入不应改动已有值: %q", got)
	}
}

func TestCheckNodeReportsCongestionControl(t *testing.T) {
	t.Setenv(CongestionControlEnv, "")
	dir := t.TempDir()
	for _, tc := range []struct{ cfg, level, detail string }{
		{`{"congestion_control":"lossy"}`, "OK", "lossy"},
		{`{}`, "OK", "lossy"},
		{`{"congestion_control":"bbr"}`, "FAIL", "invalid"},
	} {
		p := filepath.Join(dir, "edge.json")
		if err := os.WriteFile(p, []byte(tc.cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		var found *CheckItem
		for _, it := range CheckNode(p) {
			if it.Name == "congestion_control" {
				it := it
				found = &it
			}
		}
		if found == nil || found.Level != tc.level || !strings.Contains(found.Detail, tc.detail) {
			t.Errorf("cfg=%s: got %+v, want %s containing %q", tc.cfg, found, tc.level, tc.detail)
		}
	}
}

// 入口到出口的多跳拨号与监听侧用同一个拥塞控制设置（ADR-0019）。
func TestHopCongestionControlFollowsConfig(t *testing.T) {
	t.Setenv(CongestionControlEnv, "")
	var nilServer *QUICServer
	if got := nilServer.hopCongestionControl(); got != DefaultCongestionControl {
		t.Errorf("nil server: %q", got)
	}
	for cfgValue, want := range map[string]string{"": "lossy", "lossy": "lossy", "cubic": "cubic", "bogus": "lossy"} {
		s := &QUICServer{cfg: &ServerConfig{CongestionControl: cfgValue}}
		if got := s.hopCongestionControl(); got != want {
			t.Errorf("cfg=%q: got %q, want %q", cfgValue, got, want)
		}
	}
	t.Setenv(CongestionControlEnv, "lossy")
	if got := (&QUICServer{cfg: &ServerConfig{CongestionControl: "cubic"}}).hopCongestionControl(); got != "lossy" {
		t.Errorf("环境变量应优先: %q", got)
	}
}

// aero cc 用 config get 显示当前取值：未设置或无效时给出默认值，而不是空串。
func TestConfigGetCongestionControlDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "edge.json")
	if got, err := ConfigGet(path, "congestion_control"); err != nil || got != DefaultCongestionControl {
		t.Fatalf("未设置: %q %v", got, err)
	}
	if err := os.WriteFile(path, []byte(`{"congestion_control":"bogus"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ := ConfigGet(path, "congestion_control"); got != DefaultCongestionControl {
		t.Errorf("无效值应显示默认: %q", got)
	}
	if _, err := ConfigSet(path, "congestion_control", "lossy"); err != nil {
		t.Fatal(err)
	}
	if got, _ := ConfigGet(path, "congestion_control"); got != "lossy" {
		t.Errorf("设置后: %q", got)
	}
}

// check 要给出 ai 会话数对设备容量的影响（ADR-0023）：全局会话上限按“1+N”折算，ai 地址池按 N 折算，取小。
func TestCheckNodeReportsRSessionsCapacity(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ cfg, want string }{
		{`{}`, "N=1：约可容纳 2048 台"},                                      // 4096/(1+1)
		{`{"connect_ip_r_sessions":6}`, "N=6：约可容纳 585 台"},              // 4096/7
		{`{"connect_ip_r_sessions":6,"max_conn":100000}`, "受ai 地址池限制"}, // 池 32766/6=5461 < 100000/7
	} {
		p := filepath.Join(dir, "edge.json")
		if err := os.WriteFile(p, []byte(tc.cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		var found *CheckItem
		for _, it := range CheckNode(p) {
			if it.Name == "r_sessions_capacity" {
				it := it
				found = &it
			}
		}
		if found == nil || found.Level != "OK" || !strings.Contains(found.Detail, tc.want) {
			t.Errorf("cfg=%s: got %+v, want OK containing %q", tc.cfg, found, tc.want)
		}
	}
	// 非法的会话数不输出容量（已由 connect_ip_r_sessions 项报 FAIL）。
	p := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(p, []byte(`{"connect_ip_r_sessions":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, it := range CheckNode(p) {
		if it.Name == "r_sessions_capacity" {
			t.Errorf("invalid N should not report capacity: %+v", it)
		}
	}
}
