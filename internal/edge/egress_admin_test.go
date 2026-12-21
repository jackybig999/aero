// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readJSONFile(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return m
}

// 旧开关别名：接管写 egress.json 并镜像旧键；关闭同样；旧“仅 AI”（enabled 且 all=false）按关闭处理。
func TestSetWarpEgressAliasPersistsAndMirrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "edge.json")
	if err := os.WriteFile(path, []byte(`{"domain":"n.example","listen":":2083"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: ServerConfig{ConfigPath: path, Domain: "n.example", Listen: ":2083"}, dialGuard: NewDialGuard(4)}
	defer s.dialGuard.Close()
	s.dialGuard.AttachEgressFile(egressConfigPath(path))
	eg := filepath.Join(dir, "egress.json")

	if err := s.SetWarpEgress(true, true); err != nil {
		t.Fatal(err)
	}
	m := readJSONFile(t, path)
	if m["warp_proxy"] != warpLocalProxy || m["warp_all"] != true || m["listen"] != ":2083" {
		t.Fatalf("接管后旧键镜像不对: %v", m)
	}
	if c, _, err := ReadEgressFile(eg); err != nil || c.Route.Final != "warp" {
		t.Fatalf("egress.json 应写入接管: %+v %v", c, err)
	}
	if proxy, all, enabled, _ := s.dialGuard.GetWarpStatus(); !enabled || proxy != warpLocalProxy || !all {
		t.Fatalf("dial guard 未更新: %q %v %v", proxy, all, enabled)
	}
	if v := s.egressView(); v.Final != "warp" || !v.takeover() || v.Source != "file" {
		t.Fatalf("egressView=%+v", v)
	}

	// 兼容期镜像：只认旧键的旧版本（2.1.x）读到的仍是接管
	if c, _ := LegacyEgress(m["warp_proxy"].(string), m["warp_all"].(bool)); c.Route.Final != "warp" {
		t.Fatalf("旧版本读镜像键应仍是接管: %+v", c)
	}

	// 旧“仅 AI”：按关闭处理，不接管；出站列表里的 warp 保留，下次一键接管
	if err := s.SetWarpEgress(true, false); err != nil {
		t.Fatal(err)
	}
	if m := readJSONFile(t, path); m["warp_proxy"] != "" || m["warp_all"] != false {
		t.Fatalf("旧 AI 模式应镜像为关闭: %v", m)
	}
	c, _, _ := ReadEgressFile(eg)
	if c.Route.Final != "direct" {
		t.Fatalf("final=%q", c.Route.Final)
	}
	if _, has := c.Outbound("warp"); !has {
		t.Fatal("关闭后 warp 出站应保留")
	}
	if v := s.egressView(); v.takeover() || v.Active != "direct" {
		t.Fatalf("egressView=%+v", v)
	}
	// 再次接管仍可用
	if err := s.SetWarpEgress(true, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetWarpEgress(false, true); err != nil {
		t.Fatal(err)
	}
	if v := s.egressView(); v.takeover() {
		t.Fatal("关闭后不应是接管")
	}
}

// C13 egress：GET 状态、PUT 切换（未知 tag 400、连不上 409、成功后落盘+镜像旧键）、旧 /admin/v1/warp 别名同步、重启后保持。
func TestRemoteAdminEgress(t *testing.T) {
	socks := startFakeSocks(t, "127.0.0.1:0", "ok")
	dir := t.TempDir()
	writeEgressFile(t, filepath.Join(dir, "egress.json"), "direct", socks.addr)
	f := newRemoteFixtureCfg(t, dir, nil)

	rec := f.do(http.MethodGet, "/admin/v1/egress", testAdminKey, nil)
	var st egressView
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &st) != nil || st.Final != "direct" || st.Source != "file" || len(st.Outbounds) != 2 || !st.Healthy {
		t.Fatalf("GET egress: %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.do(http.MethodGet, "/admin/v1/egress", "wrong-key", nil); !isCover(rec) {
		t.Fatal("没有密钥应只看到伪装站")
	}
	// 未知 tag / 缺字段
	if rec := f.do(http.MethodPut, "/admin/v1/egress", testAdminKey, map[string]string{"final": "nope"}); rec.Code != 400 {
		t.Fatalf("unknown tag: %d", rec.Code)
	}
	if rec := f.do(http.MethodPut, "/admin/v1/egress", testAdminKey, map[string]string{}); rec.Code != 400 {
		t.Fatalf("missing final: %d", rec.Code)
	}
	// 切到接管
	rec = f.do(http.MethodPut, "/admin/v1/egress", testAdminKey, map[string]string{"final": "warp"})
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &st) != nil || st.Final != "warp" || st.Active != "warp" {
		t.Fatalf("PUT warp: %d %s", rec.Code, rec.Body.String())
	}
	if p := f.persisted(t); p["warp_proxy"] != socks.addr || p["warp_all"] != true {
		t.Fatalf("旧键应镜像为接管: %v", p)
	}
	if c, _, err := ReadEgressFile(filepath.Join(dir, "egress.json")); err != nil || c.Route.Final != "warp" {
		t.Fatalf("egress.json: %+v %v", c, err)
	}
	// 旧 status.warp 与新 status.egress 一致
	rec = f.do(http.MethodGet, "/admin/v1/status", testAdminKey, nil)
	var full struct {
		Warp   warpState   `json:"warp"`
		Egress *egressView `json:"egress"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &full) != nil || !full.Warp.Enabled || !full.Warp.All || full.Egress == nil || full.Egress.Final != "warp" {
		t.Fatalf("status: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "password") || strings.Contains(rec.Body.String(), "username") {
		t.Fatalf("状态不得含凭据字段: %s", rec.Body.String())
	}
	// 重启后保持（egress.json 为准）
	f.srv.Close() // 模拟重启：先停旧实例（释放数据目录锁），同一目录再启动
	f2 := newRemoteFixtureCfg(t, dir, nil)
	rec = f2.do(http.MethodGet, "/admin/v1/egress", testAdminKey, nil)
	if json.Unmarshal(rec.Body.Bytes(), &st) != nil || st.Final != "warp" || st.Source != "file" {
		t.Fatalf("重启后应保持接管: %s", rec.Body.String())
	}
	// 上游不可达：拒绝切换，状态不变
	socks.stop()
	time.Sleep(30 * time.Millisecond)
	if rec := f2.do(http.MethodPut, "/admin/v1/egress", testAdminKey, map[string]string{"final": "direct"}); rec.Code != 200 {
		t.Fatalf("切到 direct 恒可用: %d", rec.Code)
	}
	if rec := f2.do(http.MethodPut, "/admin/v1/egress", testAdminKey, map[string]string{"final": "warp"}); rec.Code != http.StatusConflict || problemCode(t, rec) != "EDGE_EGRESS_UNAVAILABLE" {
		t.Fatalf("连不上的出站应 409: %d %s", rec.Code, rec.Body.String())
	}
	if p := f2.persisted(t); p["warp_proxy"] != "" || p["warp_all"] != false {
		t.Fatalf("拒绝切换后旧键应仍是关闭: %v", p)
	}
}

// 升级迁移：线上 VPS 现状（edge.json 里 warp_proxy=127.0.0.1:40000、warp_all=true，没有 egress.json）→ 启动后仍是接管（来源 legacy）。
func TestEgressMigrationFromVPSSnapshot(t *testing.T) {
	f := newRemoteFixtureCfg(t, t.TempDir(), func(c *ServerConfig) {
		c.WarpProxy, c.WarpAll = "127.0.0.1:40000", true
	})
	rec := f.do(http.MethodGet, "/admin/v1/egress", testAdminKey, nil)
	var st egressView
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &st) != nil || st.Final != "warp" || st.Source != "legacy" || !st.takeover() {
		t.Fatalf("VPS 现状升级后必须仍是接管: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(egressConfigPath(f.cfgPath)); !os.IsNotExist(err) {
		t.Fatalf("启动迁移不应自动创建 egress.json: %v", err)
	}
}

// 降级在状态里可见：final=接管、上游挂了 → 一次拨号后 status.egress 显示降级、active=direct、last_error 有类别、不含目标地址。
func TestEgressDegradedVisibleInStatus(t *testing.T) {
	socks := startFakeSocks(t, "127.0.0.1:0", "ok")
	dir := t.TempDir()
	writeEgressFile(t, filepath.Join(dir, "egress.json"), "warp", socks.addr)
	f := newRemoteFixtureCfg(t, dir, nil)
	f.srv.dialGuard.AllowLocal = true
	target, _ := net.Listen("tcp", "127.0.0.1:0")
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	socks.stop()
	time.Sleep(30 * time.Millisecond)
	c, err := f.srv.dialGuard.DialTimeout("tcp", target.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("上游挂了应回落直连: %v", err)
	}
	_ = c.Close()
	rec := f.do(http.MethodGet, "/admin/v1/egress", testAdminKey, nil)
	var st egressView
	if json.Unmarshal(rec.Body.Bytes(), &st) != nil || st.Healthy || st.Active != "direct" || st.Final != "warp" || st.DegradedSince == 0 || st.LastError == "" {
		t.Fatalf("应显示降级: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "127.0.0.1:") && strings.Contains(st.LastError, "127.0.0.1") {
		t.Fatalf("last_error 不得含地址: %q", st.LastError)
	}
}
