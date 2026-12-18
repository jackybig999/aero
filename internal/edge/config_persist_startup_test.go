// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfigFile(t *testing.T, m map[string]any) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "edge.json")
	b, _ := json.Marshal(m)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func readCfg(t *testing.T, p string) map[string]any {
	t.Helper()
	m, err := readConfigMap(p)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// 真机升级 2.1.0 时的竞态：启动较慢的进程在启动末尾把“生效配置”写回文件，期间中台刚把 admin_key 等改成新值，
// 不能被还原成本进程内存里的旧值（否则中台保存的管理密钥与节点对不上，被判“密钥失效”）。
func TestPersistStartupConfigDoesNotRevertEditsMadeDuringStartup(t *testing.T) {
	p := writeConfigFile(t, map[string]any{"admin_key": "OLD-KEY", "domain": "old.example.com", "listen": ":443", "bw_total_mbps": 21})
	base, err := readConfigMap(p) // 进程启动入口处的快照
	if err != nil {
		t.Fatal(err)
	}
	// 启动期间：中台/运维把键改了、又新增了键
	if _, err := ConfigSet(p, "admin_key", strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := ConfigSet(p, "domain", "new.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := ConfigSet(p, "feed_url", "https://mid.example.com/v1/edge/feed"); err != nil {
		t.Fatal(err)
	}
	// 本进程用启动时读到的旧值补全写回
	updates := map[string]any{"admin_key": "OLD-KEY", "domain": "old.example.com", "listen": ":443", "usage_api": false, "node_id": "node-1"}
	if err := persistStartupConfig(p, updates, base); err != nil {
		t.Fatal(err)
	}
	got := readCfg(t, p)
	if got["admin_key"] != strings.Repeat("a", 64) || got["domain"] != "new.example.com" {
		t.Fatalf("startup persist reverted an edit made during startup: admin_key=%v domain=%v", got["admin_key"], got["domain"])
	}
	if got["feed_url"] != "https://mid.example.com/v1/edge/feed" || got["bw_total_mbps"] != float64(21) {
		t.Fatalf("other keys lost: %v", got)
	}
	// 没被改过的键、以及文件里原本没有的键，照常补全
	if got["listen"] != ":443" || got["usage_api"] != false || got["node_id"] != "node-1" {
		t.Fatalf("normal completion lost: %v", got)
	}
}

// 启动期间被别人新增的键（快照里没有）、被删除的键（快照里有）都不动。
func TestPersistStartupConfigKeepsKeysAddedOrRemovedDuringStartup(t *testing.T) {
	p := writeConfigFile(t, map[string]any{"token": "t-old", "domain": "d.example.com"})
	base := readCfg(t, p)
	// 启动期间：别人新增 metering_key、删掉 token
	m := readCfg(t, p)
	m["metering_key"] = "added-by-someone"
	delete(m, "token")
	b, _ := json.Marshal(m)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := persistStartupConfig(p, map[string]any{"metering_key": "mem-key", "token": "t-old", "domain": "d.example.com"}, base); err != nil {
		t.Fatal(err)
	}
	got := readCfg(t, p)
	if got["metering_key"] != "added-by-someone" {
		t.Fatalf("a key added during startup was overwritten: %v", got["metering_key"])
	}
	if _, has := got["token"]; has {
		t.Fatalf("a key removed during startup was re-added: %v", got["token"])
	}
}

// 没有快照（nil）时保持旧行为：无条件合并；删除语义（值为 nil 的键）与权限保持不变。
func TestPersistStartupConfigNilBaseIsUnconditionalAndKeepsPermissions(t *testing.T) {
	p := writeConfigFile(t, map[string]any{"cert": "/old/cert.pem", "admin_key": "k1"})
	if err := persistStartupConfig(p, map[string]any{"cert": nil, "admin_key": "k2"}, nil); err != nil {
		t.Fatal(err)
	}
	got := readCfg(t, p)
	if _, has := got["cert"]; has || got["admin_key"] != "k2" {
		t.Fatalf("nil base must merge unconditionally: %v", got)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode().Perm())
	}
	// 空路径：什么都不做
	if err := persistStartupConfig("", map[string]any{"a": 1}, map[string]any{}); err != nil {
		t.Fatal(err)
	}
}

// 快照没改过的键中，旧版本遗留的 cert/key（值为 nil 的清理项）仍被清掉。
func TestPersistStartupConfigStillCleansLegacyKeys(t *testing.T) {
	p := writeConfigFile(t, map[string]any{"cert": "/legacy.pem", "key": "/legacy.key", "domain": "d.example.com"})
	base := readCfg(t, p)
	if err := persistStartupConfig(p, map[string]any{"cert": nil, "key": nil, "domain": "d.example.com"}, base); err != nil {
		t.Fatal(err)
	}
	got := readCfg(t, p)
	if _, has := got["cert"]; has {
		t.Fatalf("legacy key not cleaned: %v", got)
	}
}

// 接线守卫：NewServer 必须在入口处取快照，并用 persistStartupConfig 写回（防止以后改回无条件写回）。
func TestNewServerUsesGuardedStartupPersist(t *testing.T) {
	src, err := os.ReadFile("serve.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i := strings.Index(s, "func NewServer(")
	snap := strings.Index(s[i:], "cfgFileAtStart := cfg.ConfigAtLoad")
	valid := strings.Index(s[i:], "validRSessions(cfg.ConnectIPRSessions)")
	if i < 0 || snap < 0 || valid < 0 || snap > valid {
		t.Fatal("NewServer must snapshot the config file at its entry (before any slow startup work)")
	}
	if !strings.Contains(s, "persistStartupConfig(cfg.ConfigPath, fullConfigUpdates(cfg), cfgFileAtStart)") {
		t.Fatal("NewServer must write the effective config back with persistStartupConfig and the entry snapshot")
	}
	if strings.Contains(s, "persistServerConfig(cfg.ConfigPath, fullConfigUpdates(cfg))") {
		t.Fatal("unconditional startup write-back is back")
	}
}

// 首次安装：配置文件在启动入口处不存在（快照为空），启动末尾仍必须把生成的 admin_key 等写进文件，否则重启后密钥会变。
func TestPersistStartupConfigFirstInstallStillWritesGeneratedKeys(t *testing.T) {
	p := filepath.Join(t.TempDir(), "edge.json")
	base, err := readConfigMap(p) // 文件不存在：返回空 map（不是 nil）
	if err != nil || base == nil || len(base) != 0 {
		t.Fatalf("snapshot of a missing file = %v, %v", base, err)
	}
	if err := persistStartupConfig(p, map[string]any{"admin_key": strings.Repeat("b", 64), "domain": "d.example.com", "token": "tok"}, base); err != nil {
		t.Fatal(err)
	}
	got := readCfg(t, p)
	if got["admin_key"] != strings.Repeat("b", 64) || got["domain"] != "d.example.com" || got["token"] != "tok" {
		t.Fatalf("generated keys were not persisted on first install: %v", got)
	}
}

// cmd/edge 读入配置文件时把原始内容交给 NewServer 作快照（比入口再读一次少一段窗口）。
func TestEdgeMainPassesConfigAtLoadSnapshot(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "cmd", "edge", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "cfg.ConfigAtLoad = raw") {
		t.Fatal("cmd/edge/main.go must hand the raw config file content to NewServer (cfg.ConfigAtLoad)")
	}
}
