// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func echCheckByName(items []CheckItem, name string) (CheckItem, bool) {
	for _, it := range items {
		if it.Name == name {
			return it, true
		}
	}
	return CheckItem{}, false
}

func echCheckLevel(t *testing.T, items []CheckItem, name string) CheckItem {
	t.Helper()
	it, ok := echCheckByName(items, name)
	if !ok {
		t.Fatalf("没有检查项 %q: %+v", name, items)
	}
	return it
}

// 关着 ECH：只有一行 OK；配置里留着旧的 ech 字符串时给出警告（它会被忽略）。
func TestECHCheck_OffAndStaleString(t *testing.T) {
	items := checkECH(ServerConfig{Domain: echSrvInner}, echSrvInner, time.Now())
	if it := echCheckLevel(t, items, "ech"); it.Level != "OK" || !strings.Contains(it.Detail, "off") {
		t.Fatalf("关着 ECH 应为 OK off: %+v", it)
	}
	items = checkECH(ServerConfig{Domain: echSrvInner, ECH: "STALE"}, echSrvInner, time.Now())
	if it := echCheckLevel(t, items, "ech"); it.Level != "WARN" {
		t.Fatalf("没开 ECH 却留着 ech 字符串应警告: %+v", it)
	}
}

// 配置齐全：OK，并且不创建任何文件（预检是只读的）。
func TestECHCheck_ValidConfigIsReadOnly(t *testing.T) {
	isolateECHCertDirs(t)
	cfg, _, _, _, _ := echSrvConfig(t)
	before, _ := os.ReadDir(cfg.DataDir)
	items := checkECH(cfg, echSrvInner, time.Now())
	for _, it := range items {
		if it.Level == "FAIL" {
			t.Fatalf("配置齐全不应有 FAIL: %+v", it)
		}
	}
	if it := echCheckLevel(t, items, "ech"); it.Level != "OK" || !strings.Contains(it.Detail, echSrvPublic) {
		t.Fatalf("应报告外层名: %+v", it)
	}
	if it := echCheckLevel(t, items, "ech_keys"); it.Level != "OK" || !strings.Contains(it.Detail, "generated") {
		t.Fatalf("还没有密钥文件时应说明启动时生成: %+v", it)
	}
	after, _ := os.ReadDir(cfg.DataDir)
	if len(before) != len(after) {
		t.Fatal("预检不得创建任何文件（含 ech_keys.json）")
	}
}

// 与启动时相同的失败条件，预检都要报 FAIL：缺外层名、非法、等于节点名、找不到证书、证书不覆盖、证书明文列出节点名。
func TestECHCheck_FailsWhatStartupWouldFail(t *testing.T) {
	cases := map[string]func(*ServerConfig){
		"缺外层名":     func(c *ServerConfig) { c.ECHPublicName = "" },
		"外层名非法":    func(c *ServerConfig) { c.ECHPublicName = "203.0.113.7" },
		"外层名等于节点名": func(c *ServerConfig) { c.ECHPublicName = echSrvInner },
		"找不到外层名证书": func(c *ServerConfig) {
			c.ECHPublicCertFile, c.ECHPublicKeyFile = "", ""
			c.ECHPublicName = "no-such.example.test"
		},
		"证书不覆盖外层名": func(c *ServerConfig) { c.ECHPublicName = "another-public.example.test" },
		"证书明文列出节点名": func(c *ServerConfig) {
			c.ECHPublicCertFile, c.ECHPublicKeyFile, _ = writeCertFilesForTest(filepath.Dir(c.ECHPublicCertFile), "both", echSrvPublic, echSrvInner)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			isolateECHCertDirs(t)
			cfg, _, _, _, _ := echSrvConfig(t)
			mutate(&cfg)
			items := checkECH(cfg, echSrvInner, time.Now())
			found := false
			for _, it := range items {
				if it.Level == "FAIL" {
					found = true
				}
			}
			if !found {
				t.Fatalf("应有 FAIL: %+v", items)
			}
			// 预检与启动一致：NewServer 也必须失败
			if srv, err := NewServer(cfg); err == nil {
				srv.Close()
				t.Fatal("预检报 FAIL 时启动也应失败")
			}
		})
	}
}

// 已有密钥文件：权限过宽警告；外层名与当前密钥不同时说明会新增密钥、旧密钥保留；文件损坏 FAIL。
func TestECHCheck_KeyFileStates(t *testing.T) {
	isolateECHCertDirs(t)
	cfg, _, _, _, _ := echSrvConfig(t)
	if _, err := LoadOrCreateECHKeys(cfg.DataDir, echSrvPublic, time.Now()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cfg.DataDir, echKeysFileName)

	if it := echCheckLevel(t, checkECH(cfg, echSrvInner, time.Now()), "ech_keys"); it.Level != "OK" {
		t.Fatalf("正常密钥文件应为 OK: %+v", it)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if it := echCheckLevel(t, checkECH(cfg, echSrvInner, time.Now()), "ech_keys"); it.Level != "WARN" || !strings.Contains(it.Detail, "0600") {
		t.Fatalf("权限过宽应警告: %+v", it)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}

	// 外层名与当前密钥不同：说明订阅里的配置会换、旧订阅仍可用
	cfg2 := cfg
	cfg2.ECHPublicName = "another-public.example.test"
	cfg2.ECHPublicCertFile, cfg2.ECHPublicKeyFile, _ = writeCertFilesForTest(t.TempDir(), "another", "another-public.example.test")
	it := echCheckLevel(t, checkECH(cfg2, echSrvInner, time.Now()), "ech_keys")
	if it.Level != "WARN" || !strings.Contains(it.Detail, "new key") {
		t.Fatalf("换外层名应说明会新增密钥: %+v", it)
	}

	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if it := echCheckLevel(t, checkECH(cfg, echSrvInner, time.Now()), "ech_keys"); it.Level != "FAIL" {
		t.Fatalf("文件损坏应为 FAIL: %+v", it)
	}
}
