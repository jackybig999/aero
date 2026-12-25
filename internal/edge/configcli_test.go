// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfigSetValidatesAndPreservesOtherKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "etc", "edge.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(path, []byte(`{"data_dir":"/var/lib/aero","metering_key":"mk"}`), 0o600)
	for _, kv := range [][2]string{{"domain", "Node1.Example.com"}, {"listen", "443"}, {"warp", "all"}, {"usage_api", "true"}} {
		if _, err := ConfigSet(path, kv[0], kv[1]); err != nil {
			t.Fatalf("%v: %v", kv, err)
		}
	}
	key, err := ConfigSet(path, "admin_key", "random")
	if err != nil || len(key) != 64 {
		t.Fatalf("random key: %q %v", key, err)
	}
	for _, bad := range [][2]string{{"domain", "1.2.3.4"}, {"domain", "a;rm -rf /"}, {"listen", "70000"}, {"admin_key", "short"}, {"warp", "bogus"}, {"cert_file", "/etc/passwd"}, {"usage_api", "yes"}} {
		if _, err := ConfigSet(path, bad[0], bad[1]); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	b, _ := os.ReadFile(path)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if m["domain"] != "node1.example.com" || m["listen"] != ":443" || m["warp_proxy"] != warpLocalProxy || m["warp_all"] != true ||
		m["usage_api"] != true || m["metering_key"] != "mk" || m["data_dir"] != "/var/lib/aero" || m["admin_key"] != key {
		t.Fatalf("config: %v", m)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if v, _ := ConfigGet(path, "warp"); v != "all" {
		t.Fatalf("warp get = %q", v)
	}
	_, _ = ConfigSet(path, "warp", "off")
	if v, _ := ConfigGet(path, "warp"); v != "off" {
		t.Fatalf("warp off get = %q", v)
	}
	// ai 已取消（ADR-0033）：按 off 处理，旧键镜像为关闭
	_, _ = ConfigSet(path, "warp", "all")
	if v, err := ConfigSet(path, "warp", "ai"); err != nil || v != "off" {
		t.Fatalf("ai 应按 off 处理: %q %v", v, err)
	}
	if v, _ := ConfigGet(path, "warp"); v != "off" {
		t.Fatalf("warp ai get = %q", v)
	}
	b, _ = os.ReadFile(path)
	m = nil
	_ = json.Unmarshal(b, &m)
	if m["warp_proxy"] != "" || m["warp_all"] != false {
		t.Fatalf("ai 应镜像为关闭: %v", m)
	}
	// on 是 all 的别名
	if v, err := ConfigSet(path, "warp", "on"); err != nil || v != "all" {
		t.Fatalf("on: %q %v", v, err)
	}
}

func TestCheckNodeReportsFailures(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "edge.json")
	_ = os.WriteFile(path, []byte(`{"admin_key":"tooshort","data_dir":"`+dir+`","listen":"127.0.0.1:0"}`), 0o600)
	got := map[string]string{}
	for _, it := range CheckNode(path) {
		got[it.Name] = it.Level
	}
	if got["domain"] != "FAIL" || got["certificate"] != "FAIL" || got["admin_key"] != "FAIL" {
		t.Fatalf("expected failures: %v", got)
	}

	cf, kf := writeTestCert(t, filepath.Join(dir, "cert"), "fullchain.pem", "privkey.pem", time.Now().Add(48*time.Hour), "n.example.com")
	cfg := map[string]any{"domain": "n.example.com", "cert_file": cf, "key_file": kf, "admin_key": strings.Repeat("a", 32), "data_dir": dir, "listen": "127.0.0.1:0"}
	b, _ := json.Marshal(cfg)
	_ = os.WriteFile(path, b, 0o600)
	got = map[string]string{}
	for _, it := range CheckNode(path) {
		got[it.Name] = it.Level
	}
	if got["domain"] != "OK" || got["certificate"] != "OK" || got["admin_key"] != "OK" {
		t.Fatalf("expected OK: %v", got)
	}
	cfg["domain"] = "other.example.org"
	b, _ = json.Marshal(cfg)
	_ = os.WriteFile(path, b, 0o600)
	for _, it := range CheckNode(path) {
		if it.Name == "certificate" && it.Level != "FAIL" {
			t.Fatal("certificate for another domain accepted")
		}
	}
}

// 自动发现的证书路径不写入配置（并清除旧版本写入的路径）；换域名时清除默认目录下的旧证书路径。
func TestDiscoveredCertPathIsNotPersisted(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("LE_WORKING_DIR", "")
	t.Setenv("ACME_HOME", "")
	dir := filepath.Join(home, ".acme.sh", "n.example.com_ecc")
	writeTestCert(t, dir, "fullchain.cer", "n.example.com.key", time.Now().Add(48*time.Hour), "n.example.com")
	cfgPath := filepath.Join(t.TempDir(), "edge.json")
	stale := filepath.Join(home, ".acme.sh", "old.example.com_ecc", "fullchain.cer")
	_ = os.WriteFile(cfgPath, []byte(`{"cert_file":"`+stale+`","key_file":"x"}`), 0o600)
	listen, _ := findTestAddr()
	srv, err := NewServer(ServerConfig{Listen: listen, Domain: "n.example.com", DataDir: t.TempDir(), ConfigPath: cfgPath, AllowSelfSignedCertForTest: true})
	if err != nil {
		t.Fatal(err)
	}
	if !srv.certDiscovered {
		srv.Close()
		t.Fatal("test setup: certificate was not discovered")
	}
	srv.Close()
	m, _ := readConfigMap(cfgPath)
	if _, ok := m["cert_file"]; ok {
		t.Fatalf("discovered/stale cert path persisted: %v", m["cert_file"])
	}
	if m["domain"] != "n.example.com" {
		t.Fatalf("domain not persisted: %v", m)
	}

	_ = os.WriteFile(cfgPath, []byte(`{"domain":"n.example.com","cert_file":"`+stale+`","key_file":"k"}`), 0o600)
	if _, err := ConfigSet(cfgPath, "domain", "m.example.com"); err != nil {
		t.Fatal(err)
	}
	if m, _ := readConfigMap(cfgPath); m["cert_file"] != nil || m["key_file"] != nil {
		t.Fatalf("default-dir cert path kept after domain change: %v", m)
	}
	_ = os.WriteFile(cfgPath, []byte(`{"cert_file":"/srv/certs/custom.pem","key_file":"/srv/certs/custom.key"}`), 0o600)
	_, _ = ConfigSet(cfgPath, "domain", "m.example.com")
	if m, _ := readConfigMap(cfgPath); m["cert_file"] != "/srv/certs/custom.pem" {
		t.Fatal("explicitly configured cert path removed")
	}
}

// 线上实测：1.4.2 写入的证书路径在升级后应被清除（启动时按自动发现处理）；默认目录里按域名找不到时沿用配置的路径。
func TestLegacyPersistedCertPathMigrates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("LE_WORKING_DIR", "")
	t.Setenv("ACME_HOME", "")
	dir := filepath.Join(home, ".acme.sh", "n.example.com_ecc")
	cf, kf := writeTestCert(t, dir, "fullchain.cer", "n.example.com.key", time.Now().Add(48*time.Hour), "n.example.com")
	cfgPath := filepath.Join(t.TempDir(), "edge.json")
	_ = os.WriteFile(cfgPath, []byte(`{"cert_file":"`+cf+`","key_file":"`+kf+`"}`), 0o600)
	listen, _ := findTestAddr()
	srv, err := NewServer(ServerConfig{Listen: listen, Domain: "n.example.com", CertFile: cf, KeyFile: kf, DataDir: t.TempDir(), ConfigPath: cfgPath, AllowSelfSignedCertForTest: true})
	if err != nil {
		t.Fatal(err)
	}
	discovered := srv.certDiscovered
	srv.Close()
	if m, _ := readConfigMap(cfgPath); !discovered || m["cert_file"] != nil {
		t.Fatalf("legacy path not migrated: discovered=%v cert_file=%v", discovered, m["cert_file"])
	}

	// 配置的路径在默认目录里，但域名对不上：沿用配置的路径（不因迁移而无法启动）
	listen, _ = findTestAddr()
	srv, err = NewServer(ServerConfig{Listen: listen, Domain: "other.example.org", CertFile: cf, KeyFile: kf, DataDir: t.TempDir(), AllowSelfSignedCertForTest: true})
	if err != nil {
		t.Fatalf("fallback to configured path failed: %v", err)
	}
	if srv.certDiscovered || srv.certLoader == nil {
		t.Fatal("fallback must load the configured file, not be treated as discovered")
	}
	if f, _ := srv.certLoader.Files(); f != cf {
		t.Fatalf("fallback loaded %s, want %s", f, cf)
	}
	srv.Close()
}

// connect_ip=false：服务端不建 TUN、不改宿主；check 不再要求防火墙工具与 TUN。
func TestConnectIPDisabledServerAndCheck(t *testing.T) {
	off := false
	dir := t.TempDir()
	cf, kf := writeTestCert(t, filepath.Join(dir, "c"), "fullchain.pem", "privkey.pem", time.Now().Add(48*time.Hour), "n.example.com")
	listen, _ := findTestAddr()
	srv, err := NewServer(ServerConfig{Listen: listen, Domain: "n.example.com", CertFile: cf, KeyFile: kf, DataDir: dir, ConnectIP: &off})
	if err != nil {
		t.Fatalf("relay-only edge must start without TUN: %v", err)
	}
	if srv.hostStateDir != "" || !srv.quicServer.connectIPDisabled {
		t.Fatalf("host touched=%q disabled=%v", srv.hostStateDir, srv.quicServer.connectIPDisabled)
	}
	srv.Close()
	path := filepath.Join(dir, "edge.json")
	b, _ := json.Marshal(map[string]any{"domain": "n.example.com", "cert_file": cf, "key_file": kf, "admin_key": strings.Repeat("a", 32), "data_dir": dir, "listen": "127.0.0.1:0", "connect_ip": false})
	_ = os.WriteFile(path, b, 0o600)
	names := map[string]string{}
	for _, it := range CheckNode(path) {
		names[it.Name] = it.Level
	}
	if names["connect_ip"] != "OK" || names["tun"] != "" || names["firewall"] != "" {
		t.Fatalf("check: %v", names)
	}
	if _, err := ConfigSet(path, "connect_ip", "true"); err != nil {
		t.Fatal(err)
	}
	if v, _ := ConfigGet(path, "connect_ip"); v != "true" {
		t.Fatalf("connect_ip get = %q", v)
	}
}

// 多跳入口：缺 next_hop_addr 或 hop_credential 时启动被拒、check 报 FAIL；配置齐全时 check 通过且说明 CONNECT-IP 关闭。
func TestIngressRoleConfigChecks(t *testing.T) {
	listen, _ := findTestAddr()
	_, err := NewServer(ServerConfig{Listen: listen, Domain: "n.example.com", DataDir: t.TempDir(), Role: "ingress", HopCredential: "hop"})
	if err == nil || !strings.Contains(err.Error(), "next hop address required") {
		t.Fatalf("ingress without next_hop_addr started: %v", err)
	}
	level := func(content string) string {
		path := filepath.Join(t.TempDir(), "edge.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, it := range CheckNode(path) {
			if it.Name == "role" {
				got = it.Level
			}
		}
		return got
	}
	if got := level(`{"role":"ingress","domain":"n.example.com"}`); got != "FAIL" {
		t.Fatalf("missing next_hop_addr: role check = %q, want FAIL", got)
	}
	if got := level(`{"role":"ingress","domain":"n.example.com","next_hop_addr":"e.example.com:443"}`); got != "FAIL" {
		t.Fatalf("missing hop_credential: role check = %q, want FAIL", got)
	}
	if got := level(`{"role":"ingress","experimental_ingress":true,"domain":"n.example.com","next_hop_addr":"e.example.com:443","hop_credential":"h"}`); got != "OK" {
		t.Fatalf("complete ingress config with experimental switch: role check = %q, want OK", got)
	}
	// 生产默认不启用多跳入口：配置齐全但没有实验开关，check 必须报 FAIL，NewServer 必须拒绝启动。
	if got := level(`{"role":"ingress","domain":"n.example.com","next_hop_addr":"e.example.com:443","hop_credential":"h"}`); got != "FAIL" {
		t.Fatalf("ingress without experimental switch: role check = %q, want FAIL", got)
	}
	if _, err := NewServer(ServerConfig{Listen: listen, Domain: "n.example.com", DataDir: t.TempDir(), Role: "ingress", HopCredential: "hop", NextHopAddr: "e.example.com:443"}); err == nil || !strings.Contains(err.Error(), "disabled in production") {
		t.Fatalf("ingress without experimental switch must be refused, got: %v", err)
	}
}

// 回归：全新安装时数据目录尚未创建，check 必须照常做端口检查，且不得创建数据目录或 edge.lock。
func TestCheckNodeListenWithMissingDataDirDoesNotCreateIt(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "not-yet")
	path := filepath.Join(base, "edge.json")
	b, _ := json.Marshal(map[string]any{"data_dir": dataDir, "listen": "127.0.0.1:0"})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	var listen CheckItem
	for _, it := range CheckNode(path) {
		if it.Name == "listen" {
			listen = it
		}
	}
	if listen.Level != "OK" || !strings.Contains(listen.Detail, "free") {
		t.Fatalf("listen check = %+v, want a real port test", listen)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("CheckNode created the data dir (err=%v)", err)
	}
}

// 数据目录存在但还没有 edge.lock：不创建锁文件。
func TestEdgeInstanceRunningDoesNotCreateLockFile(t *testing.T) {
	dir := t.TempDir()
	running, err := edgeInstanceRunning(dir)
	if running || err != nil {
		t.Fatalf("running=%v err=%v", running, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "edge.lock")); !os.IsNotExist(err) {
		t.Fatalf("edge.lock created (err=%v)", err)
	}
}

// 锁被占用才视为运行中；锁释放后恢复；其他错误（此处 data_dir 是普通文件）如实返回并在 check 中为 WARN。
func TestEdgeInstanceRunningDetectsHeldLockAndOtherErrors(t *testing.T) {
	dir := t.TempDir()
	lock, err := acquireInstanceLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, lerr := acquireInstanceLock(dir); !errors.Is(lerr, errInstanceLockBusy) {
		t.Fatalf("second acquire = %v, want errInstanceLockBusy", lerr)
	}
	running, err := edgeInstanceRunning(dir)
	if !running || err != nil {
		t.Fatalf("held lock: running=%v err=%v", running, err)
	}
	_ = lock.release()
	if running, err = edgeInstanceRunning(dir); running || err != nil {
		t.Fatalf("released lock: running=%v err=%v", running, err)
	}

	notDir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if running, err = edgeInstanceRunning(notDir); running || err == nil {
		t.Fatalf("data_dir is a file: running=%v err=%v, want error", running, err)
	}
	path := filepath.Join(t.TempDir(), "edge.json")
	b, _ := json.Marshal(map[string]any{"data_dir": notDir, "listen": "127.0.0.1:0"})
	_ = os.WriteFile(path, b, 0o600)
	for _, it := range CheckNode(path) {
		if it.Name == "listen" && it.Level != "WARN" {
			t.Fatalf("listen with unreadable data dir = %+v, want WARN", it)
		}
	}
}

// C4 配置项：feed_url 只接受 https + 域名；feed_key 与管理密钥同样的字符集与长度；空串关闭。
func TestConfigSetFeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "edge.json")
	for _, bad := range []string{"http://mid.example.com/v1/edge/feed", "https://203.0.113.1/v1/edge/feed"} {
		if _, err := ConfigSet(path, "feed_url", bad); err == nil {
			t.Errorf("feed_url %s accepted", bad)
		}
	}
	if _, err := ConfigSet(path, "feed_key", "short"); err == nil {
		t.Error("short feed_key accepted")
	}
	if _, err := ConfigSet(path, "feed_url", "https://mid.example.com/v1/edge/feed"); err != nil {
		t.Fatal(err)
	}
	if _, err := ConfigSet(path, "feed_key", strings.Repeat("k", 40)); err != nil {
		t.Fatal(err)
	}
	if v, err := ConfigGet(path, "feed_url"); err != nil || v != "https://mid.example.com/v1/edge/feed" {
		t.Fatalf("feed_url = %q %v", v, err)
	}
	if _, err := ConfigGet(path, "feed_key"); err == nil {
		t.Fatal("feed_key must not be readable via config get")
	}
}

// connect_ip_r_sessions（ADR-0023）：命令行校验、读取默认值、check 报告、启动校验与赋值。
func TestConnectIPRSessionsConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "edge.json")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"data_dir":"` + dir + `","metering_key":"mk"}`)

	if v, err := ConfigGet(path, "connect_ip_r_sessions"); err != nil || v != "1" {
		t.Fatalf("unset get = %q %v, want default 1", v, err)
	}
	for _, bad := range []string{"0", "-1", "17", "abc", "", "2.5", "1e1", "0x4", "99999999999999999999"} {
		if _, err := ConfigSet(path, "connect_ip_r_sessions", bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if v, _ := ConfigGet(path, "connect_ip_r_sessions"); v != "1" {
		t.Fatalf("rejected values changed the config: %q", v)
	}
	for _, good := range []string{"1", "4", "16"} {
		got, err := ConfigSet(path, "connect_ip_r_sessions", good)
		if err != nil || got != good {
			t.Fatalf("set %q: %q %v", good, got, err)
		}
		if v, _ := ConfigGet(path, "connect_ip_r_sessions"); v != good {
			t.Fatalf("get after set %q = %q", good, v)
		}
	}
	// 写入的是数字，且保留其他键。
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m["connect_ip_r_sessions"] != float64(16) || m["metering_key"] != "mk" {
		t.Fatalf("config: %v", m)
	}

	// check：默认、显式、非法值（手写进文件）。
	status := func() (string, string) {
		for _, it := range CheckNode(path) {
			// 类型不符（2.5、"4"、true）在解码阶段就以 config 项报 FAIL 并提前返回。
			if it.Name == "connect_ip_r_sessions" || (it.Name == "config" && it.Level == "FAIL") {
				return it.Level, it.Detail
			}
		}
		return "", ""
	}
	if l, d := status(); l != "OK" || d != "16" {
		t.Fatalf("check explicit: %s %q", l, d)
	}
	for _, raw := range []string{"99", "-3", "2.5", `"4"`, "true"} {
		write(`{"data_dir":"` + dir + `","connect_ip_r_sessions":` + raw + `}`)
		if l, _ := status(); l != "FAIL" {
			t.Fatalf("check accepted %s: %s", raw, l)
		}
		// 文件里是非法值时 get 报错，不返回会误导运维的默认值。
		if v, err := ConfigGet(path, "connect_ip_r_sessions"); err == nil || v != "" || !strings.Contains(err.Error(), "invalid value") {
			t.Fatalf("get of invalid persisted %s = %q err=%v, want an error", raw, v, err)
		}
	}
	// 显式写 0 与启动时一致：视为未配置，check 与 get 都按默认值。
	write(`{"data_dir":"` + dir + `","connect_ip_r_sessions":0}`)
	if l, d := status(); l != "OK" || !strings.Contains(d, "default") {
		t.Fatalf("check explicit 0: %s %q", l, d)
	}
	if v, err := ConfigGet(path, "connect_ip_r_sessions"); err != nil || v != "1" {
		t.Fatalf("get explicit 0 = %q %v, want default 1", v, err)
	}
	write(`{"data_dir":"` + dir + `"}`)
	if l, d := status(); l != "OK" || !strings.Contains(d, "default") {
		t.Fatalf("check default: %s %q", l, d)
	}

	// 启动：越界值拒绝启动；合法值与缺省都落到 QUICServer。
	cf, kf := writeTestCert(t, filepath.Join(dir, "c"), "fullchain.pem", "privkey.pem", time.Now().Add(48*time.Hour), "n.example.com")
	off := false
	start := func(n int) (*Server, error) {
		listen, _ := findTestAddr()
		return NewServer(ServerConfig{Listen: listen, Domain: "n.example.com", CertFile: cf, KeyFile: kf, DataDir: t.TempDir(), ConnectIP: &off, ConnectIPRSessions: n})
	}
	for _, n := range []int{-1, 17} {
		if srv, err := start(n); err == nil {
			srv.Close()
			t.Fatalf("NewServer accepted connect_ip_r_sessions=%d", n)
		}
	}
	for _, c := range []struct{ cfg, want int }{{0, 1}, {1, 1}, {4, 4}, {16, 16}} {
		srv, err := start(c.cfg)
		if err != nil {
			t.Fatalf("NewServer(%d): %v", c.cfg, err)
		}
		if got := srv.quicServer.connectIPRSessions(); got != c.want {
			t.Errorf("config %d: effective sessions = %d, want %d", c.cfg, got, c.want)
		}
		srv.Close()
	}
}

// bw_total_mbps（ADR-0024）：命令行校验、读取默认值、check 报告。
func TestBWTotalMbpsConfigCLI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "edge.json")
	if err := os.WriteFile(path, []byte(`{"data_dir":"`+dir+`","metering_key":"mk"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := ConfigGet(path, "bw_total_mbps"); err != nil || v != "0" {
		t.Fatalf("未设置时应为 0（关闭）：%q %v", v, err)
	}
	for _, bad := range []string{"-1", "abc", "1.5", "1000001", ""} {
		if _, err := ConfigSet(path, "bw_total_mbps", bad); err == nil {
			t.Errorf("bw_total_mbps=%q 应被拒绝", bad)
		}
	}
	if v, _ := ConfigGet(path, "bw_total_mbps"); v != "0" {
		t.Fatalf("非法取值不应写入：%q", v)
	}
	for _, good := range []string{"20", "0", "1000000"} {
		if _, err := ConfigSet(path, "bw_total_mbps", good); err != nil {
			t.Fatalf("bw_total_mbps=%s: %v", good, err)
		}
		if v, _ := ConfigGet(path, "bw_total_mbps"); v != good {
			t.Fatalf("写入 %s 后读到 %q", good, v)
		}
	}
	// 文件里是非法值：读取报错，check 报 FAIL
	if err := os.WriteFile(path, []byte(`{"data_dir":"`+dir+`","bw_total_mbps":-3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ConfigGet(path, "bw_total_mbps"); err == nil {
		t.Fatal("文件里的非法值应报错")
	}
	var failed bool
	for _, it := range CheckNode(path) {
		if it.Name == "bw_total_mbps" && it.Level == "FAIL" {
			failed = true
		}
	}
	if !failed {
		t.Fatal("check 应对非法 bw_total_mbps 报 FAIL")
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
