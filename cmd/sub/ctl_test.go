// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeMid struct {
	calls                         []string
	active, unstable, backupFails bool
	restarted                     bool
	onRestart                     func()
}

func (f *fakeMid) run(_ []string, name string, args ...string) (string, error) {
	call := filepath.Base(name) + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call)
	fail := errors.New("exit status 1")
	switch {
	case strings.HasPrefix(call, "systemctl is-active"):
		if f.active && !(f.unstable && f.restarted) {
			return "active\n", nil
		}
		return "failed\n", fail
	case strings.HasPrefix(call, "systemctl stop"):
		f.active = false
	case strings.HasPrefix(call, "systemctl start"):
		f.active = true
	case strings.HasPrefix(call, "systemctl restart"):
		f.restarted, f.active = true, true
		if f.onRestart != nil {
			f.onRestart()
		}
	case strings.HasPrefix(call, "runuser "):
		if f.backupFails {
			return "boom", fail
		}
		out := args[len(args)-3] // -out 目录
		dest := filepath.Join(out, "20260101T000000Z")
		if err := os.MkdirAll(dest, 0o700); err != nil {
			return "", err
		}
		data := args[len(args)-5]
		if b, err := os.ReadFile(filepath.Join(data, "aero_endpoints.json")); err == nil {
			if err := os.WriteFile(filepath.Join(dest, "aero_endpoints.json"), b, 0o600); err != nil {
				return "", err
			}
		}
		return dest + "\n", nil
	}
	return "", nil
}

func (f *fakeMid) called(prefix string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func testMidctl(t *testing.T) (*midctl, *fakeMid, *bytes.Buffer) {
	t.Helper()
	self := filepath.Join(t.TempDir(), "mid-new")
	if err := os.WriteFile(self, []byte("NEW"), 0o755); err != nil {
		t.Fatal(err)
	}
	f, out := &fakeMid{}, &bytes.Buffer{}
	return &midctl{
		root: t.TempDir(), run: f.run, out: out, in: bufio.NewReader(strings.NewReader("")), self: self,
		attach: func(env []string, name string, args ...string) error {
			f.calls = append(f.calls, "attach "+strings.Join(env, " ")+" "+filepath.Base(name)+" "+strings.Join(args, " "))
			return nil
		},
		chown:   func(string, string, string) error { return nil },
		getenv:  func(k string) string { return map[string]string{"AERO_YES": "1"}[k] },
		client:  http.DefaultClient,
		free:    func(int) bool { return true },
		healthy: func(string, int) error { return nil },
	}, f, out
}

func write(t *testing.T, m *midctl, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(m.path(p)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.path(p), []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func content(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestMidInstallFresh(t *testing.T) {
	m, f, _ := testMidctl(t)
	if err := m.install(nil); err != nil {
		t.Fatal(err)
	}
	if content(t, m.path(midBin)) != "NEW" || !strings.Contains(content(t, m.path(midEnv)), "MID_PORT=443") {
		t.Fatal("binary or mid.env missing")
	}
	if target, err := os.Readlink(m.path(midAlias)); err != nil || target != "aero-mid" {
		t.Fatalf("alias: %q %v", target, err)
	}
	if st, err := os.Stat(m.path(midEnv)); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mid.env mode: %v", err)
	}
	if !strings.Contains(content(t, m.path(midUnits+"/aero-mid.service")), "NoNewPrivileges=true") || f.called("systemctl restart") {
		t.Fatalf("unit wrong or service started: %v", f.calls)
	}
	if !f.called("systemctl enable --now aero-mid-backup.timer aero-mid-certsync.timer") {
		t.Fatalf("timers not started: %v", f.calls)
	}
}

// 首装在 setup 那步失败后重跑同一行命令：走升级分支，但要接着配置，不能静默当成功。
func TestMidReinstallContinuesSetup(t *testing.T) {
	m, f, _ := testMidctl(t)
	if err := m.install([]string{"--domain", "mid.example.com"}); err == nil {
		t.Fatal("setup without certificate must fail")
	}
	f.active = false
	cert, key := testPair(t, t.TempDir())
	if err := m.install([]string{"--domain", "mid.example.com", "--cert", cert, "--key", key}); err != nil {
		t.Fatal(err)
	}
	if m.env("MID_DOMAIN") != "mid.example.com" {
		t.Fatal("setup did not run")
	}
}

func TestMidInstallRefusesForeignUnit(t *testing.T) {
	m, _, _ := testMidctl(t)
	write(t, m, midUnits+"/aero-mid.service", "[Service]\nExecStart=/opt/aero/aero-mid\n")
	if err := m.install(nil); err == nil || m.exists(midBin) {
		t.Fatalf("foreign unit must block install: %v", err)
	}
}

func TestMidInstallRefusesLegacy(t *testing.T) {
	m, _, _ := testMidctl(t)
	write(t, m, legacyDir+"/aero.db", "x")
	if err := m.install(nil); err == nil || m.exists(midBin) {
		t.Fatalf("legacy data must block install: %v", err)
	}
}

// 3.0.0 的中台：aero-midctl 是脚本，服务在运行。
func legacyMid(t *testing.T) (*midctl, *fakeMid) {
	m, f, _ := testMidctl(t)
	write(t, m, midBin, "OLD")
	write(t, m, midAlias, "OLDSCRIPT")
	write(t, m, midEnv, "MID_DOMAIN=mid.example.com\nMID_PORT=443\nSSH_CRED_KEY=keepme\n")
	write(t, m, midUnits+"/aero-mid.service", "OLDUNIT")
	write(t, m, midData+"/pay.db", "db")
	write(t, m, midData+"/aero_endpoints.json", `{"v":"old"}`)
	f.active = true
	return m, f
}

func TestMidUpgrade(t *testing.T) {
	m, f := legacyMid(t)
	if err := m.install(nil); err != nil {
		t.Fatal(err)
	}
	if content(t, m.path(midBin)) != "NEW" || !f.called("runuser ") || !f.called("systemctl restart") {
		t.Fatalf("upgrade incomplete: %v", f.calls)
	}
	if m.exists(midBin+".prev") || m.exists(midBin+".next") {
		t.Fatal("leftovers")
	}
}

func TestMidUpgradeBackupFails(t *testing.T) {
	m, f := legacyMid(t)
	f.backupFails = true
	if err := m.install(nil); err == nil {
		t.Fatal("want error")
	}
	if content(t, m.path(midBin)) != "OLD" || !f.active || m.exists(midBin+".next") {
		t.Fatalf("old version must stay and run: %v", f.calls)
	}
}

func TestMidUpgradeRollsBack(t *testing.T) {
	m, f := legacyMid(t)
	f.unstable = true
	f.onRestart = func() { // 新版本启动时改写节点清单；还原后的旧版本启动不改
		if content(t, m.path(midBin)) == "NEW" {
			write(t, m, midData+"/aero_endpoints.json", `{"v":"new"}`)
		}
	}
	if err := m.install(nil); err == nil {
		t.Fatal("want error")
	}
	for path, want := range map[string]string{
		midBin: "OLD", midAlias: "OLDSCRIPT", midUnits + "/aero-mid.service": "OLDUNIT", midData + "/aero_endpoints.json": `{"v":"old"}`,
	} {
		if got := content(t, m.path(path)); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
}

func testPair(t *testing.T, dir string) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mid.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	for path, block := range map[string]*pem.Block{cert: {Type: "CERTIFICATE", Bytes: der}, key: {Type: "EC PRIVATE KEY", Bytes: kb}} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cert, key
}

func TestMidSetup(t *testing.T) {
	m, f, out := testMidctl(t)
	if err := m.install(nil); err != nil {
		t.Fatal(err)
	}
	cert, key := testPair(t, t.TempDir())
	f.active = false
	m.free = func(p int) bool { return p != 443 }
	if err := m.setup([]string{"--domain", "mid.example.com", "--cert", cert, "--key", key}); err != nil {
		t.Fatal(err)
	}
	if m.env("MID_PORT") != "8443" || !strings.Contains(m.env("MID_ARGS"), "-feed-url https://mid.example.com:8443/v1/edge/feed") || m.env("MID_CERT_SRC") != cert {
		t.Fatalf("env: port=%s args=%s", m.env("MID_PORT"), m.env("MID_ARGS"))
	}
	if !strings.Contains(out.String(), "节点账户下发地址") || content(t, m.path(midTLS+"/fullchain.pem")) != content(t, cert) {
		t.Fatal("certificate not installed")
	}
	m.free = func(int) bool { return true }
	if err := m.setup([]string{"--port", "443"}); err != nil { // 域名与证书来源沿用上次
		t.Fatal(err)
	}
	if strings.Contains(m.env("MID_ARGS"), ":443/") || m.env("MID_PORT") != "443" || m.env("MID_CERT_SRC") != cert {
		t.Fatalf("env: %s", m.env("MID_ARGS"))
	}
	for _, bad := range [][]string{{"--domain", "bad domain"}, {"--domain", "other.example.com"}, {"--cert", cert}} {
		if err := m.setup(bad); err == nil {
			t.Errorf("setup %v must fail", bad)
		}
	}
	m.healthy = func(string, int) error { return errors.New("tls") }
	if err := m.setup(nil); err == nil {
		t.Fatal("failed self check must be reported")
	}
}

func makeDB(t *testing.T, path, v string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec("CREATE TABLE t(v TEXT); INSERT INTO t VALUES (?)", v); err != nil {
		t.Fatal(err)
	}
}

func TestMidRestore(t *testing.T) {
	m, f, out := testMidctl(t)
	for _, d := range []string{midData, midBackup + "/20260101T000000Z", midBackup + "/20260102T000000Z"} {
		if err := os.MkdirAll(m.path(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	good := m.path(midBackup + "/20260101T000000Z")
	makeDB(t, good+"/pay.db", "backup")
	for name, v := range map[string]string{"vps.json": `{"v":"backup"}`, "aero_endpoints.json": `{"v":"backup"}`} {
		if err := os.WriteFile(filepath.Join(good, name), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(t, m, midData+"/pay.db", "current")
	write(t, m, midData+"/vps.json", `{"v":"current"}`)
	write(t, m, midBackup+"/20260102T000000Z/pay.db", "garbage garbage garbage")

	if err := m.restore([]string{"20260102T000000Z"}); err == nil || content(t, m.path(midData+"/pay.db")) != "current" {
		t.Fatalf("corrupt backup must be refused: %v", err)
	}
	f.active = true
	if err := m.restore([]string{"20260101T000000Z"}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(content(t, m.path(midData+"/pay.db")), "SQLite format 3") || !f.active {
		t.Fatal("database not restored or service not restarted")
	}
	if content(t, m.path(midData+"/vps.json")) != `{"v":"current"}` || content(t, m.path(midData+"/aero_endpoints.json")) != `{"v":"backup"}` {
		t.Fatal("node lists: keep current, fill only missing")
	}
	kept, err := filepath.Glob(m.path(midData) + "/pre-restore-*/pay.db")
	if err != nil || len(kept) != 1 || content(t, kept[0]) != "current" {
		t.Fatalf("old data must be kept: %v %v", kept, err)
	}
	if !strings.Contains(out.String(), "逐台重新安装") {
		t.Fatal("missing node reinstall hint")
	}
}

func TestMidKeys(t *testing.T) {
	m, _, _ := testMidctl(t)
	for _, n := range []string{"cred.key", "pay.key", "token-signing.key", "pay.db"} {
		write(t, m, midData+"/"+n, n)
	}
	dst := filepath.Join(t.TempDir(), "keys.tgz")
	if err := m.keys([]string{dst}); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(dst); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v", err)
	}
	file, err := os.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	gz, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
	if strings.Join(names, " ") != "cred.key pay.key token-signing.key" {
		t.Fatalf("names: %v", names)
	}
	if err := m.keys([]string{dst}); err == nil {
		t.Fatal("must not overwrite")
	}
}

func TestMidCommandDispatch(t *testing.T) {
	m, _, _ := testMidctl(t)
	for _, args := range [][]string{{"-host", "x"}, {"verify", "a.db"}, {"backup", "-data", "d", "-out", "o"}} {
		if _, handled := ctlCommand(m, args); handled {
			t.Fatalf("%v must be left to the program", args)
		}
	}
	if code, handled := ctlCommand(m, []string{"backups"}); !handled || code != 0 {
		t.Fatalf("backups: %d %v", code, handled)
	}
	if !midSelfInstalling("3.1.0") || midSelfInstalling("3.0.0") {
		t.Fatal("version gate")
	}
}
