// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/aero-protocol/aero/internal/edge"
)

// fakeHost 记录外部命令，并按开关模拟失败。
type fakeHost struct {
	calls                                    []string
	cfg                                      map[string]string
	active, failCheck, unstable, failCleanup bool
	restarted                                bool
}

func (f *fakeHost) run(_ []string, name string, args ...string) (string, error) {
	call := filepath.Base(name) + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call)
	fail := errors.New("exit status 1")
	switch {
	case strings.HasPrefix(call, "systemctl is-active"):
		if f.active && !(f.unstable && f.restarted) {
			return "active\n", nil
		}
		return "failed\n", fail
	case strings.HasPrefix(call, "systemctl restart"):
		f.restarted, f.active = true, true
	case strings.HasPrefix(call, "aero-edge check "):
		if f.failCheck {
			return "FAIL cert", fail
		}
	case strings.HasPrefix(call, "aero-edge config"):
		key := args[4]
		if args[3] == "get" {
			return f.cfg[key], nil
		}
		f.cfg[key] = args[5]
		if args[5] == "random" {
			f.cfg[key] = strings.Repeat("k", 40)
			return f.cfg[key], nil
		}
	case strings.HasPrefix(call, "aero-edge check-cert"):
		return "CERT_FOUND=yes", nil
	case strings.HasPrefix(call, "aero-edge admin show"):
		return "ADMIN_USERNAME=adm", nil
	case strings.HasPrefix(call, "aero-edge cleanup-host"):
		if f.failCleanup {
			return "boom", fail
		}
	case strings.HasPrefix(call, "nft "):
		return "", fail
	}
	return "", nil
}

func (f *fakeHost) called(prefix string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func testManager(t *testing.T) (*manager, *fakeHost, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	self := filepath.Join(t.TempDir(), "aero-edge-new")
	if err := os.WriteFile(self, []byte("NEW"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := &fakeHost{cfg: map[string]string{}}
	out := &bytes.Buffer{}
	return &manager{
		root: root, run: f.run, in: bufio.NewReader(strings.NewReader("")), out: out,
		attach: func(env []string, name string, args ...string) error {
			f.calls = append(f.calls, "attach "+strings.Join(env, " ")+" "+filepath.Base(name)+" "+strings.Join(args, " "))
			return nil
		},
		getenv: func(string) string { return "" },
		client: http.DefaultClient, self: self, port80: func() bool { return true },
		writeConfig: func(key, value string) error { f.cfg[key] = value; return nil },
	}, f, out
}

func put(t *testing.T, m *manager, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(m.path(p)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.path(p), []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, m *manager, p string) string {
	t.Helper()
	b, err := os.ReadFile(m.path(p))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func isLink(m *manager) bool {
	target, err := os.Readlink(m.path(aliasPath))
	return err == nil && target == "aero-edge"
}

func TestInstallFresh(t *testing.T) {
	m, f, out := testManager(t)
	if err := m.install(); err != nil {
		t.Fatal(err)
	}
	if read(t, m, binPath) != "NEW" || !isLink(m) || !strings.Contains(read(t, m, unitPath), "ExecStopPost=") {
		t.Fatal("binary, alias or unit missing")
	}
	if f.called("systemctl restart") || !strings.Contains(out.String(), "aero setup") {
		t.Fatalf("fresh install without terminal must not start: %v", f.calls)
	}
}

// 从 3.0.0 升级：aero 原来是运维脚本。
func legacyNode(t *testing.T) (*manager, *fakeHost) {
	m, f, _ := testManager(t)
	put(t, m, binPath, "OLD")
	put(t, m, aliasPath, "OLDSCRIPT")
	put(t, m, unitPath, "OLDUNIT")
	put(t, m, configPath, "{}")
	put(t, m, legacyLib+"/edge-uninstall.sh", "x")
	f.active = true
	return m, f
}

func TestInstallUpgrade(t *testing.T) {
	m, f := legacyNode(t)
	if err := m.install(); err != nil {
		t.Fatal(err)
	}
	if read(t, m, binPath) != "NEW" || !isLink(m) || !f.called("systemctl restart") {
		t.Fatal("upgrade did not replace and restart")
	}
	if m.exists(binPath+".prev") || m.exists(legacyLib) {
		t.Fatal("leftovers after upgrade")
	}
}

func TestInstallUpgradeRollsBack(t *testing.T) {
	for name, breakIt := range map[string]func(*fakeHost){
		"check fails": func(f *fakeHost) { f.failCheck = true },
		"unstable":    func(f *fakeHost) { f.unstable = true },
	} {
		m, f := legacyNode(t)
		breakIt(f)
		if err := m.install(); err == nil {
			t.Fatalf("%s: want error", name)
		}
		if read(t, m, binPath) != "OLD" || read(t, m, aliasPath) != "OLDSCRIPT" || read(t, m, unitPath) != "OLDUNIT" {
			t.Fatalf("%s: old files not restored", name)
		}
		if !m.exists(legacyLib) {
			t.Fatalf("%s: legacy uninstaller removed", name)
		}
	}
}

// 首装没签到证书后重跑一行安装：服务从没起来过，有终端就接着走向导，不能只报“已还原”。
func TestInstallAgainContinuesSetup(t *testing.T) {
	m, f, _ := testManager(t)
	put(t, m, binPath, "OLD")
	put(t, m, configPath, "{}")
	f.cfg["domain"] = "n1.example.com"
	f.failCheck = true
	if err := m.install(); err == nil || read(t, m, binPath) != "OLD" {
		t.Fatalf("automation: restore and report: %v", err)
	}
	m.tty = true
	if err := m.install(); err == nil || !strings.Contains(err.Error(), "检查未通过") || read(t, m, binPath) != "NEW" {
		t.Fatalf("interactive: must reach the wizard with the new binary: %v", err)
	}
}

func TestUpdate(t *testing.T) {
	m, f, _ := testManager(t)
	files := map[string][]byte{"edge_linux_" + runtime.GOARCH: []byte("BIN-3.2.0"), "edge-install.sh": []byte("#!/bin/sh\n")}
	bad := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := filepath.Base(r.URL.Path)
		if name == "SHA256SUMS" {
			for n, b := range files {
				sum := sha256.Sum256(b)
				if bad {
					sum[0]++
				}
				_, _ = w.Write([]byte(hex.EncodeToString(sum[:]) + "  " + n + "\n"))
			}
			return
		}
		_, _ = w.Write(files[name])
	}))
	defer srv.Close()
	m.releases = srv.URL
	m.run = func(env []string, name string, args ...string) (string, error) {
		if len(args) == 1 && args[0] == "-version" {
			return "aero-edge 3.2.0 (protocol=aero/3.0)", nil
		}
		return f.run(env, name, args...)
	}

	if err := m.update([]string{"3.2.0"}); err != nil {
		t.Fatal(err)
	}
	if !f.called("attach  edge_linux_" + runtime.GOARCH + " install") {
		t.Fatalf("new binary must install itself: %v", f.calls)
	}
	if err := m.update([]string{"3.0.0"}); err != nil {
		t.Fatal(err)
	}
	if last := f.calls[len(f.calls)-1]; !strings.HasPrefix(last, "attach AERO_VERSION=3.0.0 bash ") || !strings.HasSuffix(last, "edge-install.sh ") && !strings.HasSuffix(last, "edge-install.sh") {
		t.Fatalf("old releases use their own script: %v", f.calls)
	}
	bad, f.calls = true, nil
	if err := m.update([]string{"3.2.0"}); err == nil || f.called("attach") {
		t.Fatalf("checksum mismatch must stop before running: %v %v", err, f.calls)
	}
	if err := m.update([]string{"3.2.0; rm -rf /"}); err == nil {
		t.Fatal("bad version accepted")
	}
}

func TestUninstall(t *testing.T) {
	m, f := legacyNode(t)
	m.getenv = func(k string) string {
		if k == "AERO_YES" {
			return "1"
		}
		return ""
	}
	put(t, m, dataPath+"/host-state.json", "{}")
	f.failCleanup = true
	if err := m.uninstall(nil); err == nil || !m.exists(binPath) {
		t.Fatalf("must stop while host rules remain: %v", err)
	}
	f.failCleanup = false
	if err := m.uninstall(nil); err != nil {
		t.Fatal(err)
	}
	if m.exists(binPath) || m.exists(unitPath) || !m.exists(configPath) {
		t.Fatal("automation without --purge keeps data")
	}
	if err := m.uninstall([]string{"--purge"}); err != nil {
		t.Fatal(err)
	}
	if m.exists(configPath) || m.exists(dataPath) {
		t.Fatal("--purge must delete data")
	}
}

func TestSetupFromEnv(t *testing.T) {
	m, f, out := testManager(t)
	f.active = true
	m.getenv = func(k string) string {
		if k == "AERO_DOMAIN" {
			return "n1.example.com"
		}
		return ""
	}
	if err := m.setup(); err != nil {
		t.Fatal(err)
	}
	if f.cfg["domain"] != "n1.example.com" || len(f.cfg["admin_key"]) < 32 || f.cfg["listen"] != "443" {
		t.Fatalf("config: %v", f.cfg)
	}
	if !f.called("systemctl restart") || !strings.Contains(out.String(), "管理密钥") {
		t.Fatalf("calls: %v", f.calls)
	}
}

func TestManageCommandDispatch(t *testing.T) {
	m, f, _ := testManager(t)
	for _, args := range [][]string{{"-config", "x"}, {"config", "get", "domain"}, {"check"}} {
		if _, handled := manageCommand(m, args); handled {
			t.Fatalf("%v must be left to the program", args)
		}
	}
	if code, _ := manageCommand(m, []string{"warp", "maybe"}); code != 2 {
		t.Fatalf("usage error code %d", code)
	}
	if code, _ := manageCommand(m, []string{"warp", "on"}); code != 0 || f.cfg["warp"] != "all" {
		t.Fatalf("warp on: %d %v", code, f.cfg)
	}
	if !selfInstalling("3.1.0") || selfInstalling("3.0.9") || !selfInstalling("4.0.0") || edge.Version == "" {
		t.Fatal("version gate")
	}
}
