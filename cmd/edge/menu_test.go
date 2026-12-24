// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// 认不出的命令必须报错退出，不能按默认配置另起服务（3.1.0 的缺陷）。
func TestUnknownCommandDoesNotStartServer(t *testing.T) {
	if arg := os.Getenv("AERO_TEST_UNKNOWN_CMD"); arg != "" {
		os.Args = []string{"aero", arg}
		main()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestUnknownCommandDoesNotStartServer$")
	cmd.Env = append(os.Environ(), "AERO_TEST_UNKNOWN_CMD=uodate")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "未知命令: uodate") {
		t.Fatalf("err=%v out=%s", err, out)
	}
}

func TestSettingCommandsWriteConfigAndRestart(t *testing.T) {
	for _, c := range []struct {
		args       []string
		key, value string
	}{
		{[]string{"domain", "n.example.com"}, "domain", "n.example.com"},
		{[]string{"port", "8443"}, "listen", "8443"},
		{[]string{"tunnel", "off"}, "connect_ip", "false"},
		{[]string{"cc", "cubic"}, "congestion_control", "cubic"},
		{[]string{"bw", "100"}, "bw_total_mbps", "100"},
		{[]string{"bw", "off"}, "bw_total_mbps", "0"},
	} {
		m, f, _ := testManager(t)
		code, handled := manageCommand(m, c.args)
		if !handled || code != 0 || f.cfg[c.key] != c.value || !f.called("systemctl restart") {
			t.Errorf("%v: code=%d handled=%v cfg=%v", c.args, code, handled, f.cfg)
		}
	}
	m, f, _ := testManager(t)
	for _, bad := range [][]string{{"tunnel", "x"}, {"cc", "x"}, {"bw", "-1"}} {
		if code, _ := manageCommand(m, bad); code != 2 {
			t.Errorf("%v 应报用法错误，得到 %d", bad, code)
		}
	}
	if f.called("systemctl restart") {
		t.Error("用法错误不该重启服务")
	}
	if _, handled := manageCommand(m, []string{"bw", "measure", "-config", "x"}); handled {
		t.Error("带参数的 bw measure 应交给 bwCmd")
	}
}

func TestNewKeyRestoresOldKeyWhenRestartFails(t *testing.T) {
	old := strings.Repeat("o", 40)
	// 检查不通过（没有重启过），以及重启了但服务没稳定运行
	for name, broken := range map[string]func(*fakeHost){
		"检查失败": func(f *fakeHost) { f.failCheck = true },
		"起不稳":  func(f *fakeHost) { f.unstable = true },
	} {
		m, f, _ := testManager(t)
		f.cfg["admin_key"] = old
		broken(f)
		if err := m.newKey(); err == nil || f.cfg["admin_key"] != old {
			t.Errorf("%s: err=%v key=%q", name, err, f.cfg["admin_key"])
		}
		for _, c := range f.calls {
			if strings.Contains(c, old) {
				t.Errorf("%s: 旧密钥出现在命令行里", name)
			}
		}
	}
	m, f, out := testManager(t)
	f.failCheck = true
	if err := m.newKey(); err == nil || strings.Contains(err.Error(), "已放回") || !strings.Contains(out.String(), f.cfg["admin_key"]) {
		t.Errorf("原本没有密钥时应显示新密钥: err=%v out=%s", err, out)
	}
}

func TestMenuRunsChosenCommandAndExits(t *testing.T) {
	m, f, out := testManager(t)
	put(t, m, binPath, "x")
	m.tty = true
	// 看状态、回车返回、危险项回答否、无效项、退出
	m.in = bufio.NewReader(strings.NewReader("2\n\n4\nn\n99\n0\n"))
	if err := m.menu(); err != nil {
		t.Fatal(err)
	}
	var ran []string
	for _, c := range f.calls {
		if strings.HasPrefix(c, "attach ") {
			ran = append(ran, strings.TrimSpace(c[strings.LastIndex(c, "aero-edge-new")+len("aero-edge-new"):]))
		}
	}
	if !slices.Equal(ran, []string{"status"}) || !strings.Contains(out.String(), "18. 卸载") || !strings.Contains(out.String(), "无效选择: 99") {
		t.Fatalf("ran=%v out=%s", ran, out)
	}
}

func TestMenuWithoutTerminalPrintsHelp(t *testing.T) {
	m, f, out := testManager(t)
	if err := m.menu(); err != nil || !strings.Contains(out.String(), "aero setup") || len(f.calls) != 0 {
		t.Fatalf("err=%v calls=%v", err, f.calls)
	}
}

func TestDevNullIsNotATerminal(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if isTerminal(f) {
		t.Fatal("/dev/null 被当成终端：远程安装全新节点会停在域名提问上失败")
	}
}

// 菜单配色：卸载项红色，分类青色。
func TestColorMenu(t *testing.T) {
	out := colorMenu(menuText)
	for _, want := range []string{cRed + "  18. 卸载 AERO 节点" + cOff, cCyan + "【维护】" + cOff, cGreen + "   0. 退出" + cOff} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}
