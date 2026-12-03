//go:build linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// 运维命令 `aero admin`（deploy/aero，ADR-0021 控制台管理员账号）的黑盒测试，沿用 aero_cc_linux_test.go 的假命令。
package aerocli

import (
	"strings"
	"testing"
)

func TestAeroAdminInitShowsCredentialsOnceAndRefusesSecondInit(t *testing.T) {
	h := newHarness(t)
	if out, rc := h.run(nil, "admin", "show"); rc == 0 {
		t.Fatalf("未创建账号时 show 应失败: out=%q", out)
	}
	out, rc := h.run(nil, "admin", "init")
	if rc != 0 || !strings.Contains(out, "用户名: abcd1234") || !strings.Contains(out, "密码:   pw-from-init") || !strings.Contains(out, "只显示这一次") {
		t.Fatalf("init: rc=%d out=%q", rc, out)
	}
	if out, rc := h.run(nil, "admin", "init"); rc == 0 || strings.Contains(out, "pw-from-init") {
		t.Errorf("第二次 init 必须失败且不得再输出密码: rc=%d out=%q", rc, out)
	}
	out, rc = h.run(nil, "admin", "show")
	if rc != 0 || !strings.Contains(out, "abcd1234") || strings.Contains(out, "pw-") {
		t.Errorf("show 只应显示用户名: rc=%d out=%q", rc, out)
	}
}

func TestAeroAdminPasswdAndUnknownSubcommand(t *testing.T) {
	h := newHarness(t)
	if _, rc := h.run(nil, "admin", "passwd"); rc == 0 {
		t.Error("账号不存在时 passwd 应失败")
	}
	h.run(nil, "admin", "init")
	out, rc := h.run(nil, "admin", "passwd")
	if rc != 0 || !strings.Contains(out, "密码:   pw-random") || !strings.Contains(out, "旧登录会话全部失效") {
		t.Errorf("passwd: rc=%d out=%q", rc, out)
	}
	if out, rc := h.run(nil, "admin", "delete"); rc == 0 || !strings.Contains(out, "用法: aero admin") {
		t.Errorf("未知子命令应报用法: rc=%d out=%q", rc, out)
	}
}

// passwd --stdin 成功时节点不输出新密码；aero 仍必须以 0 退出（修前 set -e 下因最后一条 [[ ]] && echo 返回 1）。
func TestAeroAdminPasswdStdinSuccessExitsZero(t *testing.T) {
	h := newHarness(t)
	h.run(nil, "admin", "init")
	out, rc := h.run(nil, "admin", "passwd", "--stdin")
	if rc != 0 || !strings.Contains(out, "已重置") || strings.Contains(out, "pw-") {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
}

func TestAeroInfoShowsAdminUsernameButNeverPassword(t *testing.T) {
	h := newHarness(t)
	out, _ := h.run(nil, "info")
	if !strings.Contains(out, "尚未创建管理员账号") {
		t.Errorf("未创建账号时 info 应提示: %q", out)
	}
	h.run(nil, "admin", "init")
	out, rc := h.run(nil, "info")
	if rc != 0 || !strings.Contains(out, "用户名 abcd1234") || strings.Contains(out, "pw-") {
		t.Errorf("info: rc=%d out=%q", rc, out)
	}
}

func TestAeroHelpListsAdmin(t *testing.T) {
	h := newHarness(t)
	out, rc := h.run(nil, "help")
	if rc != 0 || !strings.Contains(out, "admin [init|passwd|show]") {
		t.Errorf("帮助里应列出 admin: rc=%d out=%q", rc, out)
	}
}
