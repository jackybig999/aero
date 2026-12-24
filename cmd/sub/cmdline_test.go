// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// 认不出的命令必须报错退出，不能按默认配置另起服务；/dev/null 不是终端。
func TestUnknownCommandDoesNotStartServer(t *testing.T) {
	if arg := os.Getenv("AERO_TEST_UNKNOWN_CMD"); arg != "" {
		os.Args = []string{"aero-mid", arg}
		main()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestUnknownCommandDoesNotStartServer$")
	cmd.Env = append(os.Environ(), "AERO_TEST_UNKNOWN_CMD=stauts")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "未知命令: stauts") {
		t.Fatalf("err=%v out=%s", err, out)
	}
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if isTerminal(f) {
		t.Fatal("/dev/null 被当成终端")
	}
}

// 首装时配置这步失败（缺证书、缺 socat）后重跑同一行命令，必须接着问域名。
func TestInstallAsksAgainAfterFailedSetup(t *testing.T) {
	m, _, out := testMidctl(t)
	m.tty = true
	for i := 1; i <= 2; i++ {
		m.in = bufio.NewReader(strings.NewReader("mid.example.com\n\n"))
		if err := m.install(nil); err == nil {
			t.Fatalf("第 %d 次：没有证书应当失败", i)
		}
		if n := strings.Count(out.String(), "中台域名（"); n != i {
			t.Fatalf("第 %d 次安装后应问过 %d 次域名，实际 %d：%s", i, i, n, out)
		}
	}
}
