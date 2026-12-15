//go:build linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// 运维命令 `aero bw`（节点出口带宽，ADR-0024）的黑盒测试：沿用 aero_cc_linux_test.go 的假命令夹具，
// 再放一个假的 curl（不访问网络），检查测速换算、写配置、先检查再重启。
package aerocli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeCurl 读完标准输入（模拟上传），按 -w 的 "%{http_code} %{speed_upload}" 输出 $FAKE_CURL_CODE 与 $FAKE_CURL_SPEED。
const fakeCurl = `#!/usr/bin/env bash
cat >/dev/null
printf '%s %s' "${FAKE_CURL_CODE:-200}" "${FAKE_CURL_SPEED:-0}"
`

func (h *harness) addFakeCurl() {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.dir, "bin", "curl"), []byte(fakeCurl), 0o755); err != nil {
		h.t.Fatal(err)
	}
}

func TestAeroBWStatusShowsOffByDefault(t *testing.T) {
	h := newHarness(t)
	out, rc := h.run(nil, "bw")
	if rc != 0 || !strings.Contains(out, "带宽共享: 关闭") {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
	if got := strings.Join(h.calls(), "|"); strings.Contains(got, "set ") || strings.Contains(got, "restart") {
		t.Errorf("查看状态不应修改配置或重启: %q", got)
	}
}

func TestAeroBWSetChecksThenRestarts(t *testing.T) {
	h := newHarness(t)
	if out, rc := h.run(nil, "bw", "20"); rc != 0 || !strings.Contains(out, "带宽共享已设为: 20 Mbit/s") {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
	calls := strings.Join(h.calls(), "|")
	iSet, iCheck, iRestart := strings.Index(calls, "set bw_total_mbps 20"), strings.Index(calls, "check"), strings.Index(calls, "systemctl restart aero-edge")
	if iSet < 0 || iCheck < 0 || iRestart < 0 || !(iSet < iCheck && iCheck < iRestart) {
		t.Errorf("应按 写配置 → 检查 → 重启 的顺序执行: %q", calls)
	}
	if out, _ := h.run(nil, "bw"); !strings.Contains(out, "节点出口 20 Mbit/s") {
		t.Errorf("设置后状态应显示 20 Mbit/s: %q", out)
	}
	if out, rc := h.run(nil, "bw", "off"); rc != 0 || !strings.Contains(out, "0 为关闭") {
		t.Errorf("关闭: rc=%d out=%q", rc, out)
	}
	if !strings.Contains(strings.Join(h.calls(), "|"), "set bw_total_mbps 0") {
		t.Errorf("off 应写入 0: %q", h.calls())
	}
}

func TestAeroBWRejectsInvalidValue(t *testing.T) {
	h := newHarness(t)
	for _, bad := range []string{"abc", "0", "-5", "1000001", "99999999999", "1.5"} {
		out, rc := h.run(nil, "bw", bad)
		if rc == 0 || !(strings.Contains(out, "用法: aero bw") || strings.Contains(out, "必须在 1..1000000")) {
			t.Errorf("%q: rc=%d out=%q，应拒绝", bad, rc, out)
		}
	}
	if got := strings.Join(h.calls(), "|"); strings.Contains(got, "set ") || strings.Contains(got, "restart") {
		t.Errorf("非法取值不应改配置或重启: %q", got)
	}
}

// 测速：4 条并发，每条 625000 B/s，合计 2500000 B/s = 20 Mbit/s，取 90% 写入 18。
func TestAeroBWMeasureWritesNinetyPercent(t *testing.T) {
	h := newHarness(t)
	h.addFakeCurl()
	out, rc := h.run([]string{"FAKE_CURL_SPEED=625000.000"}, "bw", "measure")
	if rc != 0 || !strings.Contains(out, "实测上行约 18 Mbit/s") {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
	if !strings.Contains(strings.Join(h.calls(), "|"), "set bw_total_mbps 18") {
		t.Errorf("应写入 18: %q", h.calls())
	}
}

// 测速失败（速率为 0 或没有 curl 输出）：不写配置、不重启。
func TestAeroBWMeasureFailureLeavesConfigAlone(t *testing.T) {
	h := newHarness(t)
	h.addFakeCurl()
	out, rc := h.run([]string{"FAKE_CURL_SPEED=0"}, "bw", "measure")
	if rc == 0 || !strings.Contains(out, "测速失败") {
		t.Fatalf("rc=%d out=%q，应报告测速失败", rc, out)
	}
	if got := strings.Join(h.calls(), "|"); strings.Contains(got, "set ") || strings.Contains(got, "restart") {
		t.Errorf("测速失败不应改配置或重启: %q", got)
	}
}

func TestAeroHelpListsBW(t *testing.T) {
	h := newHarness(t)
	if out, _ := h.run(nil, "help"); !strings.Contains(out, "bw [status|measure|off|<Mbit/s>]") {
		t.Errorf("帮助里应列出 bw: %q", out)
	}
}

// 测速站返回 4xx/5xx/3xx 时结果没有意义：不写配置；超时中断（000）的已传部分速率仍可用。
func TestAeroBWMeasureRejectsHTTPErrorsAcceptsTimeout(t *testing.T) {
	h := newHarness(t)
	h.addFakeCurl()
	for _, code := range []string{"404", "500", "302"} {
		out, rc := h.run([]string{"FAKE_CURL_CODE=" + code, "FAKE_CURL_SPEED=625000"}, "bw", "measure")
		if rc == 0 || !strings.Contains(out, "测速失败") {
			t.Errorf("HTTP %s: rc=%d out=%q，应报告测速失败", code, rc, out)
		}
	}
	if got := strings.Join(h.calls(), "|"); strings.Contains(got, "set ") {
		t.Errorf("HTTP 错误不应写配置: %q", got)
	}
	if out, rc := h.run([]string{"FAKE_CURL_CODE=000", "FAKE_CURL_SPEED=625000"}, "bw", "measure"); rc != 0 || !strings.Contains(out, "约 18 Mbit/s") {
		t.Errorf("超时中断的速率应可用: rc=%d out=%q", rc, out)
	}
}

// 速率极大时压到上限 1000000 Mbit/s。
func TestAeroBWMeasureCapsAtMax(t *testing.T) {
	h := newHarness(t)
	h.addFakeCurl()
	if out, rc := h.run([]string{"FAKE_CURL_SPEED=999999999999999"}, "bw", "measure"); rc != 0 || !strings.Contains(out, "约 1000000 Mbit/s") {
		t.Errorf("rc=%d out=%q", rc, out)
	}
}
