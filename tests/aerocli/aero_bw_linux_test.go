//go:build linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// 运维命令 `aero bw`（节点出口带宽，ADR-0024）的黑盒测试：沿用 aero_cc_linux_test.go 的假命令夹具。
// 测速本身在服务端程序里（internal/edge/bwmeasure_test.go 覆盖），这里只检查脚本的调用顺序与错误处理。
package aerocli

import (
	"strings"
	"testing"
)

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

// 测速由服务端程序完成（aero-edge bw measure -write），脚本只调用它，成功后先检查再重启。
func TestAeroBWMeasureDelegatesToEdgeThenRestarts(t *testing.T) {
	h := newHarness(t)
	out, rc := h.run([]string{"FAKE_BW_MBPS=18"}, "bw", "measure")
	if rc != 0 || !strings.Contains(out, "实测上行约 18 Mbit/s") || !strings.Contains(out, "带宽共享已设为: 18 Mbit/s") {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
	calls := strings.Join(h.calls(), "|")
	iBW, iCheck, iRestart := strings.Index(calls, "bw measure -config"), strings.Index(calls, "check"), strings.Index(calls, "systemctl restart aero-edge")
	if iBW < 0 || !strings.Contains(calls, "-write") || iCheck < 0 || iRestart < 0 || !(iBW < iCheck && iCheck < iRestart) {
		t.Errorf("应按 aero-edge bw measure -write → 检查 → 重启 的顺序执行: %q", calls)
	}
	if strings.Contains(calls, "-force") {
		t.Errorf("默认不应带 -force: %q", calls)
	}
}

// 服务端拒绝或中止测速（节点有流量、测速中有人上线、测速站不可达）：不写配置、不重启，提示手动设置。
func TestAeroBWMeasureFailureLeavesConfigAlone(t *testing.T) {
	h := newHarness(t)
	for _, msg := range []string{"node has traffic", "other traffic appeared during the measurement", "measurement failed"} {
		out, rc := h.run([]string{"FAKE_BW_ERR=" + msg}, "bw", "measure")
		if rc == 0 || !strings.Contains(out, "配置未改动") || !strings.Contains(out, "aero bw <Mbit/s>") {
			t.Errorf("%q: rc=%d out=%q，应报告配置未改动并提示手动设置", msg, rc, out)
		}
	}
	if got := strings.Join(h.calls(), "|"); strings.Contains(got, "set ") || strings.Contains(got, "restart") {
		t.Errorf("测速失败不应改配置或重启: %q", got)
	}
}

// AERO_BW_FORCE=1 只把 -force 传给服务端（跳过开始前的空闲检查）。
func TestAeroBWForcePassesFlagToEdge(t *testing.T) {
	h := newHarness(t)
	if _, rc := h.run([]string{"AERO_BW_FORCE=1"}, "bw", "measure"); rc != 0 {
		t.Fatalf("rc=%d", rc)
	}
	if !strings.Contains(strings.Join(h.calls(), "|"), "bw measure -config") || !strings.Contains(strings.Join(h.calls(), "|"), "-force") {
		t.Errorf("应传 -force: %q", h.calls())
	}
}

func TestAeroHelpListsBW(t *testing.T) {
	h := newHarness(t)
	if out, _ := h.run(nil, "help"); !strings.Contains(out, "bw [status|measure|off|<Mbit/s>]") {
		t.Errorf("帮助里应列出 bw: %q", out)
	}
}
