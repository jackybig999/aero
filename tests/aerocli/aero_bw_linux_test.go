//go:build linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// 运维命令 `aero bw`（节点出口带宽，ADR-0024）的黑盒测试：沿用 aero_cc_linux_test.go 的假命令夹具，
// 再放一个假的 curl（不访问网络），检查测速换算、写配置、先检查再重启。
package aerocli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeCurl 读完标准输入（模拟上传），按 -w 的 "%{http_code} %{speed_upload} %{time_total}" 输出 $FAKE_CURL_CODE、$FAKE_CURL_SPEED、$FAKE_CURL_TIME；
// FAKE_CURL_SLEEP 模拟传输持续的秒数。
const fakeCurl = `#!/usr/bin/env bash
cat >/dev/null
sleep "${FAKE_CURL_SLEEP:-0}"
printf '%s %s %s' "${FAKE_CURL_CODE:-200}" "${FAKE_CURL_SPEED:-0}" "${FAKE_CURL_TIME:-1}"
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
	out, rc := h.run([]string{"AERO_BW_FORCE=1", "AERO_BW_SECS=4", "FAKE_CURL_SPEED=625000.000"}, "bw", "measure")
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
	out, rc := h.run([]string{"AERO_BW_FORCE=1", "AERO_BW_SECS=4", "FAKE_CURL_SPEED=0"}, "bw", "measure")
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
		out, rc := h.run([]string{"AERO_BW_FORCE=1", "AERO_BW_SECS=4", "FAKE_CURL_CODE=" + code, "FAKE_CURL_SPEED=625000"}, "bw", "measure")
		if rc == 0 || !strings.Contains(out, "测速失败") {
			t.Errorf("HTTP %s: rc=%d out=%q，应报告测速失败", code, rc, out)
		}
	}
	if got := strings.Join(h.calls(), "|"); strings.Contains(got, "set ") {
		t.Errorf("HTTP 错误不应写配置: %q", got)
	}
	if out, rc := h.run([]string{"AERO_BW_FORCE=1", "AERO_BW_SECS=4", "FAKE_CURL_CODE=000", "FAKE_CURL_SPEED=625000"}, "bw", "measure"); rc != 0 || !strings.Contains(out, "约 18 Mbit/s") {
		t.Errorf("超时中断的速率应可用: rc=%d out=%q", rc, out)
	}
}

// 速率极大时压到上限 1000000 Mbit/s。
func TestAeroBWMeasureCapsAtMax(t *testing.T) {
	h := newHarness(t)
	h.addFakeCurl()
	if out, rc := h.run([]string{"AERO_BW_FORCE=1", "AERO_BW_SECS=4", "FAKE_CURL_SPEED=999999999999999"}, "bw", "measure"); rc != 0 || !strings.Contains(out, "约 1000000 Mbit/s") {
		t.Errorf("rc=%d out=%q", rc, out)
	}
}

// 节点有流量时拒绝测速（不拖慢在线用户）；空闲时放行。网卡统计用临时目录里的 rx_bytes/tx_bytes 模拟，
// 后台协程持续累加来模拟流量。
func TestAeroBWMeasureRefusesWhenNodeBusy(t *testing.T) {
	h := newHarness(t)
	h.addFakeCurl()
	stat := t.TempDir()
	write := func(rx, tx int64) {
		_ = os.WriteFile(filepath.Join(stat, "rx_bytes"), []byte(strconv.FormatInt(rx, 10)+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(stat, "tx_bytes"), []byte(strconv.FormatInt(tx, 10)+"\n"), 0o644)
	}
	write(1000, 1000)

	// 空闲：计数不变 → 放行
	if out, rc := h.run([]string{"AERO_BW_SECS=4", "AERO_BW_STAT_DIR=" + stat, "FAKE_CURL_SPEED=625000"}, "bw", "measure"); rc != 0 || !strings.Contains(out, "约 18 Mbit/s") {
		t.Fatalf("空闲时应放行：rc=%d out=%q", rc, out)
	}

	// 忙：后台每 50ms 累加 100KB（≈2MB/s）→ 拒绝，不写配置
	h.run(nil, "bw", "off") // 清掉上一次写入，便于判断
	before := len(h.calls())
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var n int64
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				n += 100_000
				write(1000+n, 1000)
			}
		}
	}()
	out, rc := h.run([]string{"AERO_BW_SECS=4", "AERO_BW_STAT_DIR=" + stat, "FAKE_CURL_SPEED=625000"}, "bw", "measure")
	close(stop)
	<-done
	if rc == 0 || !strings.Contains(out, "节点现在有流量") {
		t.Fatalf("节点有流量时应拒绝测速：rc=%d out=%q", rc, out)
	}
	for _, c := range h.calls()[before:] {
		if strings.HasPrefix(c, "set bw_total_mbps") && !strings.HasSuffix(c, " 0") {
			t.Errorf("被拒绝后不应写入测速结果: %q", c)
		}
	}

	// AERO_BW_FORCE=1 跳过保护
	if out, rc := h.run([]string{"AERO_BW_FORCE=1", "AERO_BW_SECS=4", "AERO_BW_STAT_DIR=" + stat, "FAKE_CURL_SPEED=625000"}, "bw", "measure"); rc != 0 {
		t.Errorf("AERO_BW_FORCE=1 应跳过保护：rc=%d out=%q", rc, out)
	}
}

// 限速网络（先突发、后限速）：curl 的平均速率被突发抬高，必须用测速期间网卡发送字节的稳态速率。
// 这里 curl 平均速率报 10MB/s（突发抬高），网卡稳态 2.5MB/s = 20 Mbit/s → 应写入 18，而不是 72×4。
func TestAeroBWMeasureUsesSteadyNICRateWhenTransferRunsFullWindow(t *testing.T) {
	h := newHarness(t)
	h.addFakeCurl()
	stat := t.TempDir()
	write := func(tx int64) {
		_ = os.WriteFile(filepath.Join(stat, "rx_bytes"), []byte("1000\n"), 0o644)
		_ = os.WriteFile(filepath.Join(stat, "tx_bytes"), []byte(strconv.FormatInt(tx, 10)+"\n"), 0o644)
	}
	write(0)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { // 稳态 2.5MB/s：每 100ms 累加 250KB
		defer close(done)
		var n int64
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
				n += 250_000
				write(n)
			}
		}
	}()
	out, rc := h.run([]string{
		"AERO_BW_FORCE=1", "AERO_BW_SECS=4", "AERO_BW_STAT_DIR=" + stat,
		"FAKE_CURL_SPEED=10000000", "FAKE_CURL_TIME=4.0", "FAKE_CURL_SLEEP=4", "FAKE_CURL_CODE=100",
	}, "bw", "measure")
	close(stop)
	<-done
	// 窗口只有 2 秒，采样有 ±1 的抖动；关键是不能取 curl 被突发抬高的平均速率（那样会是 288 以上）
	if rc != 0 || !(strings.Contains(out, "约 17 Mbit/s") || strings.Contains(out, "约 18 Mbit/s") || strings.Contains(out, "约 19 Mbit/s")) {
		t.Fatalf("应按网卡稳态速率写入约 18：rc=%d out=%q", rc, out)
	}
}
