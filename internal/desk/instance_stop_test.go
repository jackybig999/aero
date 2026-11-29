// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// 浏览器关闭要等它落盘会话，期间状态轮询（IsRunning / IsProfileRunning）不能被卡住；等够时间后才强杀。
func TestChromeStopDoesNotBlockStatusPolling(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("用 sh 模拟一个忽略 SIGTERM 的进程")
	}
	old := chromeStopWait
	chromeStopWait = 800 * time.Millisecond
	t.Cleanup(func() { chromeStopWait = old })

	cmd := exec.Command("sh", "-c", `trap "" TERM; while :; do sleep 0.1; done`)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(waited) }() // 回收子进程，否则退出后仍是僵尸，Signal(0) 还会成功
	inst := &ChromeInstance{ProfileID: 91, PID: cmd.Process.Pid, Cmd: cmd, UserDataDir: t.TempDir(), ExitChan: make(chan struct{})}

	time.Sleep(300 * time.Millisecond) // 等 sh 装好 trap，否则 SIGTERM 先到会直接杀掉它
	done := make(chan struct{})
	t0 := time.Now()
	go func() { _ = inst.Stop(); close(done) }()
	time.Sleep(150 * time.Millisecond)

	polled := make(chan bool, 1)
	go func() { polled <- inst.IsRunning() }()
	select {
	case running := <-polled:
		if !running {
			t.Error("停止等待期间进程还在，IsRunning 应为 true")
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("Stop 等待期间 IsRunning 被卡住（Stop 不应持锁等待）")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("等待期满后应强杀并返回")
	}
	if el := time.Since(t0); el < 700*time.Millisecond {
		t.Errorf("忽略终止信号的进程应等满 %v 才强杀，实际 %v", chromeStopWait, el)
	}
	select {
	case <-waited:
	case <-time.After(3 * time.Second):
		t.Fatal("进程应已被结束")
	}
}

func TestFirefoxPrefsKeepSessionAndNoExtraStartPage(t *testing.T) {
	p := GenerateFirefoxPrefs(nil, nil, 2828)
	for _, want := range []string{
		`"browser.startup.page", 3`,                 // 恢复上次会话
		`"browser.sessionstore.interval", 3000`,     // 缩短落盘间隔，被强杀也少丢
		`"browser.startup.homepage", "about:blank"`, // 没有会话也没有启动页时只开一个空白页
		`"privacy.clearOnShutdown.history", false`,
		`"privacy.sanitize.sanitizeOnShutdown", false`,
		`"places.history.enabled", true`,
	} {
		if !strings.Contains(p, want) {
			t.Errorf("Firefox 偏好缺少 %s", want)
		}
	}
}

// 浏览器还登记着（运行中或正在关闭保存会话）时拒绝启动同一环境，也不去动数据库。
func TestStartProfileRefusedWhileInstanceRegistered(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("用 sleep 模拟运行中的浏览器")
	}
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	inst := &ChromeInstance{ProfileID: 92, PID: cmd.Process.Pid, Cmd: cmd, ExitChan: make(chan struct{})}
	activeInstancesMu.Lock()
	activeInstances[92] = inst
	activeInstancesMu.Unlock()
	t.Cleanup(func() {
		activeInstancesMu.Lock()
		delete(activeInstances, 92)
		activeInstancesMu.Unlock()
	})
	s := &AppService{} // DB 为 nil：若没有提前拒绝，后面访问数据库会 panic
	if err := s.StartProfile(92); err != errStartRunning {
		t.Fatalf("err = %v，期望 errStartRunning", err)
	}
}
