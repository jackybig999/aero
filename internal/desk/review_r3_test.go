// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// 第三轮复审（D1/D2 建议项）的回归测试。

// D1：旧 Safari 实例退出时，不能把同一环境重新启动后登记的新实例删掉。
func TestWatchSafariExitOnlyRemovesItself(t *testing.T) {
	const id int64 = 987654
	oldInst := &SafariInstance{ProfileID: id, ExitChan: make(chan struct{})}
	newInst := &SafariInstance{ProfileID: id, ExitChan: make(chan struct{})}
	activeSafariMu.Lock()
	activeSafari[id] = newInst
	activeSafariMu.Unlock()
	t.Cleanup(func() {
		activeSafariMu.Lock()
		delete(activeSafari, id)
		activeSafariMu.Unlock()
	})

	exit := make(chan struct{})
	close(exit)
	watchSafariExit(id, oldInst, exit)

	select {
	case <-oldInst.ExitChan:
	case <-time.After(time.Second):
		t.Fatal("旧实例的 ExitChan 应已关闭")
	}
	activeSafariMu.RLock()
	got := activeSafari[id]
	activeSafariMu.RUnlock()
	if got != newInst {
		t.Fatal("旧实例退出后把新实例的登记删掉了")
	}

	// 自己的登记仍要删掉
	exit2 := make(chan struct{})
	close(exit2)
	watchSafariExit(id, newInst, exit2)
	activeSafariMu.RLock()
	_, still := activeSafari[id]
	activeSafariMu.RUnlock()
	if still {
		t.Fatal("实例退出后应注销自己的登记")
	}
}

// D1：WebRTC 防泄漏始终开启，不再有只存不生效的 webrtc_block 开关；存量配置里的 webrtc_block:false 也关不掉它。
func TestWebRTCProtectionAlwaysOn(t *testing.T) {
	var fp FingerprintConfig
	if err := json.Unmarshal([]byte(`{"webrtc_block":false,"user_agent":"x"}`), &fp); err != nil {
		t.Fatalf("存量配置应仍能读取: %v", err)
	}
	prefs := GenerateFirefoxPrefs(nil, &fp)
	if !strings.Contains(prefs, `user_pref("media.peerconnection.enabled", false);`) {
		t.Error("Firefox 应始终禁用 WebRTC")
	}
	if runtime.GOOS == "windows" {
		return // 下面用 shell 脚本假浏览器
	}
	argsFile := filepath.Join(t.TempDir(), "args.txt")
	bin := writeFakeBin(t, t.TempDir(), `echo "$@" > `+argsFile+"\nsleep 0.2")
	inst, err := LaunchChrome(bin, t.TempDir(), 7104, nil, nil, "about:blank", nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-inst.ExitChan:
	case <-time.After(5 * time.Second):
		t.Fatal("假 Chrome 没有退出")
	}
	b, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "--force-webrtc-ip-handling-policy=disable_non_proxied_udp") {
		t.Errorf("Chrome 应始终带 WebRTC 防泄漏参数: %s", b)
	}
}
