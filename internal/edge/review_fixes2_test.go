// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 回归（E2 建议）：tx 计数回退（网卡重置）时，速率不能无符号下溢成天文数字。
func TestSysinfoTxCounterRegressionDoesNotUnderflow(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeNet := func(rx, tx uint64) {
		data := "h1\nh2\n  eth0: " + strconv.FormatUint(rx, 10) + " 1 0 0 0 0 0 0 " + strconv.FormatUint(tx, 10) + " 1 0 0 0 0 0 0\n"
		if err := os.WriteFile(filepath.Join(dir, "net", "dev"), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeNet(10<<20, 20<<20)
	_, prev := collectLinuxMetricsFrom(dir, dir, nil)
	time.Sleep(5 * time.Millisecond)
	writeNet(11<<20, 1<<20) // rx 增长、tx 回退
	m, _ := collectLinuxMetricsFrom(dir, dir, prev)
	if m.NetTxRateKBps > 1e9 || m.NetRxRateKBps > 1e9 {
		t.Fatalf("rate underflow: rx=%v tx=%v", m.NetRxRateKBps, m.NetTxRateKBps)
	}
}

// 回归（E2 建议）：请求 ctx 已取消时，失败的探测报告不进缓存。
func TestPurityProbeCancelledContextDoesNotCache(t *testing.T) {
	e := NewPurityEngine("127.0.0.1:59999")
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	dead.Close()
	e.SetTestEndpoints(dead.URL, dead.URL, dead.URL, dead.URL)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.Probe(ctx, true); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	e.mu.Lock()
	cached := e.cachedReport
	e.mu.Unlock()
	if cached != nil {
		t.Fatal("report produced under a cancelled context was cached")
	}
	if _, err := e.Probe(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	cached = e.cachedReport
	e.mu.Unlock()
	if cached == nil {
		t.Fatal("report from a live context must be cached")
	}
}

// 控制台脚本不拼 onclick（用户数据不进内联事件），用户页按钮用 data-* + 事件委托；401 只清掉实际发出请求用的 token（E3 建议）。
func TestConsoleJSNoInlineOnclickForUserRows(t *testing.T) {
	for name, js := range map[string]string{"console.js": string(consoleJS), "users.js": string(consoleUsersJS)} {
		if strings.Contains(js, "onclick=") || strings.Contains(js, `onclick="window.Aero`) {
			t.Fatalf("%s builds inline onclick handlers", name)
		}
	}
	users := string(consoleUsersJS)
	if !strings.Contains(users, `data-act="delete"`) || !strings.Contains(users, "addEventListener('click'") {
		t.Fatal("users.js drawer actions must use data-* attributes with a delegated listener")
	}
	if !strings.Contains(string(consoleJS), "sentToken === sessionToken") {
		t.Fatal("401 handling must only clear the token that was actually sent")
	}
}
