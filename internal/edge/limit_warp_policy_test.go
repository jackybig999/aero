// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestDialGuard_WarpPolicyConfigurableFailOpen(t *testing.T) {
	dg := NewDialGuard(64)
	defer dg.Close()
	dg.AllowLocal = true

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer targetLn.Close()

	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// 1. By default with dead WARP proxy and WarpAll=true, dial must fail closed
	dg.SetWarpProxy("127.0.0.1:59997", true)
	_, err = dg.DialTimeout("tcp", "chatgpt.com:443", 200*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "AERO_WARP_FAIL_CLOSED") {
		t.Fatalf("expected AERO_WARP_FAIL_CLOSED default, got: %v", err)
	}

	// 2. With FailOpen=true via policy, target falls back to direct dial smoothly
	dg.SetWarpProxyWithPolicy("127.0.0.1:59997", true, true)
	c, err := dg.DialTimeout("tcp", targetLn.Addr().String(), 500*time.Millisecond)
	if err != nil {
		t.Fatalf("expected direct dial fallback on fail-open, got error: %v", err)
	}
	_ = c.Close()

	// 3. 环境变量 AERO_WARP_MODE=fail-open 不再生效：仍然 fail-closed（防止运维环境变量让 AI 流量回落直连）。
	dg.SetWarpProxyWithPolicy("127.0.0.1:59997", true, false)
	t.Setenv("AERO_WARP_MODE", "fail-open")
	if _, err := dg.DialTimeout("tcp", targetLn.Addr().String(), 200*time.Millisecond); err == nil || !strings.Contains(err.Error(), "AERO_WARP_FAIL_CLOSED") {
		t.Fatalf("env AERO_WARP_MODE must not open the fail-open path, got: %v", err)
	}
}
