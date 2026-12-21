// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// 出站回落策略（ADR-0033）：上游不可用时回落直连，不受环境变量影响。
package edge

import (
	"net"
	"testing"
	"time"
)

// 上游（代理）不可用时回落直连、网络不断（用户 2026-12-21 裁决，取代 fail-closed；ADR-0033 §4），并且状态可见。
func TestDialGuard_UpstreamDownFallsBackToDirect(t *testing.T) {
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

	// 接管模式 + 没人监听的代理端口：拨号必须成功（直连），而不是失败
	dg.lookupIP = staticPublicResolver
	dg.SetWarpProxy("127.0.0.1:59997", true)
	c, err := dg.DialTimeout("tcp", targetLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("上游不可用应回落直连，实际失败: %v", err)
	}
	_ = c.Close()
	if _, all, enabled, healthy := dg.GetWarpStatus(); !enabled || !all || healthy {
		t.Fatalf("应为“接管但降级”: all=%v enabled=%v healthy=%v", all, enabled, healthy)
	}

	// 环境变量不影响行为（以前有过 fail-open 开关，已移除；现在回落是固定行为，没有开关可被环境变量改写）
	t.Setenv("AERO_WARP_MODE", "fail-closed")
	c, err = dg.DialTimeout("tcp", targetLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("环境变量不应改变回落行为: %v", err)
	}
	_ = c.Close()
}
