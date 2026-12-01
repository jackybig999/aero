// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
package client

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestDetectISPCancelAndTimeoutNoDataRace(t *testing.T) {
	origTargets, origDial := DefaultISPProbeTargets, ispProbeDialFn
	t.Cleanup(func() { DefaultISPProbeTargets, ispProbeDialFn = origTargets, origDial })

	DefaultISPProbeTargets = []ISPProbeTarget{
		{Code: "CT", Name: "ct", Addr: "198.51.100.1:443"},
		{Code: "CU", Name: "cu", Addr: "198.51.100.2:443"},
	}

	entered := make(chan struct{}, len(DefaultISPProbeTargets)*2)
	release := make(chan struct{})
	ispProbeDialFn = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		entered <- struct{}{}
		<-release
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	// 1. 先验证已取消 ctx 路径：探测在 DetectISP 超时返回后才放行成功
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r1 := DetectISP(ctx, 20*time.Millisecond)
	_ = r1.BestISP

	// 2. 确定性复现：20ms 超时返回后放行所有 4 个探测协程，修复前遍历/断言必报 DATA RACE 或结果被篡改。
	r := DetectISP(context.Background(), 20*time.Millisecond)
	for i := 0; i < len(DefaultISPProbeTargets)*2; i++ {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("探测协程没有进入拨号：DetectISP 在 ctx 已超时时跳过了拨号？")
		}
	}
	close(release)
	for deadline := time.Now().Add(30 * time.Millisecond); time.Now().Before(deadline); {
		_ = r.BestISP
		_ = r.BestRTT
		for k, v := range r.AllRTTs {
			_, _ = k, v
		}
		if len(r.AllRTTs) != 0 || r.BestISP != "DEFAULT" {
			t.Fatalf("returned result mutated after DetectISP returned: best=%s rtts=%v", r.BestISP, r.AllRTTs)
		}
	}
}
