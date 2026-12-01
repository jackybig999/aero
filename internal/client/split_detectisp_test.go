// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
package client

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestDetectISPCancelAndTimeoutNoDataRace(t *testing.T) {
	orig := DefaultISPProbeTargets
	t.Cleanup(func() { DefaultISPProbeTargets = orig })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for c, err := ln.Accept(); err == nil; c, err = ln.Accept() {
			_ = c.Close()
		}
	}()

	targets := make([]ISPProbeTarget, 128)
	for i := range targets {
		targets[i] = ISPProbeTarget{Code: fmt.Sprintf("ISP%03d", i), Name: "probe", Addr: ln.Addr().String()}
	}
	DefaultISPProbeTargets = targets

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r1 := DetectISP(ctx, 20*time.Millisecond)
	_ = r1.BestISP

	for _, to := range []time.Duration{time.Millisecond, 300 * time.Microsecond} {
		r := DetectISP(context.Background(), to)
		// 超时返回后仍有大量探测协程在并发写入内部 map，修复前此处读 AllRTTs 必触发 DATA RACE
		for deadline := time.Now().Add(30 * time.Millisecond); time.Now().Before(deadline); {
			_ = r.BestISP
			_ = r.BestRTT
			for k, v := range r.AllRTTs {
				_, _ = k, v
			}
		}
	}
}
