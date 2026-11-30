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
	orig := DefaultISPProbeTargets
	t.Cleanup(func() { DefaultISPProbeTargets = orig })

	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln1.Close()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()

	DefaultISPProbeTargets = []ISPProbeTarget{
		{Code: "CT", Name: "fast", Addr: ln1.Addr().String()},
		{Code: "CU", Name: "slow", Addr: ln2.Addr().String()},
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r1 := DetectISP(ctx, 20*time.Millisecond)
	_ = r1.BestISP
	for k := range r1.AllRTTs {
		_ = r1.AllRTTs[k]
	}

	r2 := DetectISP(context.Background(), time.Millisecond)
	_ = r2.BestISP
	for k := range r2.AllRTTs {
		_ = r2.AllRTTs[k]
	}
}
