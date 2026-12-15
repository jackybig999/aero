//go:build linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"os"
	"strings"
	"testing"
)

func writeFileForTest(path, content string) error { return os.WriteFile(path, []byte(content), 0o600) }

func TestDefaultRouteIface(t *testing.T) {
	dir := t.TempDir()
	route := strings.Join([]string{
		"Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT",
		"docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0",
		"eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0",
		"",
	}, "\n")
	p := dir + "/route"
	if err := writeFileForTest(p, route); err != nil {
		t.Fatal(err)
	}
	if got, err := defaultRouteIface(p); err != nil || got != "eth0" {
		t.Fatalf("got %q, %v，期望 eth0", got, err)
	}
	if err := writeFileForTest(p, "Iface\tDestination\tGateway\tFlags\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := defaultRouteIface(p); err == nil {
		t.Fatal("没有默认路由应报错")
	}
}
