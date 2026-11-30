// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"errors"
	"strings"
	"testing"
)

// 全局 TUN 的 IPv4 地址配不上必须返回错误（以前被 `_ =` 丢弃，服务照样就绪、数据面静默不通）；
// IPv6 地址失败只记日志。用注入的假命令执行，不碰宿主网络。
func TestConfigureGlobalTunnelDeviceAddressFailure(t *testing.T) {
	old := hostCmd
	t.Cleanup(func() { hostCmd = old })
	var calls []string
	fail := map[string]bool{}
	hostCmd = func(name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		calls = append(calls, line)
		for k := range fail {
			if strings.Contains(line, k) {
				return "", errors.New("injected failure: " + k)
			}
		}
		return "", nil
	}

	fail["addr replace 10.88.0.1/16"] = true
	if err := ConfigureGlobalTunnelDevice("tun-test0", "10.88.0.1/16", "fd88:ae80::1/64", 1360); err == nil {
		t.Fatal("IPv4 address assignment failure must be returned")
	}
	for _, c := range calls {
		if strings.Contains(c, "link set") {
			t.Fatalf("must stop before bringing the link up after an address failure: %v", calls)
		}
	}

	delete(fail, "addr replace 10.88.0.1/16")
	fail["-6 addr replace"] = true
	if err := ConfigureGlobalTunnelDevice("tun-test0", "10.88.0.1/16", "fd88:ae80::1/64", 1360); err != nil {
		t.Fatalf("IPv6 failure must not fail startup: %v", err)
	}

	delete(fail, "-6 addr replace")
	fail["link set dev tun-test0"] = true
	if err := ConfigureGlobalTunnelDevice("tun-test0", "10.88.0.1/16", "", 1360); err == nil {
		t.Fatal("link up failure must be returned")
	}
	if err := ConfigureGlobalTunnelDevice("", "10.88.0.1/16", "", 1360); err == nil {
		t.Fatal("empty device name must fail")
	}
}
