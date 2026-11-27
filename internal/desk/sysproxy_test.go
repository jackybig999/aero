// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import "testing"

func TestParseWinProxyServer(t *testing.T) {
	cases := []struct {
		in    string
		host  string
		port  int
		proto string
		ok    bool
	}{
		{"127.0.0.1:7890", "127.0.0.1", 7890, "http", true},
		{"http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892", "127.0.0.1", 7891, "http", true},
		{"socks=127.0.0.1:1080", "127.0.0.1", 1080, "socks5", true},
		{"socks5://127.0.0.1:1080", "127.0.0.1", 1080, "socks5", true},
		{"http://proxy.corp:3128", "proxy.corp", 3128, "http", true},
		{"", "", 0, "", false},
		{"garbage", "", 0, "", false},
		{"127.0.0.1:99999", "", 0, "", false},
	}
	for _, c := range cases {
		got := parseWinProxyServer(c.in)
		if !c.ok {
			if got != nil {
				t.Errorf("%q 应无结果，得到 %+v", c.in, got)
			}
			continue
		}
		if got == nil || got.Host != c.host || got.Port != c.port || got.Protocol != c.proto || !got.Enabled {
			t.Errorf("%q => %+v，期望 %s:%d %s", c.in, got, c.host, c.port, c.proto)
		}
	}
}

func TestParseScutilProxy(t *testing.T) {
	out := `<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
  }
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 0
  SOCKSEnable : 1
  SOCKSPort : 7891
  SOCKSProxy : 127.0.0.1
}`
	got := parseScutilProxy(out)
	if got == nil || got.Port != 7890 || got.Protocol != "http" {
		t.Fatalf("scutil 解析错误: %+v", got)
	}
	if parseScutilProxy("<dictionary> {\n  HTTPEnable : 0\n}") != nil {
		t.Fatal("未启用应返回 nil")
	}
}

func TestHostSysProxyDetectorNeverNil(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:7890")
	cfg, _ := (&HostSysProxyDetector{}).Detect()
	if cfg == nil {
		t.Fatal("Detect 不应返回 nil")
	}
}
