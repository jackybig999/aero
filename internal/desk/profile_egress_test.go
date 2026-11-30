// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEffectiveEgressModeLegacy(t *testing.T) {
	cases := []struct {
		mode    string
		proxyID int64
		want    string
		wantErr bool
	}{
		{"", 0, "aero", false}, // 旧环境：界面一直显示 Aero，不再静默直连
		{"", 7, "custom", false},
		{"direct", 0, "direct", false},
		{"vpn", 0, "system", false},
		{"bogus", 0, "", true}, // 库里存了坏值：启动时报错
	}
	for _, c := range cases {
		got, err := effectiveEgressMode(&FingerprintConfig{ProxyMode: c.mode}, c.proxyID)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("%+v → %q, %v", c, got, err)
		}
	}
}

func TestResolveRequestedEgressMode(t *testing.T) {
	if m, err := resolveRequestedEgressMode("", ""); err != nil || m != "aero" {
		t.Errorf("空请求 = %q %v", m, err)
	}
	if m, err := resolveRequestedEgressMode("", "1.2.3.4:80"); err != nil || m != "custom" {
		t.Errorf("只带代理串 = %q %v", m, err)
	}
	if _, err := resolveRequestedEgressMode("nope", ""); err == nil {
		t.Error("未知模式应报错")
	}
}

func newEgressTestService(t *testing.T) *AppService {
	t.Helper()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = CloseDB() })
	return &AppService{DB: db, DataDir: dir, ServerPort: 1, browser: NewBrowserPorts(func() string { return "" }, nil)}
}

func TestSaveCustomProxyEncryptsAndDedupes(t *testing.T) {
	s := newEgressTestService(t)
	id1, err := s.saveCustomProxyProto(1, "http://alice:Sup3r@1.2.3.4:8080", "")
	if err != nil {
		t.Fatal(err)
	}
	id2, err := s.saveCustomProxyProto(1, "alice:Sup3r@1.2.3.4:8080", "")
	if err != nil || id2 != id1 {
		t.Fatalf("相同代理应复用: %d vs %d (%v)", id1, id2, err)
	}
	id3, _ := s.saveCustomProxyProto(1, "http://alice:Other@1.2.3.4:8080", "")
	if id3 == id1 {
		t.Fatal("密码不同应是另一条")
	}
	var raw, pass string
	if err := s.DB.QueryRow(`SELECT raw_input, password FROM proxies WHERE id = ?`, id1).Scan(&raw, &pass); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "Sup3r") || strings.Contains(pass, "Sup3r") || !strings.HasPrefix(pass, "enc:v1:") {
		t.Fatalf("入库内容泄漏明文: raw=%q pass=%q", raw, pass)
	}
	cfg, err := s.GetProxyConfig(id1)
	if err != nil || cfg.Password != "Sup3r" || cfg.Username != "alice" {
		t.Fatalf("GetProxyConfig = %+v, %v", cfg, err)
	}
	if _, err := s.saveCustomProxyProto(1, "garbage", ""); err == nil {
		t.Fatal("无法识别的代理串应报错，而不是静默忽略")
	}
}

func TestStartProfileRefusesWhenAeroUnavailable(t *testing.T) {
	s := newEgressTestService(t)
	p, err := s.CreateProfileAdvanced(&CreateProfileRequest{Name: "e1", KernelType: "chrome", ProxyMode: "aero"})
	if err != nil {
		t.Fatal(err)
	}
	err = s.StartProfile(p.ID)
	if err == nil || !strings.Contains(err.Error(), "DESK_AERO_PROXY_UNAVAILABLE") {
		t.Fatalf("Aero 不可用时必须拒绝启动，得到 %v", err)
	}
	st, _ := s.GetProfile(p.ID)
	if st.Status != "error" {
		t.Fatalf("状态应为 error，得到 %q", st.Status)
	}
}

func TestCreateProfileRejectsBadEgress(t *testing.T) {
	s := newEgressTestService(t)
	if _, err := s.CreateProfileAdvanced(&CreateProfileRequest{Name: "x", ProxyMode: "weird"}); err == nil {
		t.Error("未知出站模式应拒绝创建")
	}
	if _, err := s.CreateProfileAdvanced(&CreateProfileRequest{Name: "x", ProxyMode: "custom"}); err == nil {
		t.Error("custom 没有代理串应拒绝创建")
	}
	if _, err := s.CreateProfileAdvanced(&CreateProfileRequest{Name: "x", ProxyMode: "custom", ProxyRaw: "not a proxy"}); err == nil {
		t.Error("代理串无法解析应拒绝创建")
	}
}

func TestProfileKeepsEgressModeAcrossUpdate(t *testing.T) {
	s := newEgressTestService(t)
	p, err := s.CreateProfileAdvanced(&CreateProfileRequest{Name: "e", KernelType: "chrome", ProxyMode: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.FingerprintConfig, `"proxy_mode":"direct"`) {
		t.Fatalf("模式未写入配置: %s", p.FingerprintConfig)
	}
	u, err := s.UpdateProfileAdvanced(&CreateProfileRequest{ID: p.ID, Name: "e", KernelType: "chrome", ProxyMode: "custom", ProxyRaw: "socks5://u:p@10.0.0.1:1080", CanvasNoise: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(u.FingerprintConfig, `"proxy_mode":"custom"`) || u.ProxyID == 0 {
		t.Fatalf("更新后 = %+v", u)
	}
}

func TestProxyParseErrorsDoNotEchoCredentials(t *testing.T) {
	s := newEgressTestService(t)
	for _, raw := range []string{"http://user:TOPSECRET@[bad", "user:TOPSECRET@nohostport", "a:b:c:TOPSECRET:e:f", "://user:TOPSECRET@"} {
		_, err := s.saveCustomProxyProto(1, raw, "")
		if err == nil {
			t.Errorf("%q 应报错", raw)
			continue
		}
		if strings.Contains(err.Error(), "TOPSECRET") {
			t.Errorf("错误信息泄漏密码: %v", err)
		}
	}
}

// 代理地址就是本机公网出口 IP 时（内网访问自己的公网 IP，路由器多不支持回环）要给出说明；其余情况不打扰。
func TestEgressHairpinHint(t *testing.T) {
	old := probeOutbound
	t.Cleanup(func() { probeOutbound = old })
	calls := 0
	probeOutbound = func(context.Context, *ProxyConfig, time.Duration) (*OutboundInfo, error) {
		calls++
		return &OutboundInfo{Status: "ok", OutboundIP: "203.0.113.9"}, nil
	}
	if h := egressHairpinHint(BrowserEgress{Host: "203.0.113.9", Port: 12324}); !strings.Contains(h, "NAT 回环") || !strings.Contains(h, "203.0.113.9") {
		t.Errorf("应提示 NAT 回环: %q", h)
	}
	if h := egressHairpinHint(BrowserEgress{Host: "198.51.100.7"}); h != "" {
		t.Errorf("别的公网地址不应提示: %q", h)
	}
	before := calls
	for _, host := range []string{"192.168.1.20", "127.0.0.1", "10.0.0.5", "proxy.example.com", ""} {
		if h := egressHairpinHint(BrowserEgress{Host: host}); h != "" {
			t.Errorf("%q 不应提示: %q", host, h)
		}
	}
	if calls != before {
		t.Error("内网地址与域名不需要做出口探测")
	}
	if h := egressHairpinHint(BrowserEgress{Host: "203.0.113.9", Chain: BrowserChainSystem}); h != "" {
		t.Errorf("有链式上一跳时流量不是本机直发，不应提示: %q", h)
	}
}
