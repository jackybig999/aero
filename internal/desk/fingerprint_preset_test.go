// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPresetsAreInternallyConsistent(t *testing.T) {
	for _, id := range []string{PresetWin, PresetMac, PresetLinux} {
		for i := 0; i < 40; i++ {
			seed := id + string(rune('a'+i))
			fp := GenerateFingerprintForPreset(seed, "JP", "chrome", "156.0.8078.79", id)
			if fp.Preset != id || fp.SchemaVersion != fingerprintSchemaVersion || fp.Country != "JP" {
				t.Fatalf("%s: 元数据 = %+v", id, fp)
			}
			if got := presetForUA(fp.UserAgent); got != id {
				t.Errorf("%s: UA 系统 %q 与预设不符: %s", id, got, fp.UserAgent)
			}
			if presetForPlatform(fp.Platform) != id {
				t.Errorf("%s: platform = %s", id, fp.Platform)
			}
			apple := strings.Contains(fp.WebGLRenderer, "Apple")
			if apple != (id == PresetMac) {
				t.Errorf("%s: GPU 与系统不匹配: %s", id, fp.WebGLRenderer)
			}
			if id == PresetWin && !strings.Contains(fp.WebGLRenderer, "Direct3D11") {
				t.Errorf("Windows 预设应是 D3D11 渲染器: %s", fp.WebGLRenderer)
			}
			if id == PresetLinux && strings.Contains(fp.WebGLRenderer, "Direct3D") {
				t.Errorf("Linux 预设不应出现 Direct3D: %s", fp.WebGLRenderer)
			}
			if fp.DeviceMemory > 8 || fp.DeviceMemory <= 0 {
				t.Errorf("deviceMemory 必须在 Chrome 的取值范围内（≤8）: %d", fp.DeviceMemory)
			}
			if !strings.Contains(fp.UserAgent, "Chrome/156.0.0.0") {
				t.Errorf("UA 主版本应取自内核版本: %s", fp.UserAgent)
			}
			if fp.CanvasNoise == 0 || fp.AudioNoise == 0 {
				t.Errorf("噪声不应为 0（0 表示关闭）: %v %v", fp.CanvasNoise, fp.AudioNoise)
			}
		}
	}
	a := GenerateFingerprintForPreset("same", "US", "chrome", "", PresetMac)
	b := GenerateFingerprintForPreset("same", "US", "chrome", "", PresetMac)
	if a.WebGLRenderer != b.WebGLRenderer || a.ScreenWidth != b.ScreenWidth || a.HardwareConcurrency != b.HardwareConcurrency || a.UserAgent != b.UserAgent {
		t.Error("同一种子同一预设必须得到同样的配置")
	}
	if GenerateFingerprintForPreset("x", "US", "safari", "", PresetWin).Preset != PresetMac {
		t.Error("Safari 必须用 mac 预设")
	}
}

func TestNormalizeFixesMixedConfig(t *testing.T) {
	fp := GenerateFingerprintForPreset("n1", "US", "chrome", "", PresetMac)
	fp.UserAgent = GenerateFingerprintForPreset("n1", "US", "chrome", "", PresetWin).UserAgent // 手动改成 Windows UA
	fp.Normalize()
	if fp.Platform != "Win32" || fp.Preset != PresetWin || strings.Contains(fp.WebGLRenderer, "Apple") {
		t.Fatalf("Windows UA 不能配 Apple GPU / MacIntel: %+v", fp)
	}
	fp2 := GenerateFingerprintForPreset("n2", "US", "chrome", "", PresetWin)
	fp2.UserAgent = GenerateFingerprintForPreset("n2", "US", "chrome", "", PresetMac).UserAgent
	fp2.Normalize()
	if fp2.Platform != "MacIntel" || !strings.Contains(fp2.WebGLRenderer, "Apple") {
		t.Fatalf("Mac UA 必须配 Apple GPU: %+v", fp2)
	}
	// 已自洽的配置不应被改动（GPU 保持用户选择）。
	fp3 := GenerateFingerprintForPreset("n3", "US", "chrome", "", PresetWin)
	before := *fp3
	fp3.Normalize()
	if fp3.WebGLRenderer != before.WebGLRenderer || fp3.Platform != before.Platform || fp3.UserAgent != before.UserAgent {
		t.Errorf("自洽配置被改动: %+v → %+v", before, fp3)
	}
}

func TestRegenerateChangesSeedAndHardwareButKeepsUserChoices(t *testing.T) {
	fp := GenerateFingerprintForPreset("orig", "DE", "chrome", "", PresetWin)
	fp.Timezone, fp.Languages = "Europe/Vienna", []string{"de-AT", "de"}
	fp.ProxyMode, fp.GeoFollow, fp.WebRTCBlock = "custom", true, true
	orig := *fp
	fp.Regenerate("chrome", "")
	if fp.Seed == orig.Seed {
		t.Error("克隆必须换种子（Canvas 噪声由种子决定，同种子会被关联）")
	}
	if fp.Timezone != "Europe/Vienna" || fp.Languages[0] != "de-AT" || fp.Country != "DE" {
		t.Errorf("用户选择的时区、语言、国家应保留: %+v", fp)
	}
	if fp.ProxyMode != "custom" || !fp.GeoFollow || !fp.WebRTCBlock || fp.Preset != PresetWin {
		t.Errorf("出站与预设应保留: %+v", fp)
	}
}

func TestApplyOutbound(t *testing.T) {
	fp := GenerateFingerprintForPreset("g", "US", "chrome", "", PresetWin)
	if fp.applyOutbound(&OutboundInfo{Status: "failed", CountryCode: "JP"}) || fp.Country != "US" {
		t.Error("探测失败不应改动配置")
	}
	if fp.applyOutbound(&OutboundInfo{Status: "ok", CountryCode: "ZZ"}) {
		t.Error("没有映射的国家不应改动配置")
	}
	if !fp.applyOutbound(&OutboundInfo{Status: "ok", CountryCode: "jp", Timezone: "Asia/Tokyo"}) {
		t.Fatal("应更新")
	}
	if fp.Country != "JP" || fp.Timezone != "Asia/Tokyo" || fp.Languages[0] != "ja-JP" {
		t.Errorf("%+v", fp)
	}
	fp.applyOutbound(&OutboundInfo{Status: "ok", CountryCode: "US", Timezone: "America/Los_Angeles"})
	if fp.Timezone != "America/Los_Angeles" {
		t.Error("探测给出的 IANA 时区应优先于国家默认")
	}
}

func TestRequestedPreset(t *testing.T) {
	cases := []struct {
		req  CreateProfileRequest
		want string
	}{
		{CreateProfileRequest{Platform: "MacIntel"}, PresetMac},
		{CreateProfileRequest{Platform: "Win32", UserAgent: "x X11 Linux"}, PresetWin},
		{CreateProfileRequest{UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"}, PresetMac},
		{CreateProfileRequest{}, HostPresetID()},
	}
	for _, c := range cases {
		if got := requestedPreset(&c.req); got != c.want {
			t.Errorf("%+v → %s，期望 %s", c.req, got, c.want)
		}
	}
}

func TestAlignUAAndKernelVersion(t *testing.T) {
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
	if got := BrowserAlignUA(ua, "156.0.8078.79"); !strings.Contains(got, "Chrome/156.0.0.0") || strings.Contains(got, "133") {
		t.Errorf("对齐结果 %s", got)
	}
	if BrowserAlignUA(ua, "") != ua {
		t.Error("没有内核版本时不应改动")
	}
	if v := BrowserKernelVersion(`C:\data\kernels\chrome_133.0.6943.98\chrome-win64\chrome.exe`); v != "133.0.6943.98" {
		t.Errorf("路径版本 = %q", v)
	}
	if v := BrowserKernelVersion("/nonexistent/chrome"); v != "" {
		t.Errorf("取不到时应为空: %q", v)
	}
}

func TestCreateProfileUsesHostPresetAndCountryLanguages(t *testing.T) {
	s := newEgressTestService(t)
	p, err := s.CreateProfileAdvanced(&CreateProfileRequest{Name: "pp", KernelType: "chrome", Country: "JP", ProxyMode: "direct", WebRTCBlock: true, GeoFollow: true})
	if err != nil {
		t.Fatal(err)
	}
	var fp FingerprintConfig
	if err := jsonUnmarshalString(p.FingerprintConfig, &fp); err != nil {
		t.Fatal(err)
	}
	if fp.Preset != HostPresetID() || presetForUA(fp.UserAgent) != HostPresetID() {
		t.Errorf("默认预设应与宿主同族: %+v", fp)
	}
	if fp.Languages[0] != "ja-JP" || fp.Country != "JP" {
		t.Errorf("语言应跟随国家而不是宿主系统: %v / %s", fp.Languages, fp.Country)
	}
	if !fp.WebRTCBlock || !fp.GeoFollow || fp.SchemaVersion != fingerprintSchemaVersion {
		t.Errorf("字段丢失: %+v", fp)
	}

	c, err := s.CloneProfile(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	var cf FingerprintConfig
	_ = jsonUnmarshalString(c.FingerprintConfig, &cf)
	if cf.Seed == fp.Seed || cf.Country != "JP" || cf.ProxyMode != "direct" {
		t.Errorf("克隆应换种子并保留选择: %+v", cf)
	}
}

func TestFollowExitGeoUsesProbe(t *testing.T) {
	s := newEgressTestService(t)
	old := probeOutbound
	t.Cleanup(func() { probeOutbound = old })
	var gotVia *ProxyConfig
	probeOutbound = func(ctx context.Context, cfg *ProxyConfig, timeout time.Duration) (*OutboundInfo, error) {
		gotVia = cfg
		return &OutboundInfo{Status: "ok", CountryCode: "DE", Timezone: "Europe/Berlin", OutboundIP: "203.0.113.9"}, nil
	}
	fp := GenerateFingerprintForPreset("f", "US", "chrome", "", PresetWin)
	via := &ProxyConfig{Enabled: true, Protocol: "socks5", Host: "127.0.0.1", Port: 1}
	info := s.followExitGeo(fp, via)
	if info == nil || info.OutboundIP != "203.0.113.9" {
		t.Errorf("应返回探测到的出口信息: %+v", info)
	}
	if x := exitInfoFrom(info); x == nil || x.IP != "203.0.113.9" {
		t.Errorf("exitInfoFrom = %+v", x)
	}
	if gotVia != via || fp.Country != "DE" || fp.Timezone != "Europe/Berlin" || fp.Languages[0] != "de-DE" {
		t.Errorf("fp = %+v, via=%v", fp, gotVia)
	}
	probeOutbound = func(context.Context, *ProxyConfig, time.Duration) (*OutboundInfo, error) {
		return &OutboundInfo{Status: "timeout"}, nil
	}
	if got := s.followExitGeo(fp, via); got != nil {
		t.Errorf("探测失败应返回 nil: %+v", got)
	}
	if fp.Country != "DE" {
		t.Error("探测失败应沿用原值")
	}
}

func jsonUnmarshalString(s string, v any) error { return json.Unmarshal([]byte(s), v) }

func TestCheckExpectFollowsPreset(t *testing.T) {
	for id, want := range map[string]string{PresetWin: "Windows", PresetMac: "macOS", PresetLinux: "Linux"} {
		fp := GenerateFingerprintForPreset("e", "JP", "chrome", "", id)
		e := fp.checkExpect()
		if e.UADPlatform != want || e.Platform != fp.Platform || e.Language != "ja-JP" || e.ScreenWidth != fp.ScreenWidth || !e.CheckCanvas {
			t.Errorf("%s: %+v", id, e)
		}
	}
}

func TestNormalizeReplacesGPUOutsideThePreset(t *testing.T) {
	// 界面选了 Linux 平台，WebGL 却是默认的 Intel D3D11 字符串：必须换成 Linux 预设里的 Intel GPU，而不是放行。
	fp := GenerateFingerprintForPreset("gpu1", "US", "chrome", "", PresetLinux)
	fp.WebGLVendor, fp.WebGLRenderer = "Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11)"
	fp.Normalize()
	if strings.Contains(fp.WebGLRenderer, "Direct3D") || !strings.Contains(fp.WebGLRenderer, "Intel") {
		t.Errorf("Linux UA 不能配 D3D11；应保留 Intel 倾向: %s", fp.WebGLRenderer)
	}
	w := GenerateFingerprintForPreset("gpu2", "US", "chrome", "", PresetWin)
	w.WebGLVendor, w.WebGLRenderer = "Google Inc. (AMD)", "ANGLE (AMD, Mesa AMD Radeon, OpenGL 4.6)"
	w.Normalize()
	if !strings.Contains(w.WebGLRenderer, "Direct3D11") || !strings.Contains(w.WebGLRenderer, "AMD") {
		t.Errorf("Windows UA 不能配 Mesa/OpenGL；应保留 AMD 倾向: %s", w.WebGLRenderer)
	}
}

func TestRegenerateKeepsDisabledNoise(t *testing.T) {
	fp := GenerateFingerprintForPreset("n", "US", "chrome", "", PresetWin)
	fp.CanvasNoise, fp.AudioNoise = 0, 0
	fp.Regenerate("chrome", "")
	if fp.CanvasNoise != 0 || fp.AudioNoise != 0 {
		t.Errorf("用户关掉的噪声克隆后应保持关闭: %v %v", fp.CanvasNoise, fp.AudioNoise)
	}
}

func TestApplyOutboundRejectsInvalidTimezone(t *testing.T) {
	fp := GenerateFingerprintForPreset("tz", "US", "chrome", "", PresetWin)
	fp.applyOutbound(&OutboundInfo{Status: "ok", CountryCode: "JP", Timezone: "Not/AZone;rm -rf"})
	if fp.Timezone != "Asia/Tokyo" {
		t.Errorf("非法时区应回退到国家默认，得到 %q", fp.Timezone)
	}
}

func TestKernelVersionFromPathOnlyUsesKernelDir(t *testing.T) {
	if v := BrowserKernelVersion(`/home/u/1.2.3.4/data/kernels/chrome_133.0.6943.98/chrome-linux64/chrome`); v != "133.0.6943.98" {
		t.Errorf("数据目录里的四段数字不应被误认为内核版本: %q", v)
	}
}
