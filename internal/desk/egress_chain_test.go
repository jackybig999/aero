// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Aero、系统代理、直连各自独立：只有住宅 IP 可以链式，其他模式带链式必须报错而不是悄悄忽略。
func TestEgressChainOnlyForResidential(t *testing.T) {
	ports := NewBrowserPorts(func() string { return "127.0.0.1:1" }, nil)
	for _, mode := range []string{BrowserEgressAero, BrowserEgressDirect, BrowserEgressSystem} {
		if h, err := ports.OpenEgress(BrowserEgress{Mode: mode, Chain: BrowserChainAero}); err == nil {
			h.Close()
			t.Errorf("模式 %s 不应允许链式", mode)
		} else if !strings.Contains(err.Error(), "DESK_EGRESS_CHAIN_INVALID") {
			t.Errorf("模式 %s 应报 DESK_EGRESS_CHAIN_INVALID: %v", mode, err)
		}
	}
	if h, err := ports.OpenEgress(BrowserEgress{Mode: BrowserEgressCustom, Protocol: "http", Host: "127.0.0.1", Port: 9, Chain: "bogus"}); err == nil {
		h.Close()
		t.Error("未知链式上一跳应报错")
	}
	// 经系统代理链式但没有系统代理：拒绝，不改直连。
	if h, err := ports.OpenEgress(BrowserEgress{Mode: BrowserEgressCustom, Protocol: "http", Host: "127.0.0.1", Port: 9, Chain: BrowserChainSystem}); err == nil {
		h.Close()
		t.Error("没有系统代理时应拒绝")
	} else if !strings.Contains(err.Error(), "DESK_SYSTEM_PROXY_UNAVAILABLE") {
		t.Errorf("应报 DESK_SYSTEM_PROXY_UNAVAILABLE: %v", err)
	}
}

func TestResolveRequestedChain(t *testing.T) {
	cases := []struct {
		mode string
		req  CreateProfileRequest
		want string
		bad  bool
	}{
		{BrowserEgressCustom, CreateProfileRequest{ProxyChain: "aero"}, "aero", false},
		{BrowserEgressCustom, CreateProfileRequest{ProxyChain: " System "}, "system", false},
		{BrowserEgressCustom, CreateProfileRequest{ProxyViaAero: true}, "aero", false}, // 旧前端
		{BrowserEgressCustom, CreateProfileRequest{}, "", false},
		{BrowserEgressCustom, CreateProfileRequest{ProxyChain: "x"}, "", true},
		{BrowserEgressAero, CreateProfileRequest{ProxyChain: "system"}, "", true},
		{BrowserEgressSystem, CreateProfileRequest{ProxyViaAero: true}, "", true},
		{BrowserEgressDirect, CreateProfileRequest{}, "", false},
	}
	for i, c := range cases {
		req := c.req
		got, err := resolveRequestedChain(c.mode, &req)
		if (err != nil) != c.bad || got != c.want {
			t.Errorf("#%d %s %+v → %q, %v", i, c.mode, c.req, got, err)
		}
	}
	if (&FingerprintConfig{ProxyViaAero: true}).EffectiveChain() != "aero" || (&FingerprintConfig{ProxyChain: "system", ProxyViaAero: true}).EffectiveChain() != "system" {
		t.Error("EffectiveChain 应兼容旧字段且新字段优先")
	}
}

func TestProxyProtocolParsingAndOverride(t *testing.T) {
	for raw, want := range map[string]string{
		"socks5h://u:p@1.2.3.4:1080": "socks5", "socks://1.2.3.4:1080": "socks5", "https://1.2.3.4:443": "https", "1.2.3.4:8080:u:p": "http",
	} {
		cfg, err := ParseProxyString(raw)
		if err != nil || cfg.Protocol != want {
			t.Errorf("%s → %+v %v", raw, cfg, err)
		}
	}
	if _, err := ParseProxyString("ftp://1.2.3.4:21"); err == nil {
		t.Error("不支持的协议应报错")
	}
	cfg, _ := ParseProxyString("1.2.3.4:1080:u:p")
	if c, err := ApplyProxyProtocol(cfg, "socks5"); err != nil || c.Protocol != "socks5" {
		t.Errorf("显式协议应覆盖: %+v %v", c, err)
	}
	cfg, _ = ParseProxyString("1.2.3.4:1080:u:p")
	if c, _ := ApplyProxyProtocol(cfg, "auto"); c.Protocol != "http" {
		t.Errorf("auto 不覆盖: %+v", c)
	}
	if _, err := ApplyProxyProtocol(cfg, "gopher"); err == nil {
		t.Error("未知协议应报错")
	}
}

// 启动前连通检查：住宅代理连不上时，StartProfile 直接报 DESK_EGRESS_PROBE_FAILED 并给出协议提示，而不是启动浏览器。
func TestOpenProfileEgressFailsFastWhenResidentialUnreachable(t *testing.T) {
	s := newEgressTestService(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	id, err := s.saveCustomProxyProto(1, "127.0.0.1:"+strconv.Itoa(dead)+":u:p", "")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	h, _, _, err := s.openProfileEgress(&FingerprintConfig{ProxyMode: BrowserEgressCustom}, id)
	if err == nil {
		h.Close()
		t.Fatal("连不上的住宅代理应拒绝")
	}
	if !strings.Contains(err.Error(), "DESK_EGRESS_PROBE_FAILED") || !strings.Contains(err.Error(), "SOCKS5") {
		t.Errorf("应报检查失败并提示协议: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("连接被拒应立刻失败，用了 %v", time.Since(start))
	}
}

func TestOpenProfileEgressChainSystemWithoutDetectedProxy(t *testing.T) {
	s := newEgressTestService(t)
	s.SysProxyDetector = fakeSysDetector{&ProxyConfig{Enabled: false}}
	id, _ := s.saveCustomProxyProto(1, "127.0.0.1:9:u:p", "")
	_, _, _, err := s.openProfileEgress(&FingerprintConfig{ProxyMode: BrowserEgressCustom, ProxyChain: "system"}, id)
	if err == nil || !strings.Contains(err.Error(), "DESK_SYSTEM_PROXY_UNAVAILABLE") {
		t.Fatalf("没有系统代理时应拒绝: %v", err)
	}
}

// 同一环境不能并发启动；启动期间点停止会被记下，启动流程在检查点撤销。
func TestStartGuardRejectsDuplicateAndHonorsStop(t *testing.T) {
	s := &AppService{}
	if _, ok := s.beginStart(7); !ok {
		t.Fatal("第一次启动应登记成功")
	}
	if _, ok := s.beginStart(7); ok {
		t.Fatal("同一环境重复启动必须被拒绝（否则会起两个中继和两个浏览器抢同一个数据目录）")
	}
	if _, ok := s.beginStart(8); !ok {
		t.Fatal("不同环境互不影响")
	}
	if s.stopWasRequested(7) {
		t.Fatal("还没点停止")
	}
	if !s.requestStopDuringStart(7) || !s.stopWasRequested(7) {
		t.Fatal("启动期间点停止应被记下")
	}
	if s.requestStopDuringStart(99) {
		t.Fatal("没在启动的环境不应有停止标记")
	}
	s.endStart(7)
	if s.stopWasRequested(7) {
		t.Fatal("启动结束后标记应清除")
	}
	if _, ok := s.beginStart(7); !ok {
		t.Fatal("结束后可再次启动")
	}
}

// 编辑时没重填地址：协议没变不动已保存代理；协议变了另存一行，原行（可能被别的环境共享）不改。
func TestUpdateKeepsSavedProxyUnlessProtocolChanges(t *testing.T) {
	s := newEgressTestService(t)
	p, err := s.CreateProfileAdvanced(&CreateProfileRequest{Name: "r", KernelType: "chrome", ProxyMode: "custom", ProxyRaw: "1.2.3.4:1080:u:pw"})
	if err != nil {
		t.Fatal(err)
	}
	same, err := s.UpdateProfileAdvanced(&CreateProfileRequest{ID: p.ID, Name: "r", KernelType: "chrome", ProxyMode: "custom", ProxyProtocol: "http", CanvasNoise: true})
	if err != nil || same.ProxyID != p.ProxyID {
		t.Fatalf("协议没变不应换代理行: %+v %v", same, err)
	}
	other, err := s.CreateProfileAdvanced(&CreateProfileRequest{Name: "o", KernelType: "chrome", ProxyMode: "custom", ProxyRaw: "1.2.3.4:1080:u:pw"})
	if err != nil || other.ProxyID != p.ProxyID {
		t.Fatalf("相同代理应复用同一行: %+v %v", other, err)
	}
	changed, err := s.UpdateProfileAdvanced(&CreateProfileRequest{ID: p.ID, Name: "r", KernelType: "chrome", ProxyMode: "custom", ProxyProtocol: "socks5", CanvasNoise: true})
	if err != nil || changed.ProxyID == p.ProxyID {
		t.Fatalf("协议变了应另存一行: %+v %v", changed, err)
	}
	if cfg, err := s.loadProxyConfig(changed.ProxyID); err != nil || cfg.Protocol != "socks5" || cfg.Password != "pw" {
		t.Fatalf("新行应是 socks5 且带原密码: %+v %v", cfg, err)
	}
	if cfg, err := s.loadProxyConfig(p.ProxyID); err != nil || cfg.Protocol != "http" {
		t.Fatalf("共享的原行不能被改: %+v %v", cfg, err)
	}
}

// 常用出口：自动汇总 Aero、用过的住宅 IP（含链式），标出最近使用的；选一个就能不重填账密地新建/测试环境。
func TestEgressChoicesAndProxyIDReuse(t *testing.T) {
	s := newEgressTestService(t)
	oldList := listLoopbackListeners
	listLoopbackListeners = func(context.Context) []loopbackListener { return nil }
	defer func() { listLoopbackListeners = oldList }()

	a, err := s.CreateProfileAdvanced(&CreateProfileRequest{Name: "a", KernelType: "chrome", ProxyMode: "custom", ProxyRaw: "1.2.3.4:1080:u:pw", ProxyProtocol: "socks5", ProxyChain: "aero"})
	if err != nil {
		t.Fatal(err)
	}
	// 只给 proxy_id，不重填地址与账密。
	b, err := s.CreateProfileAdvanced(&CreateProfileRequest{Name: "b", KernelType: "chrome", ProxyMode: "custom", ProxyID: a.ProxyID, ProxyChain: "aero"})
	if err != nil || b.ProxyID != a.ProxyID {
		t.Fatalf("应复用已保存的代理: %+v %v", b, err)
	}
	if _, err := s.CreateProfileAdvanced(&CreateProfileRequest{Name: "c", KernelType: "chrome", ProxyMode: "custom", ProxyID: 9999}); err == nil {
		t.Error("不存在的 proxy_id 必须被拒绝")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := s.ListEgressChoices(ctx)
	var res *EgressChoice
	ids := map[string]bool{}
	for i, c := range got {
		ids[c.ID] = true
		if c.Group == "residential" {
			res = &got[i]
		}
	}
	for _, want := range []string{"aero", "system", "direct"} {
		if !ids[want] {
			t.Errorf("清单应包含 %s: %+v", want, got)
		}
	}
	if res == nil || res.Uses != 2 || !res.Recent || res.Chain != "aero" || res.Protocol != "socks5" || res.ProxyID != a.ProxyID {
		t.Fatalf("应自动列出被两个环境使用、带链式 aero 的住宅 IP，并标为最近: %+v", res)
	}
	if strings.Contains(res.Label+res.Detail, "pw") {
		t.Error("清单不能含密码")
	}
	// 测试出站：raw 为空时按 proxy_id 取已保存的账密（协议已确定，不做自动识别）。
	r := s.TestEgress(&CreateProfileRequest{ProxyMode: "custom", ProxyID: a.ProxyID, ProxyChain: "aero"})
	if r.Status != "failed" || strings.Contains(r.Message, "请先填写") {
		t.Errorf("proxy_id 应被接受（Aero 不可用时失败属正常）: %+v", r)
	}
}

func TestDescribeEgressBriefHasNoCredentials(t *testing.T) {
	s := newEgressTestService(t)
	p, err := s.CreateProfileAdvanced(&CreateProfileRequest{Name: "r", KernelType: "chrome", ProxyMode: "custom", ProxyRaw: "1.2.3.4:1080:user:TOPSECRET", ProxyProtocol: "socks5", ProxyChain: "aero"})
	if err != nil {
		t.Fatal(err)
	}
	var fp FingerprintConfig
	_ = json.Unmarshal([]byte(p.FingerprintConfig), &fp)
	got := s.describeEgressBrief(&fp, p.ProxyID)
	if strings.Contains(got, "TOPSECRET") || !strings.Contains(got, "1.2.3.4:1080") || !strings.Contains(got, "经 Aero") {
		t.Errorf("出口简述: %q", got)
	}
}
