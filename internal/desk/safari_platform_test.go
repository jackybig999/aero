// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"
)

// Safari 环境只在 macOS 提供；其他系统（尤其 Windows）上不出现任何 Safari 入口，也不能创建、启动。
func TestSafariOnlyOnMac(t *testing.T) {
	dir := t.TempDir()
	// 单元测试不联网：把“最近一次在线查询”设为现在，GetFastOfficialKernels 就不会起后台刷新协程
	// （它会读 MixedProxyAddr 并访问外网，与别的测试替换 MixedProxyAddr 形成数据竞争，-race -shuffle 下偶发失败）。
	cachedOfficialKernelsMu.Lock()
	officialLastAttempt = time.Now()
	cachedOfficialKernelsMu.Unlock()
	list := GetAvailableKernelsWithStatus(context.Background(), dir)
	var safari []KernelVersionInfo
	for _, k := range list {
		if k.Type == "safari" {
			safari = append(safari, k)
		}
	}
	for _, b := range DetectLocalBrowsers() {
		if b.Type == "safari" {
			t.Errorf("不再探测系统 Safari: %+v", b)
		}
	}
	if runtime.GOOS != "darwin" {
		if len(safari) != 0 {
			t.Fatalf("非 macOS 的内核清单里不应有 Safari: %+v", safari)
		}
		s := newEgressTestService(t)
		if _, err := s.CreateProfileAdvanced(&CreateProfileRequest{Name: "s", KernelType: "safari"}); !errors.Is(err, errSafariUnsupported) {
			t.Errorf("非 macOS 不能创建 Safari 环境: %v", err)
		}
		p, err := s.CreateProfileAdvanced(&CreateProfileRequest{Name: "c", KernelType: "chrome"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.UpdateProfileAdvanced(&CreateProfileRequest{ID: p.ID, Name: "c", KernelType: "safari"}); !errors.Is(err, errSafariUnsupported) {
			t.Errorf("非 macOS 不能把环境改成 Safari: %v", err)
		}
		if _, err := LaunchSafari("", dir, 1, nil, nil, ""); !errors.Is(err, errSafariUnsupported) {
			t.Errorf("非 macOS 不能启动 Safari: %v", err)
		}
		return
	}
	// macOS：只有一个“WebKit 拟态”项，没有“本机安装版”的系统 Safari。
	if len(safari) != 1 || safari[0].Milestone != "emulated" || safari[0].Milestone == "local" {
		t.Fatalf("macOS 应只有 WebKit 拟态一项: %+v", safari)
	}
}
