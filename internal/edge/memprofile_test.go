// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEffectiveProfile(t *testing.T) {
	cases := []struct {
		configured string
		mem        uint64
		want       string
	}{
		{"", 512, "tiny"},
		{"", 768, "tiny"},
		{"", 967, "small"}, // 1GB 的 VPS（Debian 报 967MB）：与此前默认一致
		{"", 2048, "small"},
		{"", 4096, "small"}, // 大机器不自动升到 medium，保持此前的默认
		{"", 0, "small"},    // 内存未知：用此前的默认，不猜
		{"medium", 512, "medium"},
		{" Tiny ", 8192, "tiny"}, // 显式配置优先，且忽略大小写与空白
	}
	for _, c := range cases {
		if got := EffectiveProfile(c.configured, c.mem); got != c.want {
			t.Errorf("EffectiveProfile(%q, %d) = %q，期望 %q", c.configured, c.mem, got, c.want)
		}
	}
}

func TestMemTotalFromMeminfo(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "meminfo")
	if err := os.WriteFile(p, []byte("MemFree: 1 kB\nMemTotal:        991232 kB\nMemAvailable: 5 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := memTotalFromMeminfo(p); got != 968 {
		t.Errorf("MemTotal = %d MB，期望 968", got)
	}
	if got := memTotalFromMeminfo(filepath.Join(dir, "none")); got != 0 {
		t.Errorf("文件不存在应返回 0，得到 %d", got)
	}
}

func TestCgroupLimitMB(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if got := cgroupLimitMB(write("a", "536870912\n")); got != 512 {
		t.Errorf("cgroup 上限 = %d MB，期望 512", got)
	}
	if got := cgroupLimitMB(write("b", "max\n")); got != 0 {
		t.Errorf("max 表示不限，应返回 0，得到 %d", got)
	}
	if got := cgroupLimitMB(filepath.Join(dir, "none")); got != 0 {
		t.Errorf("文件不存在应返回 0，得到 %d", got)
	}
	if got := minNonZero(0, 512); got != 512 {
		t.Errorf("minNonZero(0,512) = %d", got)
	}
	if got := minNonZero(1024, 512); got != 512 {
		t.Errorf("minNonZero(1024,512) = %d", got)
	}
}

func TestApplyMemoryLimit_RespectsEnvAndUnknown(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "1GiB")
	if got := ApplyMemoryLimit(1024); got != 0 {
		t.Errorf("GOMEMLIMIT 已设置时不应改动，得到 %d", got)
	}
	t.Setenv("GOMEMLIMIT", "")
	if got := ApplyMemoryLimit(0); got != 0 {
		t.Errorf("内存未知时不应设置，得到 %d", got)
	}
}
