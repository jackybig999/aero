// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// 由 UA 字符串生成与之一致的 Client Hints 元数据（Emulation.setUserAgentOverride 的 userAgentMetadata）。
// --user-agent 与 CDP 的 userAgent 只改请求头与 navigator.userAgent，不会改 sec-ch-ua* 与 navigator.userAgentData，
// 不补这份元数据就会出现“UA 说是 A，Client Hints 说是真实系统”的矛盾（ADR-0020 背景 3）。

var browserChromeVerRe = regexp.MustCompile(`Chrome/(\d+)(?:\.(\d+)\.(\d+)\.(\d+))?`)

// browserUAMetadataFromUA 返回元数据；UA 不含 Chrome 版本时返回 nil（调用方不下发 userAgentMetadata）。
// fullVersion 是实装内核的完整版本号（如 133.0.6943.98）；空串时用 UA 里的（UA 缩减后形如 133.0.0.0）。
// arch 取 "x86" 或 "arm"，空串按 "x86"。
func browserUAMetadataFromUA(ua, fullVersion, arch string) *browserUAMetadata {
	m := browserChromeVerRe.FindStringSubmatch(ua)
	if m == nil {
		return nil
	}
	major := m[1]
	if fullVersion == "" {
		fullVersion = strings.TrimPrefix(m[0], "Chrome/")
	}
	if !strings.HasPrefix(fullVersion, major+".") && fullVersion != major {
		fullVersion = major + ".0.0.0" // 主版本必须与 UA 一致
	}
	if arch == "" {
		arch = "x86"
	}

	md := &browserUAMetadata{Architecture: arch, Bitness: "64"}
	switch {
	case strings.Contains(ua, "Android"):
		md.Platform, md.PlatformVersion, md.Mobile, md.Bitness = "Android", "14.0.0", strings.Contains(ua, "Mobile"), ""
		md.Architecture = ""
	case strings.Contains(ua, "Windows"):
		md.Platform, md.PlatformVersion = "Windows", "10.0.0"
	case strings.Contains(ua, "Macintosh") || strings.Contains(ua, "Mac OS X"):
		md.Platform, md.PlatformVersion = "macOS", "14.5.0"
	default:
		md.Platform, md.PlatformVersion = "Linux", "6.5.0"
	}
	grease := browserUABrand{Brand: "Not(A:Brand", Version: "99"}
	md.Brands = []browserUABrand{grease, {Brand: "Google Chrome", Version: major}, {Brand: "Chromium", Version: major}}
	md.FullVersionList = []browserUABrand{
		{Brand: grease.Brand, Version: "99.0.0.0"},
		{Brand: "Google Chrome", Version: fullVersion},
		{Brand: "Chromium", Version: fullVersion},
	}
	return md
}

var (
	browserUAMajorRe = regexp.MustCompile(`Chrome/\d+\.0\.0\.0`)
	browserFullVerRe = regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`)
	browserPathVerRe = regexp.MustCompile(`(?i)(?:chrome|chromium)[_-](\d+\.\d+\.\d+\.\d+)`)
)

// browserKernelVersion 返回内核的完整版本号（如 156.0.8078.79），取不到返回空串。
// 先看路径（下载的内核目录名带版本），再在非 Windows 上运行 --version（Windows 的 chrome.exe 不向控制台输出版本）。
func browserKernelVersion(chromePath string) string {
	// 下载时写下的 kernel.version（在内核目录里，可能在 chromePath 的上几级）。
	for dir, i := filepath.Dir(chromePath), 0; i < 6 && dir != filepath.Dir(dir); dir, i = filepath.Dir(dir), i+1 {
		if b, err := os.ReadFile(filepath.Join(dir, "kernel.version")); err == nil {
			if v := browserFullVerRe.FindString(string(b)); v != "" {
				return v
			}
		}
	}
	// 只认内核目录名（chrome_<版本>），不在整条路径里乱找四段数字（数据目录本身可能带版本样的名字）。
	if m := browserPathVerRe.FindStringSubmatch(chromePath); m != nil {
		return m[1]
	}
	if runtime.GOOS == "windows" || chromePath == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, chromePath, "--version")
	cmd.WaitDelay = 2 * time.Second // 被调用的若是包装脚本，超时后不能无限等它的子进程
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return browserFullVerRe.FindString(string(out))
}

// browserAlignUA 把 UA 里的 Chrome 主版本改成实装内核的主版本。真实的 sec-ch-ua 在新标签页首个请求里无法覆写，
// UA 与它的版本一致才不会自相矛盾（ADR-0020 决定 7）。fullVersion 为空或 UA 不含 Chrome 版本时原样返回。
func browserAlignUA(ua, fullVersion string) string {
	if fullVersion == "" {
		return ua
	}
	major, _, _ := strings.Cut(fullVersion, ".")
	return browserUAMajorRe.ReplaceAllString(ua, "Chrome/"+major+".0.0.0")
}
