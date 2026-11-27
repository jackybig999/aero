// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeFile(t *testing.T, p string, n int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, make([]byte, n), 0o644); err != nil {
		t.Fatal(err)
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// 清理只删可重新生成的内容：下载暂存、缓存、过期临时目录；Cookie、内核、新的临时目录原样保留；运行中的环境跳过。
func TestCleanStorageRemovesOnlyRegenerableData(t *testing.T) {
	d := t.TempDir()
	writeFile(t, filepath.Join(d, "kernels", ".staging_abc", "package.zip"), 5000)
	writeFile(t, filepath.Join(d, "kernels", "chrome_158", "chrome.exe"), 7000)
	writeFile(t, filepath.Join(d, "profiles", "1", "userdata", "Default", "Cache", "f_000001"), 3000)
	writeFile(t, filepath.Join(d, "profiles", "1", "userdata", "Default", "Code Cache", "js", "x"), 2000)
	writeFile(t, filepath.Join(d, "profiles", "1", "userdata", "Default", "Cookies"), 100)
	writeFile(t, filepath.Join(d, "profiles", "1", "userdata", "Default", "Local Storage", "leveldb", "a"), 100)
	writeFile(t, filepath.Join(d, "profiles", "1", "firefox_profile", "cache2", "entries", "e"), 4000)
	writeFile(t, filepath.Join(d, "profiles", "1", "firefox_profile", "cookies.sqlite"), 100)
	writeFile(t, filepath.Join(d, "profiles", "2", "userdata", "Default", "Cache", "f_000001"), 9000) // 运行中的环境
	writeFile(t, filepath.Join(d, "tmp", "old_dir", "junk"), 6000)
	writeFile(t, filepath.Join(d, "tmp", "new_dir", "live"), 10)
	writeFile(t, filepath.Join(d, "tmp", "session.token"), 10)
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(filepath.Join(d, "tmp", "old_dir"), old, old); err != nil {
		t.Fatal(err)
	}

	rep := GetStorageReport(d)
	if rep.Staging != 5000 || rep.Kernels != 7000 || rep.Reclaimable != 3000+2000+4000+9000 || rep.TmpStale != 6000 {
		t.Fatalf("占用统计不对: %+v", rep)
	}

	// 环境 2 在运行：它的缓存不统计、不清理。
	activeInstancesMu.Lock()
	activeInstances[2] = &ChromeInstance{ProfileID: 2}
	activeInstancesMu.Unlock()
	defer func() { activeInstancesMu.Lock(); delete(activeInstances, 2); activeInstancesMu.Unlock() }()

	// 运行中时不清过期临时目录（浏览器可能还在用）。
	rep = GetStorageReport(d)
	if rep.Reclaimable != 3000+2000+4000 || rep.TmpStale != 0 {
		t.Fatalf("运行中的环境与临时目录不应计入可清理: %+v", rep)
	}
	res := CleanStorage(d)
	if res.FreedBytes != 5000+3000+2000+4000 || res.Skipped != 1 {
		t.Fatalf("清理结果: %+v", res)
	}
	for _, gone := range []string{"kernels/.staging_abc", "profiles/1/userdata/Default/Cache", "profiles/1/userdata/Default/Code Cache", "profiles/1/firefox_profile/cache2"} {
		if exists(filepath.Join(d, filepath.FromSlash(gone))) {
			t.Errorf("应已清理: %s", gone)
		}
	}
	for _, keep := range []string{"kernels/chrome_158/chrome.exe", "profiles/1/userdata/Default/Cookies", "profiles/1/userdata/Default/Local Storage/leveldb/a",
		"profiles/1/firefox_profile/cookies.sqlite", "profiles/2/userdata/Default/Cache/f_000001", "tmp/old_dir/junk", "tmp/new_dir/live", "tmp/session.token"} {
		if !exists(filepath.Join(d, filepath.FromSlash(keep))) {
			t.Errorf("不应被清理: %s", keep)
		}
	}

	// 没有运行中的环境后：过期临时目录才被清，新目录与单个文件仍保留。
	activeInstancesMu.Lock()
	delete(activeInstances, 2)
	activeInstancesMu.Unlock()
	CleanStorage(d)
	if exists(filepath.Join(d, "tmp", "old_dir")) || !exists(filepath.Join(d, "tmp", "new_dir")) || !exists(filepath.Join(d, "tmp", "session.token")) {
		t.Error("只应清掉过期的临时目录")
	}
	if exists(filepath.Join(d, "profiles", "2", "userdata", "Default", "Cache")) {
		t.Error("环境 2 不再运行后其缓存应被清理")
	}
}

// 删除只发生在 dataDir 之内；有内核正在下载时不动暂存。
func TestStorageDeleteSafety(t *testing.T) {
	d, outside := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(outside, "important"), 10)
	if removeWithin(d, outside) != 0 || !exists(filepath.Join(outside, "important")) {
		t.Fatal("dataDir 之外的路径必须拒绝删除")
	}
	writeFile(t, filepath.Join(d, "kernels", ".staging_live", "package.zip"), 100)
	SetKernelProgress("chrome_999", 40)
	defer SetKernelProgress("chrome_999", 0)
	if CleanStorage(d).FreedBytes != 0 || !exists(filepath.Join(d, "kernels", ".staging_live")) {
		t.Error("有内核正在下载时不能清它的暂存")
	}
	SetKernelProgress("chrome_999", 0)
	if SweepStaleDownloads(d) != 100 || exists(filepath.Join(d, "kernels", ".staging_live")) {
		t.Error("启动时应清掉遗留暂存")
	}
}

func TestUIPrefsDefaultsAndValidation(t *testing.T) {
	d := t.TempDir()
	if p := LoadUIPrefs(d); p.Theme != "dark" || p.BrowserTheme != "light" {
		t.Fatalf("默认应是应用暗色、浏览器浅色: %+v", p)
	}
	if _, err := SaveUIPrefs(d, UIPrefs{Theme: "neon", BrowserTheme: "light"}); err == nil {
		t.Error("未知主题应拒绝")
	}
	if _, err := SaveUIPrefs(d, UIPrefs{Theme: "light", BrowserTheme: "x"}); err == nil {
		t.Error("未知浏览器外观应拒绝")
	}
	if _, err := SaveUIPrefs(d, UIPrefs{Theme: "system", BrowserTheme: "system"}); err != nil {
		t.Fatal(err)
	}
	if p := LoadUIPrefs(d); p.Theme != "system" || p.BrowserTheme != "system" {
		t.Errorf("保存后应读回: %+v", p)
	}
	if exists(filepath.Join(d, "ui_prefs.json.tmp")) {
		t.Error("不应留临时文件")
	}
	_ = os.WriteFile(filepath.Join(d, "ui_prefs.json"), []byte("{坏"), 0o600)
	if p := LoadUIPrefs(d); p.Theme != "dark" {
		t.Errorf("文件损坏应回到默认: %+v", p)
	}
}
