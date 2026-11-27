// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// 存储：占用统计与清理，目标是不在应用目录里留垃圾。
// 所有删除都只发生在 dataDir 之内（pathWithin 校验），只删可重新生成的内容：下载暂存、浏览器缓存、过期临时目录。
// 绝不碰 Cookie、登录状态、本地存储、书签、数据库、已下载的内核。

// chromeCachePaths 是 Chromium 用户数据目录里可安全删除的缓存（相对 userdata）。
var chromeCachePaths = []string{
	"Default/Cache", "Default/Code Cache", "Default/GPUCache", "Default/DawnGraphiteCache", "Default/DawnWebGPUCache",
	"Default/Service Worker/CacheStorage", "Default/Service Worker/ScriptCache", "Default/Media Cache",
	"GrShaderCache", "GraphiteDawnCache", "ShaderCache", "component_crx_cache", "extensions_crx_cache",
	"Crashpad/reports", "BrowserMetrics", "optimization_guide_model_store",
}

// firefoxCachePaths 是 Firefox profile 里可安全删除的缓存（相对 profile）。
var firefoxCachePaths = []string{"cache2", "startupCache", "thumbnails", "crashes", "minidumps", "datareporting", "saved-telemetry-pings", "shader-cache"}

// dirSize 返回目录总字节数；不存在返回 0。
func dirSize(root string) int64 {
	var n int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // 个别文件读不了不影响统计
		}
		if !d.IsDir() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

// removeWithin 在 base 之内删除 target（不在 base 之内则拒绝）；返回释放的字节数。
func removeWithin(base, target string) int64 {
	if !pathWithin(base, target) {
		log.Printf("[CLEAN] 拒绝删除 dataDir 之外的路径: %s", target)
		return 0
	}
	n := dirSize(target)
	if fi, err := os.Stat(target); err == nil && !fi.IsDir() {
		n = fi.Size()
	}
	if err := os.RemoveAll(target); err != nil {
		log.Printf("[CLEAN] 删除失败 %s: %v", target, err)
		return 0
	}
	return n
}

// SweepStaleDownloads 清理遗留的下载暂存目录（.staging_*）。进程启动时调用：此刻不会有下载在进行，
// 之前被中断（关窗口、崩溃、断电）的下载会留下几百 MB 的半截包。返回释放的字节数。
func SweepStaleDownloads(dataDir string) int64 {
	kernels := filepath.Join(dataDir, "kernels")
	entries, err := os.ReadDir(kernels)
	if err != nil {
		return 0
	}
	var freed int64
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), ".staging_") {
			freed += removeWithin(dataDir, filepath.Join(kernels, e.Name()))
		}
	}
	if freed > 0 {
		log.Printf("[CLEAN] 清理了遗留的下载暂存目录，释放 %.1f MB", float64(freed)/(1<<20))
	}
	return freed
}

// trimCaches 删除 root 下的 rel 列表里存在的缓存目录；返回释放的字节数。
func trimCaches(dataDir, root string, rel []string) int64 {
	var freed int64
	for _, r := range rel {
		p := filepath.Join(root, filepath.FromSlash(r))
		if _, err := os.Stat(p); err == nil {
			freed += removeWithin(dataDir, p)
		}
	}
	return freed
}

// TrimProfileCaches 清理一个环境的浏览器缓存（环境退出后调用）；不动 Cookie 与本地存储。
func TrimProfileCaches(dataDir string, profileID int64) int64 {
	base := filepath.Join(dataDir, "profiles", strconv.FormatInt(profileID, 10))
	return trimCaches(dataDir, filepath.Join(base, "userdata"), chromeCachePaths) +
		trimCaches(dataDir, filepath.Join(base, "firefox_profile"), firefoxCachePaths)
}

// StorageReport 是应用目录的占用情况（字节）。
type StorageReport struct {
	Kernels      int64 `json:"kernels"`       // 已下载的浏览器内核
	Profiles     int64 `json:"profiles"`      // 所有环境的数据（含缓存）
	Reclaimable  int64 `json:"reclaimable"`   // 其中可清理的缓存
	Staging      int64 `json:"staging"`       // 下载暂存（中间文件）
	Tmp          int64 `json:"tmp"`           // data/tmp
	TmpStale     int64 `json:"tmp_stale"`     // 其中可清理的过期临时目录
	Total        int64 `json:"total"`         // dataDir 总占用
	CleanableAll int64 `json:"cleanable_all"` // 一键清理预计释放
}

// runningProfileIDs 返回正在运行的环境 ID。
func runningProfileIDs() map[int64]bool {
	ids := map[int64]bool{}
	activeInstancesMu.RLock()
	for id := range activeInstances {
		ids[id] = true
	}
	activeInstancesMu.RUnlock()
	activeFirefoxMu.RLock()
	for id := range activeFirefox {
		ids[id] = true
	}
	activeFirefoxMu.RUnlock()
	activeSafariMu.RLock()
	for id := range activeSafari {
		ids[id] = true
	}
	activeSafariMu.RUnlock()
	return ids
}

// staleTmpDirs 返回 data/tmp 下超过一天没动过的子目录（浏览器与解压留下的临时目录）。
// 只看目录，不碰文件（会话令牌等小文件仍在使用）。
func staleTmpDirs(dataDir string) []string {
	tmp := filepath.Join(dataDir, "tmp")
	entries, err := os.ReadDir(tmp)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > 24*time.Hour {
			out = append(out, filepath.Join(tmp, e.Name()))
		}
	}
	return out
}

// cacheTargets 列出一个环境里可清理的缓存目录的绝对路径。
func cacheTargets(dataDir string, id int64) []string {
	base := filepath.Join(dataDir, "profiles", strconv.FormatInt(id, 10))
	var out []string
	for _, c := range []struct {
		root string
		rel  []string
	}{{filepath.Join(base, "userdata"), chromeCachePaths}, {filepath.Join(base, "firefox_profile"), firefoxCachePaths}} {
		for _, r := range c.rel {
			p := filepath.Join(c.root, filepath.FromSlash(r))
			if _, err := os.Stat(p); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

// GetStorageReport 统计各部分占用；目录很大时较慢，调用方应在后台线程调用。
func GetStorageReport(dataDir string) StorageReport {
	var r StorageReport
	kernels := filepath.Join(dataDir, "kernels")
	if entries, err := os.ReadDir(kernels); err == nil {
		for _, e := range entries {
			sz := dirSize(filepath.Join(kernels, e.Name()))
			if e.IsDir() && strings.HasPrefix(e.Name(), ".staging_") {
				r.Staging += sz
			} else {
				r.Kernels += sz
			}
		}
	}
	profiles := filepath.Join(dataDir, "profiles")
	r.Profiles = dirSize(profiles)
	if entries, err := os.ReadDir(profiles); err == nil && len(entries) > 0 {
		running := runningProfileIDs()
		for _, e := range entries {
			id, err := strconv.ParseInt(e.Name(), 10, 64)
			if err != nil || running[id] {
				continue // 运行中的环境缓存不统计、不清理
			}
			for _, p := range cacheTargets(dataDir, id) {
				r.Reclaimable += dirSize(p)
			}
		}
	}
	r.Tmp = dirSize(filepath.Join(dataDir, "tmp"))
	if len(runningProfileIDs()) == 0 {
		for _, d := range staleTmpDirs(dataDir) {
			r.TmpStale += dirSize(d)
		}
	}
	r.Total = dirSize(dataDir)
	r.CleanableAll = r.Staging + r.Reclaimable + r.TmpStale
	return r
}

// CleanStorageResult 是一次清理的结果。
type CleanStorageResult struct {
	FreedBytes int64 `json:"freed_bytes"`
	Skipped    int   `json:"skipped"` // 因环境正在运行而跳过的环境数
}

// CleanStorage 清理可重新生成的内容：下载暂存、未运行环境的浏览器缓存、过期临时目录。
// 运行中的环境一律跳过；不碰 Cookie、登录状态、本地存储、数据库与已下载的内核。
func CleanStorage(dataDir string) CleanStorageResult {
	var res CleanStorageResult
	res.FreedBytes += SweepStaleDownloadsAny(dataDir)
	running := runningProfileIDs()
	if entries, err := os.ReadDir(filepath.Join(dataDir, "profiles")); err == nil {
		for _, e := range entries {
			id, err := strconv.ParseInt(e.Name(), 10, 64)
			if err != nil {
				continue
			}
			if running[id] {
				res.Skipped++
				continue
			}
			res.FreedBytes += TrimProfileCaches(dataDir, id)
		}
	}
	if len(running) == 0 {
		for _, d := range staleTmpDirs(dataDir) {
			res.FreedBytes += removeWithin(dataDir, d)
		}
	}
	log.Printf("[CLEAN] 一键清理完成，释放 %.1f MB（跳过运行中的环境 %d 个）", float64(res.FreedBytes)/(1<<20), res.Skipped)
	return res
}

// SweepStaleDownloadsAny 同 SweepStaleDownloads；手动清理时若有内核正在下载则不动它的暂存。
func SweepStaleDownloadsAny(dataDir string) int64 {
	if kernelDownloadsActive() {
		return 0
	}
	return SweepStaleDownloads(dataDir)
}

// kernelDownloadsActive 报告是否有内核正在下载或解压（进度在 0~100 之间）。
func kernelDownloadsActive() bool {
	kernelProgressMu.RLock()
	defer kernelProgressMu.RUnlock()
	for _, p := range kernelProgressMap {
		if p > 0 && p < 100 {
			return true
		}
	}
	return false
}
