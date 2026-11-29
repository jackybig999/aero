// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// 内核预热：浏览器第一次启动慢，大头是冷读几百 MB 的主程序与动态库——磁盘缓存是冷的，
// Windows 还要对每个首次读取的文件做一次实时扫描。这里在后台把最大的几个文件读一遍（读完即丢），
// 让这些耗时与出站准备、出口探测重叠，或者在下载刚完成时就扫完，真正启动时直接命中缓存。
// 只读内核目录里的文件，不写任何东西。

const (
	warmMaxFiles   = 8                // 每个内核目录最多预热的文件数（取最大的）
	warmMinSize    = 4 << 20          // 小于 4 MiB 的文件不值得读
	warmWorkers    = 3                // 并行读取的协程数
	warmRecentSpan = 10 * time.Minute // 同一目录在这段时间内预热过就不再重复
)

var (
	warmMu   sync.Mutex
	warmSeen = map[string]time.Time{}
)

// warmKernelDir 在调用方的协程里预热 dir（调用方通常 go 出去）；近期预热过则直接返回。
func warmKernelDir(dir string) {
	if dir == "" {
		return
	}
	warmMu.Lock()
	if t, ok := warmSeen[dir]; ok && time.Since(t) < warmRecentSpan {
		warmMu.Unlock()
		return
	}
	warmSeen[dir] = time.Now()
	warmMu.Unlock()

	type fileInfo struct {
		path string
		size int64
	}
	var files []fileInfo
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil // 读不了的条目跳过，预热只是尽力而为
		}
		if fi, ierr := d.Info(); ierr == nil && fi.Size() >= warmMinSize {
			files = append(files, fileInfo{p, fi.Size()})
		}
		return nil
	})
	sort.Slice(files, func(i, j int) bool { return files[i].size > files[j].size })
	if len(files) > warmMaxFiles {
		files = files[:warmMaxFiles]
	}
	if len(files) == 0 {
		return
	}

	t0 := time.Now()
	jobs := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < min(warmWorkers, len(files)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 1<<20)
			for p := range jobs {
				f, err := os.Open(p)
				if err != nil {
					continue
				}
				for { // 只为把内容读进系统缓存；读失败不影响启动
					if _, rerr := f.Read(buf); rerr != nil {
						break // io.EOF 或读错误都结束这个文件
					}
				}
				f.Close()
			}
		}()
	}
	for _, f := range files {
		jobs <- f.path
	}
	close(jobs)
	wg.Wait()
	log.Printf("[KERNEL-WARM] 已预热 %s 的 %d 个大文件，用时 %dms", filepath.Base(dir), len(files), time.Since(t0).Milliseconds())
}
