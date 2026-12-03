// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"os"
	"path/filepath"
	"runtime"
)

// ensureDataDir 创建应用数据目录并收紧为 0700：里面有数据库、API Key 与各环境的浏览数据，
// 只给当前用户。旧版本建成的是 0755，这里顺手收紧（Windows 上权限位无效果）。
func ensureDataDir(dataDir string) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dataDir, 0o700)
}

// usePortableDirs 让本进程及其子进程（aero-client、浏览器内核）产生的文件都落在应用目录下：
// 日志与数据库本来就在 exe 同目录；这里再把系统临时目录与客户端数据目录指过去，
// 所以 os.TempDir() 的所有用途（会话令牌、图标缓存、内核解压暂存等）都在 data/tmp，
// 客户端的配置、订阅缓存、日志在 data/client。删除应用目录即可清干净，不在系统目录与用户目录留文件。
// 用户显式设置了 AERO_DATA_DIR 时尊重它。必须在创建窗口与启动客户端之前调用。
func usePortableDirs(dataDir string) {
	tmp := filepath.Join(dataDir, "tmp")
	_ = os.MkdirAll(tmp, 0o700)
	// Windows 的 GetTempPath 依次读 TMP、TEMP；其他系统读 TMPDIR。子进程默认继承当前进程环境。
	for _, k := range []string{"TMP", "TEMP", "TMPDIR"} {
		if k == "TMPDIR" && runtime.GOOS == "windows" {
			continue
		}
		_ = os.Setenv(k, tmp)
	}
	if os.Getenv("AERO_DATA_DIR") == "" {
		client := filepath.Join(dataDir, "client")
		_ = os.MkdirAll(client, 0o700)
		_ = os.Setenv("AERO_DATA_DIR", client)
	}
}
