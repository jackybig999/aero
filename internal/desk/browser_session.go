// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// 会话是否已经保存：已有会话的环境启动时只恢复它，不再额外打开起始页或自定义启动页
// （否则 Firefox 会“恢复会话 + 再开一页”，每启动一次多一页；Chrome 的自定义页会顶掉上次的标签页）。

// browserSessionMinBytes 是认定“确有内容”的最小文件大小：Chrome 的空会话文件只有几个字节的头。
const browserSessionMinBytes = 64

func browserFileHasContent(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir() && fi.Size() > browserSessionMinBytes
}

// browserHasSession 判断该环境的浏览器数据目录里是否已有可恢复的会话。kernelType 为 firefox 看 Firefox 的会话备份，其余按 Chrome。
func browserHasSession(dataDir string, profileID int64, kernelType string) bool {
	base := filepath.Join(dataDir, "profiles", strconv.FormatInt(profileID, 10))
	if strings.EqualFold(kernelType, "firefox") {
		prof := filepath.Join(base, "firefox_profile")
		for _, f := range []string{
			filepath.Join("sessionstore-backups", "recovery.jsonlz4"),
			filepath.Join("sessionstore-backups", "recovery.baklz4"),
			filepath.Join("sessionstore-backups", "previous.jsonlz4"),
			"sessionstore.jsonlz4",
		} {
			if browserFileHasContent(filepath.Join(prof, f)) {
				return true
			}
		}
		return false
	}
	def := filepath.Join(base, "userdata", "Default")
	if entries, err := os.ReadDir(filepath.Join(def, "Sessions")); err == nil {
		for _, e := range entries {
			n := e.Name()
			if (strings.HasPrefix(n, "Session_") || strings.HasPrefix(n, "Tabs_")) && browserFileHasContent(filepath.Join(def, "Sessions", n)) {
				return true
			}
		}
	}
	return browserFileHasContent(filepath.Join(def, "Current Session")) || browserFileHasContent(filepath.Join(def, "Last Session"))
}
