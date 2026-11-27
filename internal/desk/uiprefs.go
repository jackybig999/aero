// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// 界面偏好：应用主题与浏览器外观。存成 data/ui_prefs.json（后端在启动浏览器时要读浏览器外观，所以不放前端本地存储）。

// UIPrefs 是界面偏好。
type UIPrefs struct {
	Theme        string `json:"theme"`         // dark | light | system（应用界面）
	BrowserTheme string `json:"browser_theme"` // light | dark | system（环境里的浏览器；system 即不加载 Aero 主题，跟随系统）
}

var uiPrefsMu sync.Mutex

func (p *UIPrefs) normalize() {
	switch p.Theme {
	case "dark", "light", "system":
	default:
		p.Theme = "dark"
	}
	switch p.BrowserTheme {
	case "light", "dark", "system":
	default:
		p.BrowserTheme = "light"
	}
}

// LoadUIPrefs 读取偏好；文件不存在或损坏时返回默认值（应用暗色、浏览器浅色）。
func LoadUIPrefs(dataDir string) UIPrefs {
	uiPrefsMu.Lock()
	defer uiPrefsMu.Unlock()
	var p UIPrefs
	if b, err := os.ReadFile(filepath.Join(dataDir, "ui_prefs.json")); err == nil {
		_ = json.Unmarshal(b, &p) // 损坏就用默认值
	}
	p.normalize()
	return p
}

// SaveUIPrefs 校验并保存偏好（临时文件 + 重命名，避免写一半）。
func SaveUIPrefs(dataDir string, p UIPrefs) (UIPrefs, error) {
	switch p.Theme {
	case "dark", "light", "system":
	default:
		return UIPrefs{}, errors.New("未知的应用主题: " + p.Theme)
	}
	switch p.BrowserTheme {
	case "light", "dark", "system":
	default:
		return UIPrefs{}, errors.New("未知的浏览器外观: " + p.BrowserTheme)
	}
	uiPrefsMu.Lock()
	defer uiPrefsMu.Unlock()
	b, _ := json.MarshalIndent(p, "", "  ") // 固定结构
	tmp := filepath.Join(dataDir, "ui_prefs.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return UIPrefs{}, err
	}
	if err := os.Rename(tmp, filepath.Join(dataDir, "ui_prefs.json")); err != nil {
		_ = os.Remove(tmp) // 失败则不留临时文件
		return UIPrefs{}, err
	}
	return p, nil
}
