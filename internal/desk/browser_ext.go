// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"fmt"
	"os"
	"path/filepath"
)

// 内嵌注入扩展（ADR-0020 决定 4，2026-11-27 实测后修订）。
//
// 只靠 CDP 有一个缺口：用户从链接、window.open 打开的新标签页，首个文档在会话接管之前已经提交，
// addScriptToEvaluateOnNewDocument 与 Runtime.evaluate 都补不上（Chromium 156 实测，首个文档是真实值，同标签页随后的导航才被注入）。
// 浏览器自己管理的扩展内容脚本（world: MAIN、document_start）没有这个竞态，覆盖每一个文档。
// 所以：扩展负责页面与 iframe 的每个文档，CDP 负责 Worker、引擎层覆写（时区、语言、UA、Client Hints）与之后的文档；
// 脚本自带幂等标记，两处都执行也只补丁一次。
//
// 扩展只对 Chrome for Testing / Chromium 有效：Chrome 137 起正式版忽略 --load-extension，
// 所以指纹环境不再回退到本机安装的 Chrome（ADR-0020 决定 3）。

const browserExtDirName = "aero_fp_ext"

// browserWriteInjectionExtension 在 userDataDir 下生成（覆盖）扩展目录，返回目录路径。
func browserWriteInjectionExtension(userDataDir, script string) (string, error) {
	dir := filepath.Join(userDataDir, browserExtDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	manifest := `{
  "manifest_version": 3,
  "name": "Aero Environment",
  "version": "1.0.0",
  "description": "Aero environment consistency",
  "content_scripts": [
    {
      "matches": ["<all_urls>"],
      "js": ["content.js"],
      "run_at": "document_start",
      "all_frames": true,
      "match_about_blank": true,
      "match_origin_as_fallback": true,
      "world": "MAIN"
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		return "", fmt.Errorf("写扩展清单失败: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "content.js"), []byte(script), 0o600); err != nil {
		return "", fmt.Errorf("写扩展脚本失败: %w", err)
	}
	return dir, nil
}
