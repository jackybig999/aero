// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"strings"
	"testing"
)

// TestBuildConsoleCmdLine 守护 Windows 新窗口命令行：&& 留在 /k 的引号段内，路径整段加引号，标题元字符被替换。
func TestBuildConsoleCmdLine(t *testing.T) {
	cases := []struct {
		name    string
		title   string
		path    string
		want    string
		wantErr bool
	}{
		{
			name:  "终端只设标题",
			title: "Terminal [AERO OS Proxy: 127.0.0.1:9457]",
			want:  `cmd.exe /d /v:off /s /k "title Terminal [AERO OS Proxy: 127.0.0.1:9457]"`,
		},
		{
			name:  "普通路径",
			title: "Claude [AERO OS Proxy: 127.0.0.1:9457]",
			path:  `C:\Users\a\AppData\Roaming\npm\claude.cmd`,
			want:  `cmd.exe /d /v:off /s /k "title Claude [AERO OS Proxy: 127.0.0.1:9457] && "C:\Users\a\AppData\Roaming\npm\claude.cmd""`,
		},
		{
			name:  "带空格的路径",
			title: "Claude",
			path:  `C:\Program Files\Claude Code\claude.exe`,
			want:  `cmd.exe /d /v:off /s /k "title Claude && "C:\Program Files\Claude Code\claude.exe""`,
		},
		{
			name:  "含 & ^ 括号的路径保持字面量",
			title: "Claude",
			path:  `D:\R&D (x86)\a^b\claude.exe`,
			want:  `cmd.exe /d /v:off /s /k "title Claude && "D:\R&D (x86)\a^b\claude.exe""`,
		},
		{
			name:  "路径含感叹号（/v:off 关闭延迟展开，按字面）",
			title: "Claude",
			path:  `C:\Tools!x\claude.exe`,
			want:  `cmd.exe /d /v:off /s /k "title Claude && "C:\Tools!x\claude.exe""`,
		},
		{
			name:  "标题里的 cmd 元字符被替换",
			title: `Claude [AERO OS Proxy: a&b|c<d>e^f"g%h!i(j)k` + "\n",
			path:  `C:\claude.exe`,
			want:  `cmd.exe /d /v:off /s /k "title Claude [AERO OS Proxy: a_b_c_d_e_f_g_h_i_j_k_ && "C:\claude.exe""`,
		},
		{
			name:    "路径含引号拒绝",
			title:   "Claude",
			path:    `C:\a"b\claude.exe`,
			wantErr: true,
		},
		{
			name:    "路径含百分号拒绝",
			title:   "Claude",
			path:    `C:\%PATH%\claude.exe`,
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildConsoleCmdLine(tc.title, tc.path)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("应拒绝，实际得到 %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("意外错误: %v", err)
			}
			if got != tc.want {
				t.Fatalf("命令行不符\n got: %s\nwant: %s", got, tc.want)
			}
			// /s 去掉首尾引号后，&& 之前只能有标题（引号外），路径必须整段在引号内
			inner := strings.TrimSuffix(strings.TrimPrefix(got, `cmd.exe /d /v:off /s /k "`), `"`)
			if before, _, ok := strings.Cut(inner, " && "); ok {
				if strings.ContainsAny(before, cmdTitleUnsafe) {
					t.Fatalf("标题段含未处理的元字符: %q", before)
				}
			}
		})
	}
}
