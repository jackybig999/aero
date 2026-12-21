// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// Package egressguard 是源码级守卫（ADR-0033 §6，2.2.0-A5）：服务端的拨号路径不认识 WARP、不硬编码域名/CIDR 名单，
// 经代理的出站拨号前必须经过统一的目的地址检查。黑盒测试，只读源码，不 import 任何 internal 包。
package egressguard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const edgeDir = "internal/edge"

// 拨号路径相关的源文件（相对 internal/edge）：出站选择、拨号、目的地址 ACL、TUN/NAT 转发、QUIC 数据面。
// 这些文件的标识符与字符串字面量里不得出现 "warp"（注释不算）。
var dialFiles = []string{"limit.go", "egress_router.go", "quic.go", "dest_acl.go", "global_tunnel_reader.go", "nat_linux.go", "nat_other.go", "icmp_echo.go"}

// 允许出现 warp 标识的文件（兼容别名、管理面、配置迁移、纯净度检测）。新增文件默认不在白名单里。
var warpAllowed = map[string]bool{
	"egress_compat.go": true, "egress_config.go": true, "egress_admin.go": true, "egress_cli.go": true,
	"configcli.go": true, "console.go": true, "remote_admin.go": true, "serve.go": true, "purity.go": true,
}

// 不得出现在拨号文件里的硬编码名单：CIDR 字面量、常见域名后缀的域名字面量。
var (
	cidrRe   = regexp.MustCompile(`^[0-9a-fA-F:.]+/\d{1,3}$`)
	domainRe = regexp.MustCompile(`(?i)^[a-z0-9][a-z0-9-]*(\.[a-z0-9-]+)*\.(com|net|org|io|ai|dev|cn|xyz|app|co|me|sh|so|tv|cc)$`)
)

// 直接调用 SOCKS 拨号函数的位置：只有出站路由器（带检查）与纯净度检测（探测本机插件，固定地址）。
var socksDialers = map[string]bool{"dialViaSOCKS5": true, "dialUDPViaSOCKS5": true, "dialSocks": true, "dialSocksUDP": true}

// 这些函数可以不经 checkTarget 拨号 socks 出站，并写明原因：探测目标是常量公网地址，不来自用户。
var checkExempt = map[string]string{"probeOnce": "端到端探测，目标是常量 egressProbeTarget"}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("找不到仓库根目录: %v", err)
	}
	return root
}

func parse(t *testing.T, root, name string) (*token.FileSet, *ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(root, edgeDir, name), nil, 0)
	if err != nil {
		t.Fatalf("解析 %s: %v", name, err)
	}
	return fset, f
}

// warpTokens 返回文件里含 warp 的标识符与字符串字面量（不含注释）。
func warpTokens(f *ast.File) []string {
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			if strings.Contains(strings.ToLower(x.Name), "warp") {
				out = append(out, x.Name)
			}
		case *ast.BasicLit:
			if x.Kind == token.STRING && strings.Contains(strings.ToLower(x.Value), "warp") {
				out = append(out, x.Value)
			}
		}
		return true
	})
	return out
}

// 拨号路径里没有 warp 标识：服务端只认识“出站”，WARP 只是 egress.json 里的一个名字。
func TestDialPathDoesNotKnowWarp(t *testing.T) {
	root := repoRoot(t)
	scanned := 0
	for _, name := range dialFiles {
		if _, err := os.Stat(filepath.Join(root, edgeDir, name)); err != nil {
			continue // 平台专用文件可能不存在
		}
		scanned++
		_, f := parse(t, root, name)
		if toks := warpTokens(f); len(toks) > 0 {
			t.Errorf("%s 的标识符/字符串里出现 warp：%v（拨号路径只认出站 tag 与类型；兼容别名放在 egress_compat.go）", name, toks)
		}
	}
	if scanned < 4 {
		t.Fatalf("只扫描到 %d 个拨号文件，目录或文件名有变", scanned)
	}
	// 自检：探测器本身有效——兼容别名文件里确实有 warp 标识
	if _, f := parse(t, root, "egress_compat.go"); len(warpTokens(f)) == 0 {
		t.Fatal("自检失败：egress_compat.go 里应当有 warp 标识，探测器可能失效")
	}
}

// 新文件默认不得出现 warp 标识：要么放进兼容别名/管理面文件，要么显式加入白名单并说明理由。
func TestWarpIdentifiersOnlyInAllowedFiles(t *testing.T) {
	root := repoRoot(t)
	ents, err := os.ReadDir(filepath.Join(root, edgeDir))
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || warpAllowed[name] {
			continue
		}
		checked++
		_, f := parse(t, root, name)
		if toks := warpTokens(f); len(toks) > 0 {
			t.Errorf("%s 出现 warp 标识 %v：不在白名单（%s）里。把代码挪到兼容别名/管理面文件，或在本测试的 warpAllowed 里列出并写明理由", name, toks, edgeDir)
		}
	}
	if checked < 20 {
		t.Fatalf("只检查了 %d 个文件，目录有变", checked)
	}
}

// 出站选择相关文件里不得硬编码域名或 CIDR 名单（旧的 AI 域名/Google CIDR 名单已删除；以后路由规则走配置，不写进代码）。
// dest_acl.go（SSRF 拒绝名单）、nat_linux.go 与 quic.go（隧道地址池）里的 CIDR 是安全策略与网络规划，不属于“按目的地选出站”，不在扫描范围。
func TestNoHardcodedDomainOrCIDRListsInRoutingFiles(t *testing.T) {
	root := repoRoot(t)
	for _, name := range []string{"egress_config.go", "egress_router.go", "egress_admin.go", "limit.go"} {
		if _, err := os.Stat(filepath.Join(root, edgeDir, name)); err != nil {
			continue
		}
		fset, f := parse(t, root, name)
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			if cidrRe.MatchString(s) || domainRe.MatchString(s) {
				t.Errorf("%s: 硬编码的域名/CIDR 字面量 %q（路由名单不得写进拨号代码）", fset.Position(lit.Pos()), s)
			}
			return true
		})
	}
}

// socks 出站拨号前必须经统一的目的地址检查：出站路由器里每个调用 dialSocks/dialSocksUDP 的函数都要同时调用 checkTarget
// （checkExempt 里的函数除外）；其他文件不得直接调用 SOCKS 拨号函数（purity.go 探测本机插件除外）。
func TestSocksDialRequiresTargetCheck(t *testing.T) {
	root := repoRoot(t)
	seenDial := 0
	_, f := parse(t, root, "egress_router.go")
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		dials, checks := false, false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				switch fun := c.Fun.(type) {
				case *ast.SelectorExpr:
					if socksDialers[fun.Sel.Name] {
						dials = true
					}
					if fun.Sel.Name == "checkTarget" {
						checks = true
					}
				case *ast.Ident:
					if socksDialers[fun.Name] {
						dials = true
					}
				}
			}
			return true
		})
		if dials {
			seenDial++
			if _, exempt := checkExempt[fn.Name.Name]; !checks && !exempt {
				t.Errorf("egress_router.go: %s 拨号 socks 出站却没有调用 checkTarget（统一目的地址检查）", fn.Name.Name)
			}
		}
	}
	if seenDial < 3 {
		t.Fatalf("只发现 %d 个 socks 拨号函数（应有 DialTCP、DialUDPOutbound、probeOnce），解析或命名有变", seenDial)
	}

	ents, _ := os.ReadDir(filepath.Join(root, edgeDir))
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "egress_router.go" || name == "limit.go" || name == "purity.go" {
			continue
		}
		fset, f := parse(t, root, name)
		ast.Inspect(f, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				fun := ""
				switch x := c.Fun.(type) {
				case *ast.Ident:
					fun = x.Name
				case *ast.SelectorExpr:
					fun = x.Sel.Name
				}
				if socksDialers[fun] {
					t.Errorf("%s: 直接调用 %s——经代理的出站必须通过 egressRouter（含统一目的地址检查）", fset.Position(c.Pos()), fun)
				}
			}
			return true
		})
	}
}
