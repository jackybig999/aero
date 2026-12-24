// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// Package logguard 是源码级守卫（2.1.5-B3）：防止日志里重新出现客户端明文源地址。
// 黑盒测试，只读源码，不 import 任何 internal 包。
package logguard

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 扫描范围：会处理客户端连接并写日志的组件（相对仓库根目录）。
var scanDirs = []string{"internal/edge", "internal/sub", "internal/pay", "internal/ops", "cmd/sub", "cmd/edge", "cmd/client"}

// 这些调用的参数会进日志或错误文本。
var logCalls = map[string]bool{
	"Print": true, "Printf": true, "Println": true,
	"Fatal": true, "Fatalf": true, "Fatalln": true,
	"Panic": true, "Panicf": true, "Panicln": true,
	"Errorf": true, "Fprint": true, "Fprintf": true, "Fprintln": true,
	"Infof": true, "Warnf": true, "Debugf": true, "Logf": true,
}

// 这些标识符表示“客户端源地址”，不得直接出现在日志参数里。
var peerNames = map[string]bool{
	"RemoteAddr": true, "ClientIP": true, "clientIP": true, "RemoteIP": true, "remoteIP": true,
}

// 经过脱敏器的包装：Peer(addr) 返回 peer=<hash>，其参数里出现 RemoteAddr 是允许的。
const maskerMethod = "Peer"

type scan struct {
	files        int
	httpServers  int
	maskedPeers  int // 日志参数里经 .Peer(...) 脱敏的调用数（自检用）
	violations   []string
	missingError []string
	seen         map[string]bool
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("找不到仓库根目录（%s 下没有 go.mod）: %v", root, err)
	}
	return root
}

func scanAll(t *testing.T) *scan {
	t.Helper()
	root := repoRoot(t)
	res := &scan{seen: map[string]bool{}}
	fset := token.NewFileSet()
	for _, d := range scanDirs {
		err := filepath.WalkDir(filepath.Join(root, d), func(path string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return fmt.Errorf("解析 %s: %w", filepath.ToSlash(rel), err)
			}
			res.files++
			ast.Inspect(f, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					if sel, ok := x.Fun.(*ast.SelectorExpr); ok && logCalls[sel.Sel.Name] {
						for _, arg := range x.Args {
							checkArg(fset, arg, res)
						}
					}
				case *ast.CompositeLit:
					if isHTTPServer(x.Type) {
						res.httpServers++
						if !hasKey(x, "ErrorLog") {
							res.missingError = append(res.missingError, fset.Position(x.Pos()).String())
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("扫描 %s: %v", d, err)
		}
	}
	return res
}

// checkArg 递归检查日志参数；遇到 .Peer(...) 脱敏调用不再深入。
func (r *scan) violate(msg string) {
	if !r.seen[msg] {
		r.seen[msg] = true
		r.violations = append(r.violations, msg)
	}
}

func checkArg(fset *token.FileSet, arg ast.Expr, res *scan) {
	ast.Inspect(arg, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == maskerMethod {
				res.maskedPeers++
				return false
			}
		case *ast.SelectorExpr:
			if peerNames[x.Sel.Name] {
				res.violate(fset.Position(x.Sel.Pos()).String() + ": 日志参数直接使用 " + x.Sel.Name)
			}
		case *ast.Ident:
			if peerNames[x.Name] {
				res.violate(fset.Position(x.Pos()).String() + ": 日志参数直接使用 " + x.Name)
			}
		}
		return true
	})
}

func isHTTPServer(t ast.Expr) bool {
	sel, ok := t.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Server" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == "http"
}

func hasKey(lit *ast.CompositeLit, key string) bool {
	for _, el := range lit.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == key {
				return true
			}
		}
	}
	return false
}

// 日志参数里不得直接出现客户端源地址；每个 http.Server 必须设置脱敏的 ErrorLog。
// 静态扫描的已知盲区（审核时已逐一核对当前代码均不涉及）：经中间变量再打日志、Sprintf 先拼后打、slog、
// new(http.Server) 与值变量构造的 http.Server。新增这类写法时请同时扩展本守卫。
func TestNoPlainPeerAddressInLogs(t *testing.T) {
	res := scanAll(t)
	// 自检：扫描器必须真的扫到了东西，否则守卫形同虚设
	if res.files < 50 {
		t.Fatalf("只扫描到 %d 个源文件，目录或解析有问题", res.files)
	}
	if res.httpServers < 3 {
		t.Fatalf("只发现 %d 个 http.Server 字面量（应至少有 edge、中台、客户端本地 API 各一个）", res.httpServers)
	}
	if res.maskedPeers < 1 {
		t.Fatal("没有发现经 .Peer(...) 脱敏的日志调用（QSTAT 应该有一处）")
	}
	for _, v := range res.violations {
		t.Errorf("%s（改用 peerLog.Peer(addr) 或不要记录源地址；确需例外请在本测试里显式列出并写明理由）", v)
	}
	for _, p := range res.missingError {
		t.Errorf("%s: http.Server 没有设置 ErrorLog（net/http 的错误日志会带客户端源地址）", p)
	}
}
