// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// 浏览器模块边界检查（ADR-0020“模块布局”）：
//  1. browser_* 文件不得引用 desk 里非 browser_* 文件声明的标识符；
//  2. 非 browser_* 文件只能引用 browser_api.go 声明的标识符。
// 同包没有编译器级隔离，这里用 go/types 解析标识符的声明位置来检查。

const (
	browserFilePrefix = "browser_"
	browserAPIFile    = "browser_api.go"
)

func isBrowserFile(name string) bool {
	return strings.HasPrefix(filepath.Base(name), browserFilePrefix)
}

// fakeImporter 对任何导入返回空的、已完成的包：只需要解析本包标识符，不需要外部包的类型信息。
type fakeImporter struct{ pkgs map[string]*types.Package }

func (f fakeImporter) Import(path string) (*types.Package, error) {
	if p, ok := f.pkgs[path]; ok {
		return p, nil
	}
	name := path
	if i := strings.LastIndex(path, "/"); i >= 0 {
		name = path[i+1:]
	}
	p := types.NewPackage(path, name)
	p.MarkComplete()
	f.pkgs[path] = p
	return p, nil
}

// checkBrowserBoundary 检查一组源文件（文件名 -> 源码）的边界，返回按字典序排列的违规描述。
func checkBrowserBoundary(files map[string]string) ([]string, error) {
	fset := token.NewFileSet()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var parsed []*ast.File
	for _, n := range names {
		f, err := parser.ParseFile(fset, n, files[n], parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("解析 %s: %w", n, err)
		}
		parsed = append(parsed, f)
	}
	info := &types.Info{
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	conf := types.Config{
		Importer:    fakeImporter{pkgs: map[string]*types.Package{}},
		Error:       func(error) {}, // 外部包类型缺失产生的错误忽略，标识符解析不受影响
		FakeImportC: true,
	}
	pkg, _ := conf.Check("desk", fset, parsed, info)

	var out []string
	for _, f := range parsed {
		useFile := fset.Position(f.Pos()).Filename
		fromBrowser := isBrowserFile(useFile)
		ast.Inspect(f, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			obj := info.Uses[id]
			if obj == nil || obj.Pkg() != pkg || !obj.Pos().IsValid() {
				return true
			}
			declFile := fset.Position(obj.Pos()).Filename
			if declFile == useFile {
				return true
			}
			declBrowser := isBrowserFile(declFile)
			switch {
			case fromBrowser && !declBrowser:
				out = append(out, fmt.Sprintf("%s:%d 浏览器模块引用了 desk 其他部分的 %s（声明于 %s）；应改为经 BrowserPorts 注入",
					filepath.Base(useFile), fset.Position(id.Pos()).Line, id.Name, filepath.Base(declFile)))
			case !fromBrowser && declBrowser && filepath.Base(declFile) != browserAPIFile:
				out = append(out, fmt.Sprintf("%s:%d desk 其他部分引用了浏览器模块内部的 %s（声明于 %s）；只能引用 %s",
					filepath.Base(useFile), fset.Position(id.Pos()).Line, id.Name, filepath.Base(declFile), browserAPIFile))
			}
			return true
		})
	}
	sort.Strings(out)
	return out, nil
}

func TestCheckBrowserBoundaryDetects(t *testing.T) {
	files := map[string]string{
		"core.go": `package desk
func Helper() int { return 1 }
type Shared struct{ N int }
func (s Shared) Get() int { return s.N }
`,
		"browser_api.go": `package desk
type BrowserModule struct{ v int }
func NewBrowserModule() *BrowserModule { return &BrowserModule{} }
`,
		"browser_inner.go": `package desk
func innerSecret() int { return 7 }
`,
		// 合规：浏览器文件只引用浏览器文件；非浏览器文件只引用门面
		"ok_user.go": `package desk
func useOK() *BrowserModule { return NewBrowserModule() }
`,
		"browser_ok.go": `package desk
func okInside() int { return innerSecret() }
`,
		// 违规 1：浏览器文件引用 desk 其余标识符（函数、类型、方法、字段）
		"browser_bad.go": `package desk
func bad() int {
	s := Shared{N: 1}
	return Helper() + s.Get() + s.N
}
`,
		// 违规 2：非浏览器文件引用浏览器内部实现
		"core_bad.go": `package desk
func reachIn() int { return innerSecret() }
`,
	}
	got, err := checkBrowserBoundary(files)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(got, "\n")
	for _, want := range []string{
		"browser_bad.go:3 浏览器模块引用了 desk 其他部分的 Shared",
		"浏览器模块引用了 desk 其他部分的 N",
		"浏览器模块引用了 desk 其他部分的 Helper",
		"浏览器模块引用了 desk 其他部分的 Get",
		"core_bad.go:2 desk 其他部分引用了浏览器模块内部的 innerSecret",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("缺少期望的违规: %q\n实际:\n%s", want, joined)
		}
	}
	// 合规文件不应作为“违规发生处”出现（每行以 文件名:行号 开头）
	for _, line := range got {
		for _, okFile := range []string{"ok_user.go:", "browser_ok.go:", "browser_api.go:"} {
			if strings.HasPrefix(line, okFile) {
				t.Errorf("合规文件不应报违规: %s", line)
			}
		}
	}
}

func TestCheckBrowserBoundaryAllowsLocalsAndStdlib(t *testing.T) {
	files := map[string]string{
		"core.go": `package desk
func Helper() int { return 1 }
`,
		// 局部变量与 desk 的顶层标识符同名不算引用；标准库调用不算
		"browser_x.go": `package desk
import "strings"
func x() string {
	Helper := 3
	_ = Helper
	return strings.ToUpper("a")
}
`,
	}
	got, err := checkBrowserBoundary(files)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("不应有违规:\n%s", strings.Join(got, "\n"))
	}
}

// TestBrowserBoundary 检查真实的 internal/desk 包（当前 GOOS 的构建约束）。
func TestBrowserBoundary(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") {
			continue
		}
		// 真实浏览器集成测试要驱动整条启动链路，有意跨越边界，豁免检查（ADR-0020“模块布局”）。
		if strings.HasSuffix(name, "_real_test.go") {
			continue
		}
		// 外部测试包（package desk_test）不在同一个包里，跳过
		if ok, _ := build.Default.MatchFile(".", name); !ok {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(strings.TrimSpace(firstPackageLine(string(b))), "package desk_test") {
			continue
		}
		files[name] = string(b)
	}
	got, err := checkBrowserBoundary(files)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("浏览器模块边界违规（ADR-0020）:\n%s", strings.Join(got, "\n"))
	}
}

// firstPackageLine 返回源码中第一条 package 声明所在行。
func firstPackageLine(src string) string {
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "package ") {
			return line
		}
	}
	return ""
}
