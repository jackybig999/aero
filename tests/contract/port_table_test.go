// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package contract

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
)

// intSlice 从源文件里读出包级变量 name 的整数切片字面量。
func intSlice(t *testing.T, path, name string) []int {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []int
	ast.Inspect(f, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, id := range spec.Names {
			if id.Name != name || i >= len(spec.Values) {
				continue
			}
			lit, ok := spec.Values[i].(*ast.CompositeLit)
			if !ok {
				t.Fatalf("%s: %s 不是切片字面量", path, name)
			}
			for _, el := range lit.Elts {
				b, ok := el.(*ast.BasicLit)
				if !ok {
					t.Fatalf("%s: %s 含非字面量元素", path, name)
				}
				v, err := strconv.Atoi(b.Value)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, v)
			}
		}
		return true
	})
	if len(out) == 0 {
		t.Fatalf("%s: 没找到 %s", path, name)
	}
	return out
}

// 端口表是跨组件契约（ADR-0005、ADR-0034）：客户端、节点、中台三份必须与固定表一致。
func TestPortTablesAgree(t *testing.T) {
	alt := []int{2083, 2087, 8443, 2053, 2096, 10443, 24443, 34443, 44443}
	for _, c := range []struct {
		path, name string
		want       []int
	}{
		{"internal/client/ports.go", "StandardCandidatePorts", alt},
		{"internal/edge/ports.go", "StandardCandidatePorts", alt},
		{"internal/ops/edge_client.go", "edgeCandidatePorts", append([]int{443}, alt...)},
	} {
		if got := intSlice(t, filepath.Join("..", "..", filepath.FromSlash(c.path)), c.name); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %s = %v, want %v", c.path, c.name, got, c.want)
		}
	}
}
