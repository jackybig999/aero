// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// Package contract 放跨组件的契约检查（只读 api/testdata 与源文件，不 import 任何组件包）。
package contract

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// targetEnv 打开后，尚未实现的目标行为也按失败处理（用来复现现有缺陷）。
const targetEnv = "AERO_CONTRACT_TARGET"

// “主机:端口”：冒号后是数字，之后到结尾、路径、查询或片段。
var hostPort = regexp.MustCompile(`[A-Za-z0-9\]-]:[0-9]{1,5}($|[/?#])`)

// portLeaks 返回订阅文档里出现端口的位置（ADR-0034 裁决 1：订阅任何时候不显示端口）。
func portLeaks(v any, at string) []string {
	var out []string
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			switch strings.ToLower(k) {
			case "port", "ports", "alt_ports", "altports":
				out = append(out, at+"."+k)
				continue
			}
			out = append(out, portLeaks(child, at+"."+k)...)
		}
	case []any:
		for i, child := range x {
			out = append(out, portLeaks(child, fmt.Sprintf("%s[%d]", at, i))...)
		}
	case string:
		if net.ParseIP(x) == nil && hostPort.MatchString(x) { // 纯 IPv6 地址里的冒号不算
			out = append(out, fmt.Sprintf("%s=%q", at, x))
		}
	}
	sort.Strings(out)
	return out
}

func TestPortScanner(t *testing.T) {
	for doc, want := range map[string]int{
		`{"address":"a.example.com","ip":"2001:db8::1","url":"https://a.example.com/sub/x","t":"aero1.ab.cd"}`: 0,
		`{"address":"a.example.com:443"}`:                 1,
		`{"address":"[2001:db8::1]:8443"}`:                1,
		`{"url":"https://a.example.com:2083/sub/x"}`:      1,
		`{"protocolPriority":["connect-ip:443"]}`:         1,
		`{"servers":[{"alt_ports":[2083]},{"port":443}]}`: 2,
	} {
		var v any
		if err := json.Unmarshal([]byte(doc), &v); err != nil {
			t.Fatal(err)
		}
		if got := portLeaks(v, "$"); len(got) != want {
			t.Errorf("%s: %v, want %d leak(s)", doc, got, want)
		}
	}
}

// 中台与节点的订阅输出不得出现端口。enforced=false 表示对应步骤还没实现：默认只记录；
// 实现之后本测试会要求改成 true（转正），之后不许倒退。
func TestSubscriptionsHaveNoPorts(t *testing.T) {
	for _, c := range []struct {
		file, step string
		enforced   bool
	}{
		{"subscription-noport.json", "契约样本", true},
		{"subscription-mid.json", "ADR-0034 批次 2（中台订阅去端口）", false},
		{"subscription-node.json", "ADR-0034 批次 2（节点订阅去端口）", false},
		{"subscription-node-altport.json", "ADR-0034 批次 2（节点订阅去端口）", false},
	} {
		b, err := os.ReadFile(filepath.Join("..", "..", "api", "testdata", c.file))
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		leaks := portLeaks(v, "$")
		switch {
		case (c.enforced || os.Getenv(targetEnv) != "") && len(leaks) > 0:
			t.Errorf("%s（%s）出现端口: %v", c.file, c.step, leaks)
		case !c.enforced && len(leaks) == 0:
			t.Errorf("%s 已经没有端口：请把本表中它的 enforced 改为 true（%s）", c.file, c.step)
		case !c.enforced:
			t.Logf("尚未实现（%s）：%s 有 %d 处端口", c.step, c.file, len(leaks))
		}
	}
}
