// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// C5：客户端解析契约示例（api/testdata/subscription-*.json）。旧格式（别名字段、已废弃且对不上的签名）仍须正常解析。
func TestSubscriptionContractExamples(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "..", "api", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	v3, err := ParseSubscriptionBytes(read("subscription-v3.json"))
	if err != nil {
		t.Fatalf("v3: %v", err)
	}
	s := v3.Servers[0]
	if v3.UserID != "alice" || v3.ExpireAt != 1893456000 || v3.TrafficLimitBytes != 107374182400 || s.Address != "us.example.net:443" ||
		s.SNI != "us.example.net" || s.ECH != "AEX0001" || len(s.AltPorts) != 3 || s.PurityScore != 95 || s.Country != "US" {
		t.Fatalf("v3 parsed: %+v %+v", v3, s)
	}

	legacy, err := ParseSubscriptionBytes(read("subscription-legacy.json"))
	if err != nil {
		t.Fatalf("legacy document (deprecated signature, alias fields) rejected: %v", err)
	}
	l := legacy.Servers[0]
	if legacy.ExpireAt != 1893456000 || legacy.TrafficLimitBytes != 107374182400 || l.SNI != "us.example.net" || l.ECH != "AEX0001" ||
		len(l.AltPorts) != 1 || l.ISPAffinity != "BGP" || l.PurityScore != 95 || !l.WarpActive || l.Country != "US" {
		t.Fatalf("legacy aliases not mapped: %+v %+v", legacy, l)
	}
	if _, err := ApplySubscription(v3); err != nil {
		t.Fatalf("apply v3: %v", err)
	}
}

// C5 黄金样本：中台与节点的实际订阅输出（各自的测试保证样本等于输出），以及 ADR-0034 的无端口形式。
func TestGoldenSubscriptions(t *testing.T) {
	read := func(name string) *Subscription {
		b, err := os.ReadFile(filepath.Join("..", "..", "api", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		s, err := ParseSubscriptionBytes(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return s
	}
	for name, want := range map[string]map[string]string{ // 样本 → 节点拨号地址 → token
		"subscription-mid.json":          {"us.example.net:443": "aero_tok_alice", "jp.example.net:2083": "aero_tok_alice"},
		"subscription-node.json":         {"us.example.net:443": "tok_alice"},
		"subscription-node-altport.json": {"us.example.net:2083": "tok_alice"},
		"subscription-noport.json":       {"us.example.net:443": "aero1.eyJ2IjoxfQ.c2ln"},
	} {
		applied, err := ApplySubscription(read(name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(applied.Tokens, want) {
			t.Errorf("%s: tokens by address = %v, want %v", name, applied.Tokens, want)
		}
	}
	// 订阅不带端口与 alt_ports 时，客户端按固定端口表轮试（ADR-0005、ADR-0034）。
	applied, err := ApplySubscription(read("subscription-noport.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := applied.AltPorts["us.example.net:443"]; !reflect.DeepEqual(got, StandardCandidatePorts) {
		t.Errorf("无端口订阅的候选端口 = %v, want %v", got, StandardCandidatePorts)
	}
}
