// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// 跨组件黄金样本（api/testdata）：文件内容必须等于中台的实际输出；节点的测试读同一份文件。
// AERO_WRITE_GOLDEN=1 时重新生成（只在有意改变线上格式时使用，并同步改契约）。
func checkGolden(t *testing.T, name string, got any) {
	t.Helper()
	b, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("..", "..", "api", "testdata", name)
	if os.Getenv("AERO_WRITE_GOLDEN") == "1" {
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wantBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want, have any
	if err := json.Unmarshal(wantBytes, &want); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if err := json.Unmarshal(b, &have); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(want, have) {
		t.Fatalf("中台输出与黄金样本 %s 不一致：\n%s", name, b)
	}
}

func goldenIssuer() *TokenIssuer {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return &TokenIssuer{kid: "sub-golden", priv: ed25519.NewKeyFromSeed(seed), now: time.Now}
}

// C4 签名编码的黄金向量（节点侧验签用同一文件）。
func TestC4GoldenVector(t *testing.T) {
	feedKey := strings.Repeat("c4", 20)
	e := feedEntry{UID: "u_a1b2c3-42", Rev: 7, State: "quota_exceeded", ExpireAt: 1800086400,
		Quota: feedQuota{WindowStart: 1800000000, LimitBytes: 107374182400, UsedElsewhereBytes: 1234}, TokenSHA256: []string{sha256Hex("aero_golden_token")}}
	p := &feedPayload{V: 1, NodeID: feedNodeID(sha256Hex(feedKey)), IssuedAtMs: 1800000000123, Since: 3, Next: 7,
		Entries: []feedEntry{e}, JTIRevoked: []feedJTI{{JTI: "jti_golden_000000000001", Exp: 1800086400}}}
	issuer := goldenIssuer()
	env, err := encodeFeed(issuer, p)
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "c4-golden.json", map[string]any{
		"description": "C4 cross-component golden vector: sub must produce exactly this envelope; edge must verify it with public_key for a node configured with feed_key. Do not edit by hand.",
		"kid":         issuer.kid,
		"public_key":  base64.StdEncoding.EncodeToString(issuer.priv.Public().(ed25519.PublicKey)),
		"feed_key":    feedKey,
		"envelope":    string(env),
	})
}

// C4：中台下发接口的实际输出（节点 1）。四个账户：正常、停用（保留 token 哈希）、已到期、换到别的节点。
func TestGoldenMidFeed(t *testing.T) {
	f := newDFX(t, 1, 2, 3)
	issuer := goldenIssuer()
	f.d.issuer = issuer
	ctx := context.Background()

	accounts := []struct{ uid, name string }{
		{"a11ce000000000000000000000000001", "alice"},
		{"b0bb0000000000000000000000000002", "bobby"},
		{"ca501000000000000000000000000003", "carol"},
		{"da51d000000000000000000000000004", "david"},
	}
	for _, a := range accounts {
		// 订阅码与 token 固定，输出才可复现
		if _, err := f.d.db.Exec("INSERT INTO creds(uid,slug,token) VALUES(?,?,?)", a.uid, a.name+"abc123", "aero_tok_"+a.name); err != nil {
			t.Fatal(err)
		}
		f.accts[a.uid] = DispatchAccount{Username: a.name, ExpireAt: 1893456000, PaidUntil: 1893456000,
			PeriodStart: f.clock.Unix() - 86400, TrafficLimit: 1 << 30, MaxDevices: 3}
		if err := f.d.SetNodes(ctx, a.uid, 1, 2); err != nil {
			t.Fatal(err)
		}
	}
	bobby, carol, david := f.accts[accounts[1].uid], f.accts[accounts[2].uid], f.accts[accounts[3].uid]
	bobby.Disabled = true
	f.accts[accounts[1].uid] = bobby
	f.publish(accounts[1].uid)
	carol.ExpireAt, carol.PaidUntil = f.clock.Unix()-3600, f.clock.Unix()-3600
	f.accts[accounts[2].uid] = carol
	f.publish(accounts[2].uid)
	f.accts[accounts[3].uid] = david
	if err := f.d.SetNodes(ctx, accounts[3].uid, 2, 3); err != nil {
		t.Fatal(err)
	}
	f.poll(2)
	f.poll(2) // 带着游标再拉一次才算确认收到
	f.sync()

	rec := f.get(nodeKey(1), "since=0")
	var env feedEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var payload any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "feed-mid.json", map[string]any{
		"description": "C4 黄金样本：sub 的实际 feed 输出；edge 用 public_key 与 feed_key 校验 envelope 并应用。payload 是 envelope 内容的可读副本。不要手改。",
		"kid":         issuer.kid,
		"public_key":  base64.StdEncoding.EncodeToString(issuer.priv.Public().(ed25519.PublicKey)),
		"feed_key":    nodeKey(1),
		"envelope":    rec.Body.String(),
		"payload":     payload,
	})
}
