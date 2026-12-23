// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/quic-go/quic-go"
)

func feedTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// 中台账户（C4）的不透明 token 在节点上限设备数（ADR-0034）：缺省 3，条目 max_devices 覆盖；超出踢最早的连接。
func TestFeedUserDeviceLimit(t *testing.T) {
	table, err := NewAccountTable("")
	if err != nil {
		t.Fatal(err)
	}
	entry := func(uid, token string, max int) *accountEntry {
		return &accountEntry{UID: uid, Rev: 1, State: acctActive, TokenSHA256: []string{feedTokenHash(token)}, MaxDevices: max}
	}
	for _, e := range []*accountEntry{entry("u_alice-1", "tok_alice", 0), entry("u_admin-2", "tok_admin", 10)} {
		if !e.valid() {
			t.Fatalf("entry %s invalid", e.UID)
		}
		table.putLocked(e)
	}
	if bad := entry("u_bad-3", "tok_bad", -1); bad.valid() {
		t.Fatal("负的 max_devices 应拒收")
	}
	srv := &QUICServer{}
	srv.SetAccountTable(table)
	for token, want := range map[string]int{"tok_alice": 3, "tok_admin": 10} {
		uid, max := srv.deviceIdentity(token, nil)
		if uid == "" || max != want {
			t.Fatalf("%s: uid=%q max=%d, want %d", token, uid, max, want)
		}
	}
	if uid, max := srv.deviceIdentity("tok_unknown", nil); uid != "" || max != 0 {
		t.Fatalf("unknown token: %q %d", uid, max)
	}

	dead := map[*quic.Conn]bool{}
	withAliveConns(t, func(c *quic.Conn) bool { return !dead[c] })
	ct := NewConnTracker()
	bind := func() (*quic.Conn, []*quic.Conn) {
		c := &quic.Conn{}
		uid, max := srv.deviceIdentity("tok_alice", nil)
		evicted, ok := ct.BindOrVerify(c, "tok_alice", uid, max)
		if !ok {
			t.Fatal("bind rejected")
		}
		return c, evicted
	}
	first, _ := bind()
	second, _ := bind()
	bind()
	if _, evicted := bind(); len(evicted) != 1 || evicted[0] != first {
		t.Fatalf("第 4 台应踢最早的一台: %v", evicted)
	}
	// 换网络：旧连接的关闭包已到达（连接不再存活）时不占名额，不踢别人
	dead[second] = true
	if _, evicted := bind(); len(evicted) != 0 {
		t.Fatalf("已关闭的连接不应占名额: %d", len(evicted))
	}
}
