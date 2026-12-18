// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
)

var instanceIDPattern = regexp.MustCompile(`^ni_[0-9a-f]{32}$`)

func statusOf(t *testing.T, f *remoteFixture) (remoteStatus, string) {
	t.Helper()
	rec := f.do(http.MethodGet, "/admin/v1/status", testAdminKey, nil)
	var st remoteStatus
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &st) != nil {
		t.Fatalf("status: %d %s", rec.Code, rec.Body.String())
	}
	return st, rec.Body.String()
}

// instance_id：首次打开生成、格式固定；同一数据目录重开不变；换一个数据目录（等于删数据目录重装）就变。
func TestNodeInstanceIDStableAcrossReopenAndChangesWithDataDir(t *testing.T) {
	dir := t.TempDir()
	a, err := openNodeDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	id1 := a.instanceID
	_ = a.Close()
	if !instanceIDPattern.MatchString(id1) {
		t.Fatalf("instance id %q does not match ni_+32 hex", id1)
	}
	b, err := openNodeDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	id2 := b.instanceID
	_ = b.Close()
	if id2 != id1 {
		t.Fatalf("instance id changed across reopen: %q -> %q", id1, id2)
	}
	// 删掉整个数据目录后重建
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	c, err := openNodeDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.instanceID == id1 || !instanceIDPattern.MatchString(c.instanceID) {
		t.Fatalf("recreated data dir must get a new id, got %q (old %q)", c.instanceID, id1)
	}
}

// meta 里的 instance_id 为空串（被改坏）时补发新值；非空值绝不覆盖。
func TestEnsureInstanceIDFillsEmptyButNeverOverwrites(t *testing.T) {
	n, err := openNodeDB(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	orig := n.instanceID
	if got, err := n.ensureInstanceID(); err != nil || got != orig {
		t.Fatalf("second ensure: %q %v, want %q", got, err, orig)
	}
	if _, err := n.db.Exec(`UPDATE meta SET v = '' WHERE k = ?`, metaInstanceID); err != nil {
		t.Fatal(err)
	}
	got, err := n.ensureInstanceID()
	if err != nil || !instanceIDPattern.MatchString(got) {
		t.Fatalf("empty value not refilled: %q %v", got, err)
	}
	if again, _ := n.ensureInstanceID(); again != got {
		t.Fatalf("refilled value not stable: %q vs %q", again, got)
	}
}

// 状态接口：默认配置下 instance_id 始终有值，bind_id 与 ech_digest 为空，issuer_kids 是 [] 而不是 null。
func TestRemoteStatusIdentityFieldsDefault(t *testing.T) {
	f := newRemoteFixture(t, nil)
	st, body := statusOf(t, f)
	if !instanceIDPattern.MatchString(st.InstanceID) {
		t.Fatalf("instance_id %q", st.InstanceID)
	}
	if st.BindID != "" || st.ECHDigest != "" {
		t.Fatalf("bind_id/ech_digest must be empty by default: %+v", st)
	}
	if !strings.Contains(body, `"issuer_kids":[]`) {
		t.Fatalf("issuer_kids must serialize as [] when none: %s", body)
	}
}

// 状态接口：重启（数据目录保留）instance_id 不变；换数据目录变。
func TestRemoteStatusInstanceIDAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	f1 := newRemoteFixtureCfg(t, dir, nil)
	st1, _ := statusOf(t, f1)
	f1.srv.Close()
	f2 := newRemoteFixtureCfg(t, dir, nil)
	st2, _ := statusOf(t, f2)
	if st1.InstanceID != st2.InstanceID {
		t.Fatalf("instance_id changed across restart: %q -> %q", st1.InstanceID, st2.InstanceID)
	}
	f3 := newRemoteFixtureCfg(t, t.TempDir(), nil)
	if st3, _ := statusOf(t, f3); st3.InstanceID == st1.InstanceID {
		t.Fatal("a fresh data dir must get a different instance_id")
	}
}

// bind_id = feedNodeID(feed_key)；issuer_kids 取 token_issuers 的键并排序；两者都不泄露密钥或公钥。
func TestRemoteStatusBindIDAndIssuerKIDs(t *testing.T) {
	const feedKey = "feed-key-super-secret-0123456789"
	const pubB, pubA = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=", "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="
	f := newRemoteFixtureCfg(t, t.TempDir(), func(c *ServerConfig) {
		c.FeedKey = feedKey
		c.TokenIssuers = map[string]string{"k-b": pubB, "k-a": pubA}
	})
	st, body := statusOf(t, f)
	if st.BindID != feedNodeID(feedKey) || !regexp.MustCompile(`^fk-[0-9a-f]{16}$`).MatchString(st.BindID) {
		t.Fatalf("bind_id %q, want %q", st.BindID, feedNodeID(feedKey))
	}
	if len(st.IssuerKIDs) != 2 || st.IssuerKIDs[0] != "k-a" || st.IssuerKIDs[1] != "k-b" {
		t.Fatalf("issuer_kids %v, want sorted [k-a k-b]", st.IssuerKIDs)
	}
	for _, leak := range []string{feedKey, pubA, pubB} {
		if strings.Contains(body, leak) {
			t.Fatalf("status leaks %q", leak)
		}
	}
}

// ech_digest：ECHConfigList 原始字节的 SHA-256 前 16 位；未启用/无法解码为空。
func TestECHDigest(t *testing.T) {
	// sha256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
	if got := echDigest(base64.StdEncoding.EncodeToString([]byte("abc"))); got != "ba7816bf8f01cfea" {
		t.Fatalf("digest %q", got)
	}
	for _, bad := range []string{"", "!!not base64!!"} {
		if got := echDigest(bad); got != "" {
			t.Fatalf("echDigest(%q) = %q, want empty", bad, got)
		}
	}
	// 接到状态接口上
	f := newRemoteFixture(t, nil)
	f.srv.cfg.echConfigList = base64.StdEncoding.EncodeToString([]byte("abc"))
	if st, _ := statusOf(t, f); st.ECHDigest != "ba7816bf8f01cfea" {
		t.Fatalf("status ech_digest %q", st.ECHDigest)
	}
}
