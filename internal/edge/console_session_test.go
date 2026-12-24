// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConsoleSessions_IssueVerifyRenewAndKeyFile(t *testing.T) {
	dir := t.TempDir()
	store := OpenAdminAccountStore(dir)
	user, _, err := store.Init()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := NewConsoleSessions(dir, store)
	if err != nil {
		t.Fatalf("NewConsoleSessions: %v", err)
	}
	keyPath := filepath.Join(dir, consoleSessionKeyFile)
	fi, err := os.Stat(keyPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("session key mode = %v, err=%v", fi.Mode().Perm(), err)
	}
	keyBefore, _ := os.ReadFile(keyPath)
	if len(keyBefore) != 32 {
		t.Fatalf("session key len = %d, want 32", len(keyBefore))
	}

	// 二次打开不覆盖密钥
	sess2, err := NewConsoleSessions(dir, store)
	if err != nil {
		t.Fatal(err)
	}
	keyAfter, _ := os.ReadFile(keyPath)
	if !bytes.Equal(keyBefore, keyAfter) {
		t.Fatal("NewConsoleSessions overwrote existing key")
	}

	now := time.Unix(1700000000, 0).UTC()
	sess.now = func() time.Time { return now }
	acct, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	tok, exp, err := sess.Issue(acct)
	if err != nil || exp.Sub(now) != consoleSessionTTL {
		t.Fatalf("Issue = (%v, %v)", exp, err)
	}
	gotAcct, renewed, ok := sess.Verify(tok)
	if !ok || gotAcct.Username != user || renewed != "" {
		t.Fatalf("Verify fresh = (%+v, %q, %v)", gotAcct, renewed, ok)
	}

	// 篡改任一段均失败
	parts := strings.Split(tok, ".")
	if _, _, ok := sess.Verify("v2." + parts[1] + "." + parts[2]); ok {
		t.Fatal("tampered version accepted")
	}
	badPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"u":"other","e":1,"iat":1700000000,"exp":1900000000}`))
	if _, _, ok := sess.Verify("v1." + badPayload + "." + parts[2]); ok {
		t.Fatal("tampered payload accepted")
	}
	sigBytes, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sigBytes[0] ^= 0xff
	if _, _, ok := sess.Verify(parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sigBytes)); ok {
		t.Fatal("tampered signature accepted")
	}

	// 用户名不符失败（由有效密钥签发的不同用户名）
	otherTok, _, _ := sess2.Issue(AdminAccount{Username: "someoneelse", Epoch: 1})
	if _, _, ok := sess.Verify(otherTok); ok {
		t.Fatal("mismatched username accepted")
	}

	// 滑动续期：剩余不足一半（16 天后剩余 14 天 < 15 天）触发续期
	sess.now = func() time.Time { return now.Add(16 * 24 * time.Hour) }
	_, renewed, ok = sess.Verify(tok)
	if !ok || renewed == "" {
		t.Fatalf("expected sliding renewal after 16d, got ok=%v renewed=%q", ok, renewed)
	}
	if _, _, ok := sess.Verify(renewed); !ok {
		t.Fatal("renewed token rejected")
	}

	// 过期失败
	sess.now = func() time.Time { return exp.Add(time.Second) }
	if _, _, ok := sess.Verify(tok); ok {
		t.Fatal("expired token accepted")
	}
	sess.now = func() time.Time { return now }

	// 改密码使 epoch+1 后旧 token 失效
	if _, err := store.SetPassword("NewValidPassword!23"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := sess.Verify(tok); ok {
		t.Fatal("old token still valid after SetPassword")
	}

	// 损坏密钥文件返回错误且不覆盖
	badDir := t.TempDir()
	badKey := []byte("too-short")
	_ = os.WriteFile(filepath.Join(badDir, consoleSessionKeyFile), badKey, 0o600)
	if _, err := NewConsoleSessions(badDir, store); err == nil {
		t.Fatal("corrupt key file must fail")
	}
	if got, _ := os.ReadFile(filepath.Join(badDir, consoleSessionKeyFile)); !bytes.Equal(got, badKey) {
		t.Fatal("corrupt key file was overwritten")
	}

	_ = json.Valid(nil)
}

func TestLoginRateLimiter_WindowAndBoundedCap(t *testing.T) {
	l := newLoginRateLimiter()
	t0 := time.Unix(1700000000, 0)
	for i := 0; i < loginRateMax; i++ {
		if ok, _ := l.allow("198.51.100.1", t0); !ok {
			t.Fatalf("attempt %d rejected", i+1)
		}
	}
	if ok, retry := l.allow("198.51.100.1", t0.Add(time.Second)); ok || retry <= 0 {
		t.Fatalf("11th attempt = (%v, %d), want (false, >0)", ok, retry)
	}
	if ok, _ := l.allow("198.51.100.1", t0.Add(61*time.Second)); !ok {
		t.Fatal("expected reset after 1 minute")
	}

	// 填满 4096 项后，未过期情况下淘汰最旧项且绝不拒新来源
	l2 := newLoginRateLimiter()
	for i := 0; i < loginRateCap; i++ {
		if ok, _ := l2.allow(fmt.Sprintf("10.0.%d.%d", i/256, i%256), t0.Add(time.Duration(i)*time.Millisecond)); !ok {
			t.Fatalf("fill %d rejected", i)
		}
	}
	if ok, _ := l2.allow("203.0.113.99", t0.Add(10*time.Second)); !ok {
		t.Fatal("new IP rejected when limiter at cap")
	}
	if len(l2.entries) > loginRateCap {
		t.Fatalf("limiter exceeded cap: %d", len(l2.entries))
	}
	if _, exists := l2.entries["10.0.0.0"]; exists {
		t.Fatal("oldest entry was not evicted")
	}
}

// 改用户名：旧会话失效、旧名登不进、新名可登；不合规的名字被拒。
func TestAdminSetUsername(t *testing.T) {
	store := OpenAdminAccountStore(t.TempDir())
	user, pass, err := store.Init()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "ab", "Admin", "a b", "a/b", strings.Repeat("a", 33)} {
		if _, err := store.SetUsername(bad); !errors.Is(err, ErrAdminUsernameInvalid) {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
	epoch, err := store.SetUsername("boss01")
	if err != nil || epoch != 2 {
		t.Fatalf("rename: %d %v", epoch, err)
	}
	if ok, _, _ := store.Verify(user, pass); ok {
		t.Fatal("old username still works")
	}
	if ok, _, _ := store.Verify("boss01", pass); !ok {
		t.Fatal("new username rejected")
	}
}
