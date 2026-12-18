// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// openTokenStoreT 打开 TokenStore 并在测试结束时关闭它自己的库连接。
func openTokenStoreT(t testing.TB, dir string, v *Validator) (*TokenStore, error) {
	t.Helper()
	ts, err := OpenTokenStore(dir, v)
	if err == nil {
		t.Cleanup(func() { _ = ts.Close() })
	}
	return ts, err
}

// seedTokensAB 直接往 tokens 表写入两个非用户 token（固定 CreatedAt），模拟库里已有的内容。
func seedTokensAB(t *testing.T, ts *TokenStore) time.Time {
	t.Helper()
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tk := range []string{"tok_a", "tok_b"} {
		if err := ts.ndb.putToken(TokenInfo{Token: tk, Label: tk[4:], CreatedAt: created, ExpiresAt: time.Now().Add(24 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	return created
}

// 库读取失败时 Reload 必须报错并保留原有 token，不得清空导致全部用户掉线。
func TestTokenStoreReloadKeepsTokensWhenDBFails(t *testing.T) {
	dir := t.TempDir()
	v := NewValidator()
	ts, err := openTokenStoreT(t, dir, v)
	if err != nil {
		t.Fatalf("OpenTokenStore: %v", err)
	}
	seedTokensAB(t, ts)
	if _, err := ts.Reload(); err != nil {
		t.Fatal(err)
	}
	if !v.Validate("tok_a") || !v.Validate("tok_b") {
		t.Fatal("seeded tokens not loaded")
	}
	if err := ts.ndb.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Reload(); err == nil {
		t.Fatal("Reload with a closed db returned nil error")
	}
	if !v.Validate("tok_a") || !v.Validate("tok_b") {
		t.Fatal("tokens were dropped after a failed reload")
	}
}

// Reload 用库里的内容原子替换：被移除的 token 失效，保留的 token 不出现失效窗口。
func TestTokenStoreReloadIsAtomicReplacement(t *testing.T) {
	dir := t.TempDir()
	v := NewValidator()
	ts, err := openTokenStoreT(t, dir, v)
	if err != nil {
		t.Fatalf("OpenTokenStore: %v", err)
	}
	seedTokensAB(t, ts)
	if _, err := ts.Reload(); err != nil {
		t.Fatal(err)
	}

	var sawInvalid atomic.Bool
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				if !v.Validate("tok_a") {
					sawInvalid.Store(true)
				}
			}
		}
	}()
	for i := 0; i < 200; i++ {
		if _, err := ts.Reload(); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("Reload: %v", err)
		}
	}
	close(stop)
	wg.Wait()
	if sawInvalid.Load() {
		t.Fatal("tok_a was observed invalid during reload (clear-then-load window)")
	}

	if err := ts.ndb.deleteToken("tok_b"); err != nil {
		t.Fatal(err)
	}
	n, err := ts.Reload()
	if err != nil || n != 1 {
		t.Fatalf("Reload = (%d, %v), want (1, nil)", n, err)
	}
	if v.Validate("tok_b") {
		t.Fatal("tok_b removed from the db is still valid")
	}
}

// 重载保留库里的 CreatedAt，而不是改成重载时刻。
func TestTokenStoreReloadPreservesCreatedAt(t *testing.T) {
	dir := t.TempDir()
	v := NewValidator()
	ts, err := openTokenStoreT(t, dir, v)
	if err != nil {
		t.Fatalf("OpenTokenStore: %v", err)
	}
	want := seedTokensAB(t, ts)
	if _, err := ts.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	for _, info := range v.ListTokens() {
		if !info.CreatedAt.Equal(want) {
			t.Fatalf("token %s CreatedAt = %v, want %v", info.Label, info.CreatedAt, want)
		}
	}
}

// Reload 只替换非用户 token；内存里的用户 token（由用户库推导、不在 tokens 表里）原样保留。
func TestTokenStoreReloadKeepsUserTokens(t *testing.T) {
	dir := t.TempDir()
	v := NewValidator()
	ts, err := openTokenStoreT(t, dir, v)
	if err != nil {
		t.Fatal(err)
	}
	seedTokensAB(t, ts)
	if err := ts.Add("tok_user1", "user:alice123456", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Reload(); err != nil {
		t.Fatal(err)
	}
	if !v.Validate("tok_user1") || !v.Validate("tok_a") {
		t.Fatal("reload dropped a user token or a seeded token")
	}
	if v.IsOwnerToken("tok_user1") {
		t.Fatal("user token became an owner token after reload")
	}
}
