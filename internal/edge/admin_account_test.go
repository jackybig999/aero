// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAdminAccountStore_LifecycleAndRaceInit(t *testing.T) {
	dir := t.TempDir()
	store := OpenAdminAccountStore(dir)

	if _, err := store.Load(); !errors.Is(err, ErrAdminAccountNotFound) {
		t.Fatalf("Load before init = %v, want ErrAdminAccountNotFound", err)
	}
	if ok, _, err := store.Verify("anyone", "wrongpassword"); err != nil || ok {
		t.Fatalf("Verify before init = (%v, %v), want (false, nil)", ok, err)
	}

	user, pass, err := store.Init()
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !ValidAdminUsername(user) || len(user) != 8 || len(pass) != 20 {
		t.Fatalf("unexpected credentials format: user=%q len(pass)=%d", user, len(pass))
	}

	p := filepath.Join(dir, adminAccountFile)
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %v, err = %v, want 0600", fi.Mode().Perm(), err)
	}
	origBytes, _ := os.ReadFile(p)

	acct, err := store.Load()
	if err != nil || acct.Username != user || acct.Epoch != 1 {
		t.Fatalf("Load = %+v, err=%v", acct, err)
	}
	if strings.Contains(acct.String(), "argon2id") || strings.Contains(acct.String(), pass) {
		t.Fatalf("String() leaked sensitive info: %s", acct.String())
	}

	if ok, ep, err := store.Verify(user, pass); err != nil || !ok || ep != 1 {
		t.Fatalf("Verify valid = (%v, %d, %v), want (true, 1, nil)", ok, ep, err)
	}
	if ok, _, err := store.Verify(user, "wrong_pass_1234"); err != nil || ok {
		t.Fatalf("Verify wrong pass = (%v, %v)", ok, err)
	}
	if ok, _, err := store.Verify("wrongusr", pass); err != nil || ok {
		t.Fatalf("Verify wrong user = (%v, %v)", ok, err)
	}

	// 二次 Init 不得覆盖已有文件
	if _, _, err := store.Init(); !errors.Is(err, ErrAdminAccountExists) {
		t.Fatalf("second Init = %v, want ErrAdminAccountExists", err)
	}
	afterBytes, _ := os.ReadFile(p)
	if !bytes.Equal(origBytes, afterBytes) {
		t.Fatal("second Init modified admin_account.json")
	}

	// SetPassword 与长度校检
	if _, err := store.SetPassword("short9999"); err == nil {
		t.Fatal("expected error for <10 byte password")
	}
	if _, err := store.SetPassword(strings.Repeat("a", 129)); err == nil {
		t.Fatal("expected error for >128 byte password")
	}
	ep2, err := store.SetPassword("NewStrongPass#2026")
	if err != nil || ep2 != 2 {
		t.Fatalf("SetPassword = (%d, %v), want (2, nil)", ep2, err)
	}
	if ok, _, _ := store.Verify(user, pass); ok {
		t.Fatal("old password still accepted after SetPassword")
	}
	if ok, ep, err := store.Verify(user, "NewStrongPass#2026"); err != nil || !ok || ep != 2 {
		t.Fatalf("Verify new password = (%v, %d, %v)", ok, ep, err)
	}
}

func TestAdminAccountStore_ConcurrentInitSingleWinner(t *testing.T) {
	store := OpenAdminAccountStore(t.TempDir())
	var okCount, existsCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, err := store.Init()
			switch {
			case err == nil:
				okCount.Add(1)
			case errors.Is(err, ErrAdminAccountExists):
				existsCount.Add(1)
			default:
				t.Errorf("unexpected concurrent Init error: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if okCount.Load() != 1 || existsCount.Load() != 15 {
		t.Fatalf("concurrent Init: ok=%d exists=%d, want 1/15", okCount.Load(), existsCount.Load())
	}
}

func TestAdminAccountStore_CorruptAndBombProtection(t *testing.T) {
	dir := t.TempDir()
	store := OpenAdminAccountStore(dir)
	p := filepath.Join(dir, adminAccountFile)
	corrupt := []byte("{not valid json")
	if err := os.WriteFile(p, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := store.Verify("anyuser", "anypassword12"); err == nil || ok {
		t.Fatalf("Verify on corrupt JSON = (%v, %v), want (false, non-nil err)", ok, err)
	}
	if _, _, err := store.Init(); !errors.Is(err, ErrAdminAccountExists) {
		t.Fatalf("Init on corrupt JSON = %v, want ErrAdminAccountExists", err)
	}
	if got, _ := os.ReadFile(p); !bytes.Equal(got, corrupt) {
		t.Fatal("Init overwrote corrupted admin_account.json")
	}

	// 参数炸弹不得 panic，必须返回 false
	bombRec := adminAccountRecord{
		AdminAccount: AdminAccount{Username: "adm12345", Epoch: 1},
		PasswordHash: "argon2id$v=19$m=4294967295,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}
	raw, _ := json.Marshal(bombRec)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := store.Verify("adm12345", "anything1234"); err != nil || ok {
		t.Fatalf("Verify on param bomb = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestValidAdminUsernameAndDistribution(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"abc", true},
		{"a1b2c3d4", true},
		{strings.Repeat("z", 32), true},
		{"ab", false},
		{strings.Repeat("a", 33), false},
		{"a/b", false},
		{"Admin123", false},
		{"adm_123", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := ValidAdminUsername(tc.in); got != tc.want {
			t.Errorf("ValidAdminUsername(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
	for i := 0; i < 200; i++ {
		dir := t.TempDir()
		u, err := randomFromAlphabet(adminUsernameAlphabet, 8)
		if err != nil {
			t.Fatal(err)
		}
		if !ValidAdminUsername(u) || len(u) != 8 || u == "admin" || u == "root" {
			t.Fatalf("generated invalid username %q in %s", u, dir)
		}
	}
}
