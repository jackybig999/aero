// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
package edge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAtomicStoreWritesConcurrentAndFailurePreservesOld(t *testing.T) {
	dir := t.TempDir()
	ss, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.Ensure(EnsureSubParams{Name: "n", Address: "198.51.100.1:443", Token: "t0", SNI: "n.test"}); err != nil {
		t.Fatal(err)
	}
	ts, err := openTokenStoreT(t, dir, NewValidator())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			slug := fmt.Sprintf("u%02d", i)
			if err := ss.UpsertUserSub(UserSub{Username: slug, Slug: slug, Token: "tok_" + slug}); err != nil {
				t.Errorf("UpsertUserSub: %v", err)
			}
			if err := ts.Add("tok_"+slug, slug, time.Hour); err != nil {
				t.Errorf("TokenStore.Add: %v", err)
			}
		}()
	}
	wg.Wait()
	if b, err := os.ReadFile(filepath.Join(dir, "sub_meta.json")); err != nil || !json.Valid(b) {
		t.Fatalf("sub_meta.json invalid: err=%v", err)
	}
	for i := 0; i < 8; i++ { // 用户与 token 现在在 users.db：并发写入后都在
		slug := fmt.Sprintf("u%02d", i)
		if _, ok := ss.GetUserSub(slug); !ok {
			t.Fatalf("user %s missing after concurrent writes", slug)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "users.db")); err != nil {
		t.Fatalf("users.db missing: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("leftover temp file: %s", e.Name())
		}
	}
	oldData := []byte(`{"sentinel":"keep"}`)
	sentinel := filepath.Join(dir, "sentinel.json")
	if err := writeFileAtomic(sentinel, oldData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(sentinel, "child.json"), []byte("bad"), 0o600); err == nil {
		t.Fatal("expected failure when parent is regular file")
	}
	if got, _ := os.ReadFile(sentinel); !bytes.Equal(got, oldData) {
		t.Fatalf("sentinel modified: %q", got)
	}
}

func TestWriteFileAtomicConcurrentAndFailure(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "direct.json")
	payloads := make([][]byte, 16)
	var wg sync.WaitGroup
	for i := range payloads {
		payloads[i] = []byte(fmt.Sprintf(`{"idx":%d,"pad":"%s"}`, i, strings.Repeat("x", 400)))
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := writeFileAtomic(target, payloads[i], 0o600); err != nil {
				t.Errorf("writeFileAtomic(%d): %v", i, err)
			}
		}()
	}
	wg.Wait()
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	ok := false
	for _, p := range payloads {
		ok = ok || bytes.Equal(got, p)
	}
	if !ok {
		t.Fatalf("corrupted content (len=%d)", len(got))
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 || entries[0].Name() != "direct.json" {
		t.Fatalf("leftover tmp: %v", entries)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("perm=%v err=%v", info, err)
		}
	}
	targetParent := t.TempDir()
	targetDir := filepath.Join(targetParent, "subdir")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(targetDir, "keep.txt")
	if err := os.WriteFile(keep, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if writeFileAtomic(targetDir, []byte("new"), 0o600) == nil {
		t.Fatal("expected error replacing non-empty dir")
	}
	if b, _ := os.ReadFile(keep); string(b) != "old" {
		t.Fatalf("keep.txt altered: %q", b)
	}
	if entries, _ := os.ReadDir(targetParent); len(entries) != 1 || entries[0].Name() != "subdir" {
		t.Fatalf("leftover tmp in parent: %v", entries)
	}
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("root/windows 下无法验证只读(0o555)父目录用例：以上断言已执行，此段未验证")
	}
	roDir := t.TempDir()
	roTarget, oldData := filepath.Join(roDir, "t.json"), []byte(`{"keep":true}`)
	_ = writeFileAtomic(roTarget, oldData, 0o600)
	_ = os.Chmod(roDir, 0o555)
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })
	if writeFileAtomic(roTarget, []byte("bad"), 0o600) == nil {
		t.Fatal("expected failure on read-only dir")
	}
	if b, _ := os.ReadFile(roTarget); !bytes.Equal(b, oldData) {
		t.Fatalf("target modified: %q", b)
	}
}
