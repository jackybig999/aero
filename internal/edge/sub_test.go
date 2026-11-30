// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
package edge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAtomicStoreWritesConcurrentAndFailurePreservesOld(t *testing.T) {
	dir := t.TempDir()
	ss, err := NewSubStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.Ensure(EnsureSubParams{Name: "n", Address: "198.51.100.1:443", Token: "t0", SNI: "n.test"}); err != nil {
		t.Fatal(err)
	}
	ts, err := OpenTokenStore(dir, NewValidator())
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
	for _, f := range []string{"sub_meta.json", "tokens.json"} {
		if b, err := os.ReadFile(filepath.Join(dir, f)); err != nil || !json.Valid(b) {
			t.Fatalf("%s invalid: err=%v", f, err)
		}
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
