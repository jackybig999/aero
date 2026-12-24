// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestTokenIssuerKeyPersistence(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrCreateTokenIssuer(dir)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, tokenSigningKeyFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v err=%v, want 0600", fi.Mode().Perm(), err)
	}
	b, err := LoadOrCreateTokenIssuer(dir)
	if err != nil {
		t.Fatal(err)
	}
	if a.Kid() != b.Kid() || a.PublicKeyBase64() != b.PublicKeyBase64() {
		t.Fatal("key not persisted across restarts")
	}
	if !regexp.MustCompile(`^sub-[0-9a-f]{8}$`).MatchString(a.Kid()) {
		t.Fatalf("kid %q", a.Kid())
	}
	if err := os.WriteFile(filepath.Join(dir, tokenSigningKeyFile), []byte(`{"kid":"BAD","seed":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateTokenIssuer(dir); err == nil {
		t.Fatal("corrupt key file accepted")
	}
}
