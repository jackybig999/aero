// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestBrowserMigrateProxySecrets_RawPasswordAndPreEncrypted 复现并验证：
// 1. password 列为空但 raw_input 含密码时，迁移必须提取并封存 raw_input 中的密码（不丢失）；
// 2. password 列已是密文且 raw_input 仍含密码时，必须不二次加密，同时清理 raw_input，且幂等。
func TestBrowserMigrateProxySecrets_RawPasswordAndPreEncrypted(t *testing.T) {
	db := relayTestDB(t)
	dir := t.TempDir()
	preSealed, err := BrowserSealSecret(dir, "preEncPw")
	if err != nil {
		t.Fatal(err)
	}
	mustExec := func(q string, a ...any) {
		t.Helper()
		if _, err := db.Exec(q, a...); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(`INSERT INTO proxies (user_id, raw_input, protocol, host, port, username, password) VALUES (1, 'http://alice:RawPass1@1.2.3.4:8080', 'http', '1.2.3.4', 8080, 'alice', '')`)
	mustExec(`INSERT INTO proxies (user_id, raw_input, protocol, host, port, username, password) VALUES (1, '5.6.7.8:1080:bob:RawPass2', 'socks5', '5.6.7.8', 1080, 'bob', NULL)`)
	mustExec(`INSERT INTO proxies (user_id, raw_input, protocol, host, port, username, password) VALUES (1, 'http://carol:preEncPw@9.9.9.9:8080', 'http', '9.9.9.9', 8080, 'carol', ?)`, preSealed)

	if err := BrowserMigrateProxySecrets(db, dir); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(`SELECT raw_input, COALESCE(password,'') FROM proxies ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	var raws, passes []string
	for rows.Next() {
		var r, p string
		if err := rows.Scan(&r, &p); err != nil {
			t.Fatal(err)
		}
		raws, passes = append(raws, r), append(passes, p)
	}
	_ = rows.Close()

	want := []string{"RawPass1", "RawPass2", "preEncPw"}
	for i := range want {
		if strings.Contains(raws[i], want[i]) {
			t.Errorf("row %d raw_input 仍含明文密码: %q", i, raws[i])
		}
		if !strings.HasPrefix(passes[i], browserSecretPrefix) {
			t.Errorf("row %d 密码未被封存: %q", i, passes[i])
			continue
		}
		got, err := BrowserOpenSecret(dir, passes[i])
		if err != nil || got != want[i] {
			t.Errorf("row %d 解密 = %q (%v), want %q", i, got, err, want[i])
		}
	}
	if passes[2] != preSealed {
		t.Errorf("row 2 已加密字段被改写/二次加密: got %q != want %q", passes[2], preSealed)
	}
	if err := BrowserMigrateProxySecrets(db, dir); err != nil {
		t.Fatal(err)
	}
	if bk, _ := filepath.Glob(filepath.Join(dir, "backups", "*")); len(bk) != 1 {
		t.Fatalf("二次迁移应保持幂等（1 份备份），得到 %v", bk)
	}
}

func TestBrowserRawCreds(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		wantUser string
		wantPass string
		wantHas  bool
	}{
		{"host_port_user_pass", "5.6.7.8:1080:bob:pw2", "bob", "pw2", true},
		{"user_pass_host_port", "bob:pw2:5.6.7.8:1080", "bob", "pw2", true},
		{"v6_bare", "[2001:db8::1]:1080", "", "", false},
		{"v6_scheme_no_auth", "socks5://[2001:db8::1]:1080", "", "", false},
		{"v6_scheme_with_auth", "http://u:pw@[2001:db8::1]:8080", "u", "pw", true},
		{"pass_with_colon", "http://u:a:b@h:80", "u", "a:b", true},
		{"pass_with_at_no_scheme", "u:p@ss@h:80", "u", "p@ss", true},
		{"pass_with_at_scheme", "http://u:p@ss@h:80", "u", "p@ss", true},
		{"empty_pass_scheme", "http://u:@h:80", "u", "", false},
		{"empty_pass_4part", "5.6.7.8:1080:bob:", "bob", "", false},
		{"host_port_only", "1.2.3.4:8080", "", "", false},
		{"percent_encoded_pass", "http://u:p%40ss@h:80", "u", "p@ss", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, p, ok := browserRawCreds(tc.raw)
			if u != tc.wantUser || p != tc.wantPass || ok != tc.wantHas {
				t.Fatalf("browserRawCreds(%q) = (%q, %q, %v), want (%q, %q, %v)",
					tc.raw, u, p, ok, tc.wantUser, tc.wantPass, tc.wantHas)
			}
		})
	}
}
