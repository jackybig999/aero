// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestBrowserSecretRoundTrip(t *testing.T) {
	dir := t.TempDir()
	sealed, err := BrowserSealSecret(dir, "p@ss:w0rd/密码")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sealed, "enc:v1:") || strings.Contains(sealed, "p@ss") {
		t.Fatalf("密文形态不对: %q", sealed)
	}
	if again, _ := BrowserSealSecret(dir, sealed); again != sealed {
		t.Fatal("已加密的值不应被二次加密")
	}
	got, err := BrowserOpenSecret(dir, sealed)
	if err != nil || got != "p@ss:w0rd/密码" {
		t.Fatalf("解密 = %q, %v", got, err)
	}
	// 同一明文两次加密结果不同（随机 nonce）。
	s2, _ := BrowserSealSecret(dir, "p@ss:w0rd/密码")
	if s2 == sealed {
		t.Fatal("nonce 应随机")
	}
	// 空串与旧明文。
	if e, err := BrowserSealSecret(dir, ""); e != "" || err != nil {
		t.Fatalf("空串 = %q %v", e, err)
	}
	if v, err := BrowserOpenSecret(dir, "legacy-plain"); v != "legacy-plain" || err != nil {
		t.Fatalf("旧明文 = %q %v", v, err)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(filepath.Join(dir, "browser_secret.key"))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("密钥文件权限 = %v, %v", st, err)
		}
	}
}

func TestBrowserSecretWrongKeyAndTamper(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	sealed, _ := BrowserSealSecret(a, "secret")
	if _, err := BrowserOpenSecret(b, sealed); err == nil {
		t.Fatal("换密钥必须解密失败")
	}
	// 篡改一个字节。
	raw := []byte(sealed)
	raw[len(raw)-2] ^= 1
	if _, err := BrowserOpenSecret(a, string(raw)); err == nil {
		t.Fatal("篡改后必须解密失败")
	}
	if _, err := BrowserOpenSecret(a, "enc:v1:zz"); err == nil {
		t.Fatal("非法十六进制必须报错")
	}
	if _, err := BrowserSealSecret("", "x"); err == nil {
		t.Fatal("空密钥目录必须报错")
	}
}

func TestBrowserSecretKeyPersistsAcrossReload(t *testing.T) {
	dir := t.TempDir()
	sealed, _ := BrowserSealSecret(dir, "v")
	browserKeyMu.Lock()
	delete(browserKeyCache, dir) // 模拟重启：缓存清空后从文件读回同一密钥
	browserKeyMu.Unlock()
	if got, err := BrowserOpenSecret(dir, sealed); err != nil || got != "v" {
		t.Fatalf("重启后解密 = %q, %v", got, err)
	}
}

func relayTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE proxies (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, raw_input TEXT NOT NULL, protocol TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, username TEXT, password TEXT)`); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestBrowserMigrateProxySecrets(t *testing.T) {
	db := relayTestDB(t)
	dir := t.TempDir()
	mustExec := func(q string, a ...any) {
		t.Helper()
		if _, err := db.Exec(q, a...); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(`INSERT INTO proxies (user_id, raw_input, protocol, host, port, username, password) VALUES (1, 'http://alice:Sup3r@1.2.3.4:8080', 'http', '1.2.3.4', 8080, 'alice', 'Sup3r')`)
	mustExec(`INSERT INTO proxies (user_id, raw_input, protocol, host, port, username, password) VALUES (1, '5.6.7.8:1080:bob:pw2', 'socks5', '5.6.7.8', 1080, 'bob', 'pw2')`)
	mustExec(`INSERT INTO proxies (user_id, raw_input, protocol, host, port, username, password) VALUES (1, 'http://9.9.9.9:80', 'http', '9.9.9.9', 80, NULL, NULL)`)

	if err := BrowserMigrateProxySecrets(db, dir); err != nil {
		t.Fatal(err)
	}
	bk, _ := filepath.Glob(filepath.Join(dir, "backups", "data.db.pre-proxy-encrypt-*"))
	if len(bk) != 1 {
		t.Fatalf("应有且仅有 1 份备份，得到 %v", bk)
	}
	rows, err := db.Query(`SELECT raw_input, COALESCE(password,'') FROM proxies ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	var raws, passes []string
	for rows.Next() {
		var r, p string
		_ = rows.Scan(&r, &p)
		raws, passes = append(raws, r), append(passes, p)
	}
	_ = rows.Close()
	for i, r := range raws {
		if strings.Contains(r, "Sup3r") || strings.Contains(r, "pw2") {
			t.Errorf("raw_input[%d] 仍含密码: %q", i, r)
		}
	}
	if raws[0] != "http://alice@1.2.3.4:8080" || raws[1] != "socks5://bob@5.6.7.8:1080" || raws[2] != "http://9.9.9.9:80" {
		t.Errorf("raw_input = %v", raws)
	}
	if got, _ := BrowserOpenSecret(dir, passes[0]); got != "Sup3r" || !strings.HasPrefix(passes[0], "enc:v1:") {
		t.Errorf("第 1 行密码 = %q（%q）", got, passes[0])
	}
	if got, _ := BrowserOpenSecret(dir, passes[1]); got != "pw2" {
		t.Errorf("第 2 行密码 = %q", got)
	}
	if passes[2] != "" {
		t.Errorf("无密码的行应保持为空: %q", passes[2])
	}

	// 幂等：再跑一次不改数据、不再备份。
	if err := BrowserMigrateProxySecrets(db, dir); err != nil {
		t.Fatal(err)
	}
	bk2, _ := filepath.Glob(filepath.Join(dir, "backups", "*"))
	if len(bk2) != 1 {
		t.Fatalf("第二次不应再备份: %v", bk2)
	}
	var p0 string
	_ = db.QueryRow(`SELECT password FROM proxies WHERE id = 1`).Scan(&p0)
	if p0 != passes[0] {
		t.Fatal("第二次迁移改动了已加密的密码")
	}
}

func TestBrowserMigrateAbortsWhenBackupFails(t *testing.T) {
	db := relayTestDB(t)
	if _, err := db.Exec(`INSERT INTO proxies (user_id, raw_input, protocol, host, port, username, password) VALUES (1, 'x', 'http', 'h', 1, 'u', 'plain')`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// 让 backups 变成一个文件，创建备份目录必然失败。
	if err := os.WriteFile(filepath.Join(dir, "backups"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := BrowserMigrateProxySecrets(db, dir); err == nil {
		t.Fatal("备份失败时必须放弃迁移")
	}
	var p string
	_ = db.QueryRow(`SELECT password FROM proxies WHERE id = 1`).Scan(&p)
	if p != "plain" {
		t.Fatalf("放弃迁移后数据应保持原状，得到 %q", p)
	}
}

func TestBrowserSecretKeyFileIsAtomicAndClean(t *testing.T) {
	dir := t.TempDir()
	if _, err := BrowserSealSecret(dir, "x"); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("残留临时文件: %s", e.Name())
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, "browser_secret.key"))
	if err != nil || len(b) == 0 {
		t.Fatalf("密钥文件应完整存在: %d, %v", len(b), err)
	}
}

func TestBrowserSecretCorruptKeyFileFailsClearly(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "browser_secret.key"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BrowserSealSecret(dir, "x"); err == nil {
		t.Fatal("密钥文件为空时必须报错，而不是静默生成新密钥覆盖（旧密文会永久丢失）")
	}
}

func TestBrowserMigrateSkipsBackupWhenKeyUnusable(t *testing.T) {
	db := relayTestDB(t)
	if _, err := db.Exec(`INSERT INTO proxies (user_id, raw_input, protocol, host, port, username, password) VALUES (1, 'x', 'http', 'h', 1, 'u', 'plain')`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "browser_secret.key"), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := BrowserMigrateProxySecrets(db, dir); err == nil {
		t.Fatal("密钥不可用时应放弃迁移")
	}
	if bk, _ := filepath.Glob(filepath.Join(dir, "backups", "*")); len(bk) != 0 {
		t.Fatalf("密钥不可用时不应产生明文备份: %v", bk)
	}
}
