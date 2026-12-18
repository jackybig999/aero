// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// 2.0.x 的 tokens.json 真实形状：引导 token（default）、运维手工加的 token（cli）、用户 token（"user:" 标签，启动同步写入的镜像）、
// 孤儿用户 token（用户已不在）、已过期的 token、没有过期时间的 token。
func legacyTokensJSON() string {
	future := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339)
	return `{"version":1,"tokens":[
 {"token":"tok_default","label":"default","created_at":"2026-01-02T03:04:05Z","expires_at":"` + future + `"},
 {"token":"tok_cli","label":"cli","created_at":"2026-01-02T03:04:05Z"},
 {"token":"tok_alice","label":"user:alice123456","created_at":"2026-01-02T03:04:05Z","expires_at":"` + future + `"},
 {"token":"tok_orphan","label":"user:ghost000001","created_at":"2026-01-02T03:04:05Z","expires_at":"` + future + `"},
 {"token":"tok_old","label":"old","created_at":"2025-01-02T03:04:05Z","expires_at":"` + past + `"}]}`
}

// startupLike 复现 NewServer 的顺序：共享一个库连接 → TokenStore（迁移 tokens.json）→ SubStore（迁移 sub_meta.json）→ 同步用户 token。
func startupLike(t *testing.T, dir string) (*nodeDB, *Validator, *TokenStore, *SubStore) {
	t.Helper()
	ndb, err := openNodeDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ndb.Close() })
	v := NewValidator()
	ts, err := openTokenStoreOn(ndb, dir, v)
	if err != nil {
		t.Fatalf("openTokenStoreOn: %v", err)
	}
	ss, err := newSubStoreOn(dir, ndb)
	if err != nil {
		t.Fatalf("newSubStoreOn: %v", err)
	}
	syncUserTokensFromSubs(ss, ts)
	return ndb, v, ts, ss
}

func tokenRows(t *testing.T, n *nodeDB) []string {
	t.Helper()
	m, err := n.loadTokens(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestTokenMigrationUserTokensAreDerivedNotDuplicated(t *testing.T) {
	dir := t.TempDir()
	writeLegacy(t, dir) // alice123456(tok_alice) / alice654321 / bob000111
	legacy := legacyTokensJSON()
	if err := os.WriteFile(filepath.Join(dir, "tokens.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	ndb, v, _, _ := startupLike(t, dir)

	// tokens 表里只有非用户 token；用户 token、孤儿、已过期的都不在
	if got := strings.Join(tokenRows(t, ndb), ","); got != "tok_cli,tok_default" {
		t.Fatalf("tokens table = %q, want tok_cli,tok_default", got)
	}
	// 校验器：引导/运维 token 有效且是主人 token；用户 token 来自用户行（有效、不是主人 token）；孤儿与过期无效
	for _, tk := range []string{"tok_default", "tok_cli"} {
		if !v.IsOwnerToken(tk) {
			t.Fatalf("%s should be a valid owner token", tk)
		}
	}
	if !v.Validate("tok_alice") || v.IsOwnerToken("tok_alice") {
		t.Fatal("tok_alice must be valid and a user (non-owner) token, derived from users.db")
	}
	if !v.Validate("tok_alice2") {
		t.Fatal("tok_alice2 (second user) must be valid")
	}
	if v.Validate("tok_bob") { // bob000111 的 expire_at=1：已过期用户，同步时不挂载
		t.Fatal("expired user's token must not be mounted")
	}
	if v.Validate("tok_orphan") || v.Validate("tok_old") {
		t.Fatal("orphan user token / expired token must not be valid after migration")
	}
	// 原文件归档（逐字节相同）后删除，库里有标记
	if _, err := os.Stat(filepath.Join(dir, "tokens.json")); !os.IsNotExist(err) {
		t.Fatalf("tokens.json must be removed after migration: %v", err)
	}
	m, _ := filepath.Glob(filepath.Join(dir, "archive", "pre-2.1.0-*", "tokens.json"))
	if len(m) != 1 {
		t.Fatalf("archived tokens.json copies = %v, want 1", m)
	}
	if b, _ := os.ReadFile(m[0]); string(b) != legacy {
		t.Fatal("archived tokens.json differs from the original")
	}
	if _, ok, _ := ndb.metaGet(metaTokensMigrated); !ok {
		t.Fatal("tokens_migrated marker missing")
	}

	// 重启（新校验器、新进程内状态）：集合完全相同——没有多出来的，也没有丢的
	_ = ndb.Close()
	ndb2, v2, _, ss2 := startupLike(t, dir)
	if got := strings.Join(tokenRows(t, ndb2), ","); got != "tok_cli,tok_default" {
		t.Fatalf("after restart tokens table = %q", got)
	}
	if !v2.Validate("tok_alice") || !v2.Validate("tok_default") || v2.Validate("tok_orphan") {
		t.Fatal("token set changed across restart")
	}
	if v2.Count() != v.Count() {
		t.Fatalf("validator count %d -> %d across restart", v.Count(), v2.Count())
	}

	// 删除用户：token 立即失效，重启后也不会被推导回来
	if err := ss2.DeleteUserSub("alice123456"); err != nil {
		t.Fatal(err)
	}
	ndb2.Close()
	_, v3, _, _ := startupLike(t, dir)
	if v3.Validate("tok_alice") {
		t.Fatal("deleted user's token came back after restart")
	}
}

// 迁移中途失败：整体回滚（表里没有半截、没有标记），tokens.json 原样保留；排除故障后重试成功；多次失败+重试只留一份归档。
func TestTokenMigrationFailureRollsBackAndRetries(t *testing.T) {
	dir := t.TempDir()
	legacy := legacyTokensJSON()
	if err := os.WriteFile(filepath.Join(dir, "tokens.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	pre, err := openNodeDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pre.db.Exec(`CREATE TRIGGER f_cli BEFORE INSERT ON tokens WHEN NEW.token = 'tok_cli' BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	_ = pre.Close()
	if _, err := OpenTokenStore(dir, NewValidator()); err == nil {
		t.Fatal("migration must fail when an insert fails")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "tokens.json")); string(b) != legacy {
		t.Fatal("tokens.json was modified/removed by a failed migration")
	}
	chk, _ := openNodeDB(dir)
	if rows := tokenRows(t, chk); len(rows) != 0 {
		t.Fatalf("failed migration left rows: %v", rows)
	}
	if _, ok, _ := chk.metaGet(metaTokensMigrated); ok {
		t.Fatal("failed migration wrote the marker")
	}
	if _, err := chk.db.Exec(`DROP TRIGGER f_cli`); err != nil {
		t.Fatal(err)
	}
	_ = chk.Close()
	ts, err := openTokenStoreT(t, dir, NewValidator())
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if got := strings.Join(tokenRows(t, ts.ndb), ","); got != "tok_cli,tok_default" {
		t.Fatalf("retry rows = %q", got)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "archive", "*", "tokens.json")); len(m) != 1 {
		t.Fatalf("archives = %v, want 1", m)
	}
}

// tokens.json 损坏：拒绝启动（与旧版本一致），文件原样保留，不写标记。
func TestTokenMigrationCorruptFileRefusesToStart(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tokens.json"), []byte(`{"version":1,"tokens":[`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenTokenStore(dir, NewValidator()); err == nil {
		t.Fatal("corrupt tokens.json must refuse to start")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "tokens.json")); string(b) != `{"version":1,"tokens":[` {
		t.Fatal("corrupt file was touched")
	}
}

// 已迁移后又出现 tokens.json（降级再升级）：不导入（避免复活已撤销的 token），归档并告警，原文件移走。
func TestTokenMigrationStaleFileArchivedNotImported(t *testing.T) {
	dir := t.TempDir()
	ts, err := OpenTokenStore(dir, NewValidator())
	if err != nil {
		t.Fatal(err)
	}
	_ = ts.Close()
	if err := os.WriteFile(filepath.Join(dir, "tokens.json"), []byte(legacyTokensJSON()), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	v := NewValidator()
	ts2, err := openTokenStoreT(t, dir, v)
	if err != nil {
		t.Fatal(err)
	}
	if v.Validate("tok_default") || len(tokenRows(t, ts2.ndb)) != 0 {
		t.Fatal("stale tokens.json was imported")
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "archive", "*", "tokens.json")); len(m) != 1 {
		t.Fatalf("stale tokens.json not archived: %v", m)
	}
	if _, err := os.Stat(filepath.Join(dir, "tokens.json")); !os.IsNotExist(err) {
		t.Fatal("stale tokens.json still in place")
	}
	if !strings.Contains(logs.String(), "NOT imported") {
		t.Fatalf("no warning: %q", logs.String())
	}
}

// 同一个 token 字符串不能既是用户 token 又是主人 token：冲突时以主人 token 为准，删除用户不会连带撤销主人 token。
func TestTokenClassConflictOwnerWins(t *testing.T) {
	dir := t.TempDir()
	ndb, v, ts, ss := startupLike(t, dir)
	if err := ts.Ensure("tok_owner", "default", time.Hour); err != nil {
		t.Fatal(err)
	}
	// 管理接口：推送的用户 token 与主人 token 相同 → 400，不落库
	ah := NewAdminHandler(testConsoleKey, v, ts, ss)
	rec := adminDo(ah, http.MethodPost, "/admin/subs", map[string]any{"username": "zed", "slug": "zed1234567", "token": "tok_owner"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("user token equal to an owner token = %d, want 400", rec.Code)
	}
	if _, ok := ss.GetUserSub("zed1234567"); ok {
		t.Fatal("colliding user was stored")
	}
	// 直接在库里造出历史遗留的冲突（用户行的 token 等于主人 token）：启动同步拒绝挂载，主人 token 不变
	if _, err := ndb.putUser(UserSub{Username: "yan", Slug: "yan1234567", Token: "tok_owner", CreatedAt: 1}); err != nil {
		t.Fatal(err)
	}
	ss2, err := newSubStoreOn(dir, ndb)
	if err != nil {
		t.Fatal(err)
	}
	syncUserTokensFromSubs(ss2, ts)
	if !v.IsOwnerToken("tok_owner") {
		t.Fatal("owner token was turned into a user token by sync")
	}
	if err := ts.Add("tok_owner", "user:yan1234567", time.Hour); err != errTokenClassConflict {
		t.Fatalf("Add(owner token as user) err=%v, want errTokenClassConflict", err)
	}
	if err := ts.Add("tok_u2", "user:u2", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := ts.Add("tok_u2", "owner-now", time.Hour); err != errTokenClassConflict {
		t.Fatalf("Add(user token as owner) err=%v, want errTokenClassConflict", err)
	}
	// 删除这个遗留用户：主人 token 不受影响
	if err := ss2.DeleteUserSub("yan1234567"); err != nil {
		t.Fatal(err)
	}
	ts.RemoveUser("tok_owner")
	if !v.IsOwnerToken("tok_owner") {
		t.Fatal("deleting a user revoked the owner token with the same string")
	}
}

// 同一个 token 不能属于两个用户（校验器按 token 索引，撤销一个会连带另一个）。
func TestUserTokenUniqueAcrossUsers(t *testing.T) {
	dir := t.TempDir()
	_, v, ts, ss := startupLike(t, dir)
	ah := NewAdminHandler(testConsoleKey, v, ts, ss)
	if rec := adminDo(ah, http.MethodPost, "/admin/subs", map[string]any{"username": "kim", "slug": "kim1234567", "token": "tok_shared"}); rec.Code != 200 {
		t.Fatalf("first = %d", rec.Code)
	}
	if rec := adminDo(ah, http.MethodPost, "/admin/subs", map[string]any{"username": "lee", "slug": "lee1234567", "token": "tok_shared"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("second user with the same token = %d, want 400", rec.Code)
	}
	if _, ok := ss.GetUserSub("lee1234567"); ok {
		t.Fatal("duplicate-token user was stored")
	}
	// 同 slug 重推同一个 token 是合法的（幂等）
	if rec := adminDo(ah, http.MethodPost, "/admin/subs", map[string]any{"username": "kim", "slug": "kim1234567", "token": "tok_shared"}); rec.Code != 200 {
		t.Fatalf("idempotent re-push = %d", rec.Code)
	}
}

// v1.2.x 直升：旧版本（/admin/tokens）可以给 token 任意标签，所以 tokens.json 里可能有“用户行在用、标签却不是 user:”的 token。
// 迁移必须把它判为用户 token（由用户行推导），不能变成主人 token——否则删用户后它仍然有效，并且绕过限速。
func TestTokenMigrationUserTokenWithLegacyLabelStaysUserClass(t *testing.T) {
	dir := t.TempDir()
	writeLegacy(t, dir) // alice123456 的 token 是 tok_alice
	future := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	raw := `{"version":1,"tokens":[
 {"token":"tok_alice","label":"alice","expires_at":"` + future + `"},
 {"token":"tok_default","label":"default","expires_at":"` + future + `"}]}`
	if err := os.WriteFile(filepath.Join(dir, "tokens.json"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	ndb, v, ts, ss := startupLike(t, dir)
	if got := strings.Join(tokenRows(t, ndb), ","); got != "tok_default" {
		t.Fatalf("tokens table = %q, want only tok_default (tok_alice belongs to a user)", got)
	}
	if !v.Validate("tok_alice") || v.IsOwnerToken("tok_alice") {
		t.Fatal("tok_alice must be a valid user token, not an owner token")
	}
	// 删除用户后立即失效，重启后也不会回来
	if err := ss.DeleteUserSub("alice123456"); err != nil {
		t.Fatal(err)
	}
	ts.RemoveUser("tok_alice")
	if v.Validate("tok_alice") {
		t.Fatal("deleted user's token is still valid")
	}
	ndb.Close()
	_, v2, _, _ := startupLike(t, dir)
	if v2.Validate("tok_alice") {
		t.Fatal("deleted user's token came back after restart")
	}
}

// 引导 token（default）与某个用户的 token 同字符串：保留为主人 token（主人优先）并告警；用户那一侧连不上。
func TestTokenMigrationDefaultCollidingWithUserStaysOwner(t *testing.T) {
	dir := t.TempDir()
	writeLegacy(t, dir)
	future := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	if err := os.WriteFile(filepath.Join(dir, "tokens.json"), []byte(`{"version":1,"tokens":[{"token":"tok_alice","label":"default","expires_at":"`+future+`"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	_, v, _, _ := startupLike(t, dir)
	if !v.IsOwnerToken("tok_alice") {
		t.Fatal("bootstrap token must stay an owner token")
	}
	if !strings.Contains(logs.String(), "cannot connect") {
		t.Fatalf("no actionable warning logged: %q", logs.String())
	}
}

// 批量推送中途遇到凭据冲突：整批 400，前面的条目也不落库（不能部分写入）。
func TestAdminSubsBatchRejectsCredentialConflictsWithoutPartialWrite(t *testing.T) {
	dir := t.TempDir()
	_, v, ts, ss := startupLike(t, dir)
	if err := ts.Ensure("tok_owner", "default", time.Hour); err != nil {
		t.Fatal(err)
	}
	ah := NewAdminHandler(testConsoleKey, v, ts, ss)
	rec := adminDo(ah, http.MethodPost, "/admin/subs", map[string]any{"subs": []map[string]any{
		{"username": "ok1", "slug": "ok1234567", "token": "tok_ok1"},
		{"username": "bad", "slug": "bad1234567", "token": "tok_owner"},
	}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("batch with an owner-token collision = %d, want 400", rec.Code)
	}
	if _, ok := ss.GetUserSub("ok1234567"); ok {
		t.Fatal("first entry was written although the batch was rejected")
	}
	// 批内重复 token（不同用户）同样整批拒绝
	rec = adminDo(ah, http.MethodPost, "/admin/subs", map[string]any{"subs": []map[string]any{
		{"username": "p1", "slug": "p1234567", "token": "tok_dup"},
		{"username": "p2", "slug": "p2234567", "token": "tok_dup"},
	}})
	if rec.Code != http.StatusBadRequest || len(ss.ListUserSubs()) != 0 {
		t.Fatalf("duplicate token inside a batch: code=%d users=%d", rec.Code, len(ss.ListUserSubs()))
	}
}

// 中台推送把用户 token 清空：旧 token 立即撤销，不留到重启。
func TestAdminSubsEmptyTokenPushRevokesOldToken(t *testing.T) {
	dir := t.TempDir()
	_, v, ts, ss := startupLike(t, dir)
	ah := NewAdminHandler(testConsoleKey, v, ts, ss)
	if rec := adminDo(ah, http.MethodPost, "/admin/subs", map[string]any{"username": "ned", "slug": "ned1234567", "token": "tok_ned"}); rec.Code != 200 {
		t.Fatalf("first push = %d", rec.Code)
	}
	if !v.Validate("tok_ned") {
		t.Fatal("token not mounted")
	}
	if rec := adminDo(ah, http.MethodPost, "/admin/subs", map[string]any{"username": "ned", "slug": "ned1234567", "token": ""}); rec.Code != 200 {
		t.Fatalf("clearing push = %d", rec.Code)
	}
	if v.Validate("tok_ned") {
		t.Fatal("old token stayed valid after the token was cleared")
	}
}

// Reload 与用户 token 的增删并发（-race）：Reload 不能丢掉刚登记的用户 token，也不能复活刚撤销的。
func TestTokenStoreReloadConcurrentWithUserTokenChanges(t *testing.T) {
	dir := t.TempDir()
	v := NewValidator()
	ts, err := openTokenStoreT(t, dir, v)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Ensure("tok_owner", "default", time.Hour); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				if _, err := ts.Reload(); err != nil {
					t.Errorf("Reload: %v", err)
					return
				}
			}
		}
	}()
	for i := 0; i < 200; i++ {
		tk := "tok_u" + strings.Repeat("x", i%7) + time.Now().Format("150405.000000000") + string(rune('a'+i%26)) + string(rune('A'+i/26))
		if err := ts.Add(tk, "user:u", time.Hour); err != nil {
			t.Fatal(err)
		}
		if !v.Validate(tk) {
			t.Fatalf("user token %d lost right after registration (reload raced)", i)
		}
		if i%2 == 0 {
			ts.RemoveUser(tk)
			if v.Validate(tk) {
				t.Fatalf("revoked user token %d resurrected by reload", i)
			}
		}
	}
	close(stop)
	<-done
	if !v.IsOwnerToken("tok_owner") {
		t.Fatal("owner token lost")
	}
}

// sub_meta.json 损坏：tokens 迁移必须中止（不写标记、tokens.json 还在、tokens 表为空），否则用户 token 会被错当主人 token 导入、
// 标记一写下次启动不再重试；修好 sub_meta.json 后两边一起迁移，分类正确。
func TestTokenMigrationAbortsWhenSubMetaUnreadable(t *testing.T) {
	dir := t.TempDir()
	future := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	tokensRaw := `{"version":1,"tokens":[{"token":"tok_alice","label":"alice","expires_at":"` + future + `"}]}`
	if err := os.WriteFile(filepath.Join(dir, "tokens.json"), []byte(tokensRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub_meta.json"), []byte(`{"user_subs": {`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenTokenStore(dir, NewValidator()); err == nil {
		t.Fatal("tokens migration must abort when sub_meta.json cannot be parsed")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "tokens.json")); string(b) != tokensRaw {
		t.Fatal("tokens.json was touched by an aborted migration")
	}
	chk, err := openNodeDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rows := tokenRows(t, chk); len(rows) != 0 {
		t.Fatalf("aborted migration left rows: %v", rows)
	}
	if _, ok, _ := chk.metaGet(metaTokensMigrated); ok {
		t.Fatal("aborted migration wrote the marker")
	}
	_ = chk.Close()
	// 运维修好 sub_meta.json 再启动：分类正确（tok_alice 属于用户，不是主人 token）
	writeLegacy(t, dir)
	ndb, v, _, _ := startupLike(t, dir)
	if got := strings.Join(tokenRows(t, ndb), ","); got != "" {
		t.Fatalf("tokens table = %q, want empty (tok_alice belongs to a user)", got)
	}
	if !v.Validate("tok_alice") || v.IsOwnerToken("tok_alice") {
		t.Fatal("tok_alice must be a user token after the retry")
	}
}

// 批量推送里字段越界（max_devices 等）：整批 400，前面的条目不落库。
func TestAdminSubsBatchRejectsInvalidFieldsWithoutPartialWrite(t *testing.T) {
	dir := t.TempDir()
	_, v, ts, ss := startupLike(t, dir)
	ah := NewAdminHandler(testConsoleKey, v, ts, ss)
	rec := adminDo(ah, http.MethodPost, "/admin/subs", map[string]any{"subs": []map[string]any{
		{"username": "good", "slug": "good123456", "token": "tok_good"},
		{"username": "bad", "slug": "bad1234567", "token": "tok_bad", "max_devices": 999},
	}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("batch with an invalid field = %d, want 400", rec.Code)
	}
	if len(ss.ListUserSubs()) != 0 {
		t.Fatal("first entry was written although the batch was rejected")
	}
}
