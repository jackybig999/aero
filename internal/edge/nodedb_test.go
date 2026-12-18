// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// 2.0.x 的 sub_meta.json 真实形状：节点默认文档 + 管理员 slug + user_subs（含重名用户、过期用户、带限额用户）。
const legacySubMeta = `{
  "admin_slug": "root123",
  "document": {"version":"aero/3.0","servers":[{"name":"default","host":"n1.example.com","address":"n1.example.com","token":"t","sni":"n1.example.com","protocol":"connect-ip"}]},
  "user_subs": {
    "alice123456": {"username":"alice","slug":"alice123456","token":"tok_alice","expireAt":0,"createdAt":1700000000},
    "alice654321": {"username":"alice","slug":"alice654321","token":"tok_alice2","expireAt":1800000000,"trafficLimitBytes":5000000,"createdAt":1700000100},
    "bob000111": {"username":"bob","slug":"bob000111","token":"tok_bob","expire_at":1,"traffic_limit_bytes":100,"created_at":1690000000,
      "servers":[{"name":"own","host":"n1.example.com","address":"n1.example.com","token":"x","sni":"n1.example.com","protocol":"connect-ip"}]}
  }
}`

func writeLegacy(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "sub_meta.json"), []byte(legacySubMeta), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNodeDBMigratesLegacyUsers(t *testing.T) {
	dir := t.TempDir()
	writeLegacy(t, dir)
	s, err := NewSubStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// 三个用户都在，重名用户（alice）两条都保留，字段（含旧的 snake_case 别名）原样带过来
	users := s.ListUserSubs()
	if len(users) != 3 {
		t.Fatalf("migrated %d users, want 3", len(users))
	}
	a2 := mustUser(t, s, "alice654321")
	if a2.Username != "alice" || a2.Token != "tok_alice2" || a2.ExpireAt != 1800000000 || a2.TrafficLimitBytes != 5000000 || a2.CreatedAt != 1700000100 {
		t.Fatalf("alice654321 changed in migration: %+v", a2)
	}
	bob := mustUser(t, s, "bob000111")
	if bob.ExpireAt != 1 || bob.TrafficLimitBytes != 100 || bob.CreatedAt != 1690000000 || len(bob.Servers) != 1 || bob.Servers[0].Name != "own" {
		t.Fatalf("bob000111 changed in migration: %+v", bob)
	}
	// uid 沿用旧派生值（usage.db 里的历史计量与 C4/C6 账户不断）；周期起点 = 创建时刻（行为不变）
	for _, u := range users {
		if u.UID != localUID(u.Slug) {
			t.Fatalf("%s uid=%q, want legacy-derived %q", u.Slug, u.UID, localUID(u.Slug))
		}
		if u.periodStart() != u.CreatedAt {
			t.Fatalf("%s period start %d != created %d", u.Slug, u.periodStart(), u.CreatedAt)
		}
		if u.PeriodStart != 0 {
			t.Fatalf("%s period_start=%d: migration must not freeze a copy of created_at", u.Slug, u.PeriodStart)
		}
		if u.Rev != 1 {
			t.Fatalf("%s rev=%d, want 1", u.Slug, u.Rev)
		}
	}
	// 配额条目与迁移前完全一致
	for _, e := range localAccountEntries(users) {
		if e.Quota.WindowStart == 0 {
			t.Fatalf("entry %s lost its window start", e.UID)
		}
	}

	// 旧文件已归档（逐字节相同、权限 0600），sub_meta.json 只剩节点自己的文档
	matches, _ := filepath.Glob(filepath.Join(dir, "archive", "pre-2.1.0-*", "sub_meta.json"))
	if len(matches) != 1 {
		t.Fatalf("archive copies = %v, want exactly 1", matches)
	}
	if b, _ := os.ReadFile(matches[0]); string(b) != legacySubMeta {
		t.Fatal("archived sub_meta.json differs from the original")
	}
	if st, _ := os.Stat(matches[0]); st.Mode().Perm() != 0o600 {
		t.Fatalf("archive mode = %v, want 0600", st.Mode().Perm())
	}
	raw, err := os.ReadFile(filepath.Join(dir, "sub_meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "user_subs") || strings.Contains(string(raw), "tok_alice") {
		t.Fatalf("sub_meta.json still holds users after migration:\n%s", raw)
	}
	var doc SubMeta
	if err := json.Unmarshal(raw, &doc); err != nil || doc.AdminSlug != "root123" || len(doc.Document.Servers) != 1 {
		t.Fatalf("sub_meta.json lost the node's own document: err=%v doc=%+v", err, doc)
	}
	// users.db 权限 0600
	if st, err := os.Stat(filepath.Join(dir, "users.db")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("users.db: err=%v mode=%v", err, st)
	}

	// 再次打开：不重复导入、不再产生第二份归档；改动已落库
	if _, err := s.ndb.putUser(func() UserSub { u := mustUser(t, s, "alice123456"); u.ExpireAt = 42; return u }()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	re, err := NewSubStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer re.Close()
	if got := re.ListUserSubs(); len(got) != 3 {
		t.Fatalf("after reopen: %d users", len(got))
	}
	if mustUser(t, re, "alice123456").ExpireAt != 42 {
		t.Fatal("edit lost after reopen")
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "archive", "*", "sub_meta.json")); len(m) != 1 {
		t.Fatalf("reopen created another archive: %v", m)
	}
}

// 导入中途失败：整体回滚（库里没有半截用户、没有已导入标记），旧文件原样保留，下次启动重试成功。
// 失败用库触发器注入（排序后 bob000111 是最后一个：前两个已经写进事务），生产代码里没有测试钩子。
func TestNodeDBMigrationFailureRollsBackAndRetries(t *testing.T) {
	dir := t.TempDir()
	writeLegacy(t, dir)
	pre, err := openNodeDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pre.db.Exec(`CREATE TRIGGER fail_bob BEFORE INSERT ON users WHEN NEW.slug = 'bob000111' BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	_ = pre.Close()
	if _, err := NewSubStore(dir); err == nil {
		t.Fatal("migration must fail when an insert fails")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "sub_meta.json")); string(b) != legacySubMeta {
		t.Fatal("sub_meta.json was modified by a failed migration")
	}
	ndb, err := openNodeDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	if us, _ := ndb.loadUsers(); len(us) != 0 {
		t.Fatalf("failed migration left %d users in the db", len(us))
	}
	if _, ok, _ := ndb.metaGet(metaUsersMigrated); ok {
		t.Fatal("failed migration wrote the migrated marker")
	}
	if _, err := ndb.db.Exec(`DROP TRIGGER fail_bob`); err != nil {
		t.Fatal(err)
	}
	_ = ndb.Close()

	s, err := newSubStoreT(t, dir) // 重试
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if len(s.ListUserSubs()) != 3 {
		t.Fatalf("retry migrated %d users, want 3", len(s.ListUserSubs()))
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "archive", "*", "sub_meta.json")); len(m) != 1 {
		t.Fatalf("failed attempt + retry left %d archives, want 1 (same content, same archive)", len(m))
	}
}

// 标记已写、sub_meta.json 里又出现用户（升级→降回 2.0.x 新增用户→再升级；或迁移提交后、改写 json 前崩溃）：
// 不导入（避免复活已删除的用户），但这些数据随后会被丢弃，所以必须先归档并告警。
func TestNodeDBStaleLegacyUsersAreArchivedNotImported(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSubStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	writeLegacy(t, dir)
	var logs strings.Builder
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	re, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(re.ListUserSubs()); n != 0 {
		t.Fatalf("stale sub_meta.json users were imported: %d", n)
	}
	m, _ := filepath.Glob(filepath.Join(dir, "archive", "pre-2.1.0-*", "sub_meta.json"))
	if len(m) != 1 {
		t.Fatalf("stale users were not archived: %v", m)
	}
	if b, _ := os.ReadFile(m[0]); string(b) != legacySubMeta {
		t.Fatal("archived copy differs")
	}
	if !strings.Contains(logs.String(), "NOT imported") {
		t.Fatalf("no warning logged: %q", logs.String())
	}
	// 之后保存会丢掉 sub_meta.json 里的 user_subs（归档已留）
	if err := re.Ensure(EnsureSubParams{Name: "default", Address: "n1.example.com", SNI: "n1.example.com", Token: "t"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "sub_meta.json")); strings.Contains(string(b), "user_subs") {
		t.Fatal("sub_meta.json still holds users")
	}
}

// users.db 是新建的、但 archive 里有迁移前的归档（例如 users.db 被误删）：告警，提示从归档恢复。
func TestNodeDBMissingDBWithArchiveWarns(t *testing.T) {
	dir := t.TempDir()
	writeLegacy(t, dir)
	s, err := NewSubStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	for _, f := range []string{"users.db", "users.db-wal", "users.db-shm"} {
		_ = os.Remove(filepath.Join(dir, f))
	}
	var logs strings.Builder
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	re, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(re.ListUserSubs()) != 0 || !strings.Contains(logs.String(), "is new but") {
		t.Fatalf("users=%d logs=%q", len(re.ListUserSubs()), logs.String())
	}
}

// 信任边界：调用方传入的 uid 被忽略（新用户一律库内生成，不得与中台账户 uid 撞车）；越界字段被拒绝且不落库。
func TestNodeDBTrustBoundary(t *testing.T) {
	s, err := newSubStoreT(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertUserSub(UserSub{Username: "dave", Slug: "dave111111", Token: "tok_d", UID: "u_abcdef-7"}); err != nil {
		t.Fatal(err)
	}
	if got := mustUser(t, s, "dave111111").UID; got == "u_abcdef-7" || !strings.HasPrefix(got, "edge_") {
		t.Fatalf("caller-supplied uid was trusted: %q", got)
	}
	bad := []UserSub{
		{MaxDevices: 65}, {MaxDevices: -1}, {BwBps: -5}, {PeriodStart: -1}, {PeriodStart: time.Now().Add(48 * time.Hour).Unix()},
		{Tier: "Bad Tier!"}, {Classes: []string{"nope"}}, {Classes: []string{"default", "ai", "browser", "game", "default"}},
	}
	for i, b := range bad {
		b.Username, b.Slug, b.Token = "eve", "eve00000"+string(rune('1'+i)), "tok_e"
		err := s.UpsertUserSub(b)
		if !errors.Is(err, errInvalidUserField) {
			t.Fatalf("case %d (%+v): err=%v, want errInvalidUserField", i, b, err)
		}
		if _, ok := s.GetUserSub(b.Slug); ok {
			t.Fatalf("case %d: invalid user was stored", i)
		}
	}
	// 合法边界值通过
	if err := s.UpsertUserSub(UserSub{Username: "ok", Slug: "okay000001", Token: "t", MaxDevices: 64, Tier: "pro_1", Classes: []string{"default", "ai"}}); err != nil {
		t.Fatalf("valid edge values rejected: %v", err)
	}
}

// 写库在事务内失败（不止“库已关闭”）：内存副本必须保持不变（触发器让 INSERT/DELETE 失败）。
func TestNodeDBFailureInsideTxKeepsMemory(t *testing.T) {
	dir := t.TempDir()
	s, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertUserSub(UserSub{Username: "frank", Slug: "frank11111", Token: "old"}); err != nil {
		t.Fatal(err)
	}
	for _, trg := range []string{
		`CREATE TRIGGER f_ins BEFORE INSERT ON users BEGIN SELECT RAISE(ABORT, 'no insert'); END`,
		`CREATE TRIGGER f_upd BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT, 'no update'); END`,
		`CREATE TRIGGER f_del BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT, 'no delete'); END`,
	} {
		if _, err := s.ndb.db.Exec(trg); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UpsertUserSub(UserSub{Username: "gina", Slug: "gina111111", Token: "t"}); err == nil {
		t.Fatal("insert must fail")
	}
	if _, ok := s.GetUserSub("gina111111"); ok {
		t.Fatal("failed insert left the user in memory")
	}
	if err := s.UpsertUserSub(UserSub{Username: "frank", Slug: "frank11111", Token: "new"}); err == nil {
		t.Fatal("update must fail")
	}
	if got := mustUser(t, s, "frank11111"); got.Token != "old" || got.Rev != 1 {
		t.Fatalf("failed update changed memory: %+v", got)
	}
	if err := s.DeleteUserSub("frank11111"); err == nil {
		t.Fatal("delete must fail")
	}
	if _, ok := s.GetUserSub("frank11111"); !ok {
		t.Fatal("failed delete removed the user from memory")
	}
}

// 没有旧文件、或旧文件里没有用户：不产生归档，只写标记；之后旧文件里出现的 user_subs 不会被再次导入。
func TestNodeDBFreshAndMarkerPreventsReimport(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSubStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.ListUserSubs()) != 0 {
		t.Fatal("fresh store has users")
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "archive", "*")); len(m) != 0 {
		t.Fatalf("fresh store created archives: %v", m)
	}
	_ = s.Close()
	writeLegacy(t, dir) // 事后放进一份带用户的旧文件：已有标记，不再导入（避免旧数据复活已删除的用户；归档见 StaleLegacy 测试）
	re, err := NewSubStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer re.Close()
	if n := len(re.ListUserSubs()); n != 0 {
		t.Fatalf("stale sub_meta.json users were re-imported: %d", n)
	}
}

func TestNodeDBUIDAndRev(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSubStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.UpsertUserSub(UserSub{Username: "carol", Slug: "carol111111", Token: "tok_c"}); err != nil {
		t.Fatal(err)
	}
	c := mustUser(t, s, "carol111111")
	if !regexp.MustCompile(`^edge_[0-9a-f]{16}$`).MatchString(c.UID) {
		t.Fatalf("new user uid = %q, want edge_ + 16 hex", c.UID)
	}
	if c.UID == localUID("carol111111") {
		t.Fatal("new users must get a random uid, not the slug-derived one")
	}
	// 再写同一个 slug（例如换 token）：uid 不变、rev 递增
	c.Token = "tok_c2"
	c.UID = "edge_ffffffffffffffff" // 调用方传别的 uid 也不能改掉库里的
	if err := s.UpsertUserSub(c); err != nil {
		t.Fatal(err)
	}
	c2 := mustUser(t, s, "carol111111")
	if c2.UID == "edge_ffffffffffffffff" || c2.Rev != 2 || c2.Token != "tok_c2" {
		t.Fatalf("after second write: uid=%q rev=%d token=%q", c2.UID, c2.Rev, c2.Token)
	}
	// 两个不同新用户的 uid 不同；重名（username 相同、slug 不同）允许（旧版本就允许）
	if err := s.UpsertUserSub(UserSub{Username: "carol", Slug: "carol222222", Token: "tok_c3"}); err != nil {
		t.Fatal(err)
	}
	if mustUser(t, s, "carol222222").UID == c2.UID {
		t.Fatal("two users share a uid")
	}
	// 删除落库
	if err := s.DeleteUserSub("carol111111"); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	re, err := NewSubStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer re.Close()
	if _, ok := re.GetUserSub("carol111111"); ok {
		t.Fatal("deleted user came back")
	}
	if _, ok := re.GetUserSub("carol222222"); !ok {
		t.Fatal("remaining user missing")
	}
}

// 库版本比程序新：拒绝启动而不是静默按旧结构读写（降级保护）。
func TestNodeDBRejectsNewerSchema(t *testing.T) {
	dir := t.TempDir()
	n, err := openNodeDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.db.Exec(`PRAGMA user_version = 99`); err != nil {
		t.Fatal(err)
	}
	_ = n.Close()
	if _, err := openNodeDB(dir); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("err=%v, want newer-schema refusal", err)
	}
}

// newSubStoreT 打开 SubStore 并在测试结束时关闭节点库（Windows 上未关闭的库文件会让 TempDir 清理失败）。
func newSubStoreT(t testing.TB, dir string) (*SubStore, error) {
	t.Helper()
	s, err := NewSubStore(dir)
	if err == nil {
		t.Cleanup(func() { _ = s.Close() })
	}
	return s, err
}

// 管理接口（旧 /admin/subs 推送，批量 subs 形式会把整个 UserSub 解码进来）的信任边界：请求体里的 uid 被忽略，越界字段返回 400 且不落库。
func TestAdminSubsRejectsUntrustedFields(t *testing.T) {
	dir := t.TempDir()
	store, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	validator := NewValidator()
	tokenStore, err := openTokenStoreT(t, dir, validator)
	if err != nil {
		t.Fatal(err)
	}
	const key = "secretKey123"
	ah := NewAdminHandler(key, validator, tokenStore, store)
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/admin/subs", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "127.0.0.1:1234"
		rec := httptest.NewRecorder()
		if !ah.TryServe(rec, req) {
			t.Fatal("admin handler did not serve /admin/subs")
		}
		return rec
	}
	if rec := post(`{"subs":[{"username":"hank","slug":"hank111111","token":"tok_h","uid":"u_abcdef-7"}]}`); rec.Code != http.StatusOK {
		t.Fatalf("valid push: %d %s", rec.Code, rec.Body.String())
	}
	if got := mustUser(t, store, "hank111111").UID; got == "u_abcdef-7" || !strings.HasPrefix(got, "edge_") {
		t.Fatalf("pushed uid was trusted: %q", got)
	}
	rec := post(`{"subs":[{"username":"ivan","slug":"ivan111111","token":"tok_i","max_devices":999}]}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("out-of-range max_devices: %d, want 400", rec.Code)
	}
	if _, ok := store.GetUserSub("ivan111111"); ok {
		t.Fatal("rejected user was stored")
	}
}
