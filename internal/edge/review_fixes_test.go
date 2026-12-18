// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// breakWrites 把数据目录临时改名挪走，使目录内的原子写（CreateTemp+rename）必然失败（root 也一样）；
// 返回恢复函数，恢复后目录内容原样回来。
func breakWrites(t *testing.T, dir string) (restore func()) {
	t.Helper()
	gone := dir + ".gone"
	if err := os.Rename(dir, gone); err != nil {
		t.Fatalf("rename %s: %v", dir, err)
	}
	done := false
	return func() {
		if done {
			return
		}
		done = true
		if err := os.Rename(gone, dir); err != nil {
			t.Fatalf("restore %s: %v", dir, err)
		}
	}
}

// breakUserWrites 让节点库的写入失败（关闭库连接）；restore 重新打开。用户数据在 users.db，
// 所以用户相关的“写失败回滚”回归测试改为破坏库，而不是移走目录（目录被移走后已打开的库文件仍可写）。
func breakUserWrites(t *testing.T, s *SubStore, dir string) (restore func()) {
	t.Helper()
	if err := s.ndb.Close(); err != nil {
		t.Fatalf("close node db: %v", err)
	}
	return func() {
		ndb, err := openNodeDB(dir)
		if err != nil {
			t.Fatalf("reopen node db: %v", err)
		}
		s.ndb = ndb
	}
}

// 回归（E2-2）：落盘失败必须回滚内存，否则之后一次成功写盘会把失败那条一起写进 sub_meta.json。
func TestSubStoreUpsertRollsBackOnSaveFailure(t *testing.T) {
	dir := t.TempDir()
	s, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	restore := breakUserWrites(t, s, dir)
	if err := s.UpsertUserSub(UserSub{Slug: "failed01", Username: "failed", Token: "t1"}); err == nil {
		t.Fatal("Upsert must fail when disk write fails")
	}
	if _, ok := s.GetUserSub("failed01"); ok {
		t.Fatal("failed upsert left the entry in memory")
	}
	restore()
	if err := s.UpsertUserSub(UserSub{Slug: "okay0001", Username: "okay", Token: "t2"}); err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	re, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := re.GetUserSub("failed01"); ok {
		t.Fatal("failed entry resurrected after the next successful write")
	}
	if _, ok := re.GetUserSub("okay0001"); !ok {
		t.Fatal("successful entry missing after reload")
	}
}

func TestSubStoreUpsertRollbackRestoresPrevious(t *testing.T) {
	dir := t.TempDir()
	s, _ := newSubStoreT(t, dir)
	if err := s.UpsertUserSub(UserSub{Slug: "u0000001", Username: "u", Token: "old"}); err != nil {
		t.Fatal(err)
	}
	restore := breakUserWrites(t, s, dir)
	defer restore()
	if err := s.UpsertUserSub(UserSub{Slug: "u0000001", Username: "u", Token: "new"}); err == nil {
		t.Fatal("expected save failure")
	}
	if got, _ := s.GetUserSub("u0000001"); got.Token != "old" {
		t.Fatalf("token after failed overwrite = %q, want old", got.Token)
	}
}

func TestSubStoreDeleteRollsBackOnSaveFailure(t *testing.T) {
	dir := t.TempDir()
	s, _ := newSubStoreT(t, dir)
	if err := s.UpsertUserSub(UserSub{Slug: "keep0001", Username: "keep", Token: "t"}); err != nil {
		t.Fatal(err)
	}
	restore := breakUserWrites(t, s, dir)
	if err := s.DeleteUserSub("keep0001"); err == nil {
		t.Fatal("Delete must fail when disk write fails")
	}
	if _, ok := s.GetUserSub("keep0001"); !ok {
		t.Fatal("failed delete removed the entry from memory but not from disk")
	}
	restore()
	re, _ := newSubStoreT(t, dir)
	if _, ok := re.GetUserSub("keep0001"); !ok {
		t.Fatal("entry lost after reload")
	}
}

// 回归（E2-3）：TokenStore 落库失败必须回滚内存；用户 token 不落库，所以不受影响（用库触发器注入失败）。
func TestTokenStoreAddRemoveRollbackOnSaveFailure(t *testing.T) {
	dir := t.TempDir()
	v := NewValidator()
	ts, err := openTokenStoreT(t, dir, v)
	if err != nil {
		t.Fatal(err)
	}
	trig := func(name, when string) {
		t.Helper()
		if _, err := ts.ndb.db.Exec(`CREATE TRIGGER ` + name + ` BEFORE ` + when + ` ON tokens BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
			t.Fatal(err)
		}
	}
	untrig := func(name string) {
		t.Helper()
		if _, err := ts.ndb.db.Exec(`DROP TRIGGER ` + name); err != nil {
			t.Fatal(err)
		}
	}
	trig("f_ins", "INSERT")
	if err := ts.Add("tok_fail", "x", time.Hour); err == nil {
		t.Fatal("Add must fail when the db write fails")
	}
	if v.Validate("tok_fail") {
		t.Fatal("token that failed to persist is live in memory")
	}
	// 用户 token 不落库：库写入坏了也能登记（它由用户行推导，重启后由同步重新挂上）
	if err := ts.Add("tok_user", "user:u1", time.Hour); err != nil {
		t.Fatalf("user token must not depend on the tokens table: %v", err)
	}
	untrig("f_ins")
	if err := ts.Add("tok_ok", "x", time.Hour); err != nil {
		t.Fatal(err)
	}
	trig("f_del", "DELETE")
	if err := ts.Remove("tok_ok"); err == nil {
		t.Fatal("Remove must fail when the db write fails")
	}
	if !v.Validate("tok_ok") {
		t.Fatal("token removed in memory although the db still holds it (would resurrect on restart)")
	}
}

func newAdminTestRig(t *testing.T) (*AdminHandler, *Validator, *TokenStore, *SubStore, string) {
	t.Helper()
	dir := t.TempDir()
	v := NewValidator()
	ts, err := openTokenStoreT(t, dir, v)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	return NewAdminHandler(testConsoleKey, v, ts, ss), v, ts, ss, dir
}

func adminDo(h *AdminHandler, method, target string, body any) *httptest.ResponseRecorder {
	var rd *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, rd)
	req.Header.Set("Authorization", "Bearer "+testConsoleKey)
	rec := httptest.NewRecorder()
	h.TryServe(rec, req)
	return rec
}

// 回归（E3-1）：中台对同 slug 换 token，旧 token 必须被撤销。
func TestAdminUpsertSameSlugRevokesOldToken(t *testing.T) {
	h, v, _, ss, _ := newAdminTestRig(t)
	if rec := adminDo(h, http.MethodPost, "/admin/subs", map[string]any{"username": "carol", "slug": "carol123456", "token": "tok_old"}); rec.Code != 200 {
		t.Fatalf("first upsert = %d", rec.Code)
	}
	if !v.Validate("tok_old") {
		t.Fatal("old token should be live")
	}
	if rec := adminDo(h, http.MethodPost, "/admin/subs", map[string]any{"username": "carol", "slug": "carol123456", "token": "tok_new"}); rec.Code != 200 {
		t.Fatalf("second upsert = %d %s", rec.Code, rec.Body.String())
	}
	if v.Validate("tok_old") {
		t.Fatal("old token of the same slug stayed valid after token swap")
	}
	if !v.Validate("tok_new") {
		t.Fatal("new token is not valid")
	}
	if got, _ := ss.GetUserSub("carol123456"); got.Token != "tok_new" {
		t.Fatalf("sub token = %q", got.Token)
	}
}

// 回归（E2-3，2a-2 改写）：删用户行失败时整体不变——订阅还在、token 仍有效，返回 500；恢复后删除成功且 token 立即失效。
// （用户 token 不落库、撤销不会失败，所以顺序改为先删行再撤销：反过来会留下“用户在、token 被撤”的半状态，重启后 token 又被推导回来。）
func TestAdminDeleteSubKeepsSubWhenDeleteFails(t *testing.T) {
	h, v, _, ss, _ := newAdminTestRig(t)
	if rec := adminDo(h, http.MethodPost, "/admin/subs", map[string]any{"username": "dave", "slug": "dave123456", "token": "tok_dave"}); rec.Code != 200 {
		t.Fatalf("upsert = %d", rec.Code)
	}
	if _, err := ss.ndb.db.Exec(`CREATE TRIGGER f_del BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	rec := adminDo(h, http.MethodDelete, "/admin/subs?slug=dave123456", nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("delete with failing user db = %d, want 500", rec.Code)
	}
	if _, ok := ss.GetUserSub("dave123456"); !ok {
		t.Fatal("subscription disappeared although the db delete failed")
	}
	if !v.Validate("tok_dave") {
		t.Fatal("token revoked although the user row is still there")
	}
	if _, err := ss.ndb.db.Exec(`DROP TRIGGER f_del`); err != nil {
		t.Fatal(err)
	}
	if rec := adminDo(h, http.MethodDelete, "/admin/subs?slug=dave123456", nil); rec.Code != 200 {
		t.Fatalf("delete after recovery = %d", rec.Code)
	}
	if v.Validate("tok_dave") {
		t.Fatal("token still valid after delete")
	}
}

// E3 建议：edge 在信任边界校验 slug / 用户名。
func TestAdminUpsertRejectsUnsafeSlugAndUsername(t *testing.T) {
	h, _, _, ss, _ := newAdminTestRig(t)
	cases := []map[string]any{
		{"username": "ok", "slug": `a"b123`, "token": "t1"},
		{"username": "ok", "slug": `a\b123`, "token": "t1"},
		{"username": "ok", "slug": `a<b123`, "token": "t1"},
		{"username": "ok", "slug": "a b123", "token": "t1"},
		{"username": "ok", "slug": "a'b123", "token": "t1"},
		{"username": `x"y`, "slug": "okslug01", "token": "t1"},
		{"username": "x<y", "slug": "okslug01", "token": "t1"},
	}
	for i, c := range cases {
		if rec := adminDo(h, http.MethodPost, "/admin/subs", c); rec.Code != http.StatusBadRequest {
			t.Errorf("case %d (%v) = %d, want 400", i, c, rec.Code)
		}
	}
	if n := len(ss.ListUserSubs()); n != 0 {
		t.Fatalf("%d subs stored from rejected requests", n)
	}
	if rec := adminDo(h, http.MethodPost, "/admin/subs", map[string]any{"username": "good_user", "slug": "good_user123456", "token": "t1"}); rec.Code != 200 {
		t.Fatalf("valid request = %d", rec.Code)
	}
}

// newConsoleRig 返回完整 Server 上的控制台处理器：旧 /console/api/users 现在是 C13 业务函数（Server 的方法）的薄包装，
// 不再能脱离 Server 单独运行。Validator 里有引导 token，计数断言要相对基线。
func newConsoleRig(t *testing.T) (*ConsoleHandler, *Validator, *SubStore, string) {
	t.Helper()
	srv, dir := setupTestConsole(t, testConsoleKey)
	t.Cleanup(srv.Close)
	return srv.consoleHandler, srv.tokenStore.v, srv.subStore, dir
}

func consoleCall(fn func(http.ResponseWriter, *http.Request), method, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	rec := httptest.NewRecorder()
	fn(rec, req)
	return rec
}

// 回归（E3-1）：控制台重复创建同 slug 用户返回 409，旧 token 不被孤立。
func TestConsoleCreateUserDuplicateSlugConflict(t *testing.T) {
	h, v, ss, _ := newConsoleRig(t)
	body := `{"username":"erin","code":"abc123"}`
	rec := consoleCall(h.handleAPICreateUser, http.MethodPost, "/console/api/users", body)
	if rec.Code != 200 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body.String())
	}
	n := v.Count()
	rec = consoleCall(h.handleAPICreateUser, http.MethodPost, "/console/api/users", body)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate create = %d, want 409", rec.Code)
	}
	if v.Count() != n {
		t.Fatalf("token count %d -> %d: duplicate create minted an orphan token", n, v.Count())
	}
	if len(ss.ListUserSubs()) != 1 {
		t.Fatal("duplicate create changed subs")
	}
}

// 回归（E3-1）：订阅没写成时，刚签的 token 要撤销。
func TestConsoleCreateUserUpsertFailureRevokesToken(t *testing.T) {
	h, v, ss, _ := newConsoleRig(t)
	base := v.Count()
	if _, err := ss.ndb.db.Exec(`CREATE TRIGGER f_ins BEFORE INSERT ON users BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	rec := consoleCall(h.handleAPICreateUser, http.MethodPost, "/console/api/users", `{"username":"frank","code":"abc123"}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("create with failing sub store = %d", rec.Code)
	}
	if v.Count() != base {
		t.Fatalf("orphan token left behind: %d -> %d", base, v.Count())
	}
}

// 回归（E2-3，2a-2 改写）：控制台删用户时删行失败，返回 500，订阅与 token 都保持原样；恢复后删除成功。
func TestConsoleDeleteUserKeepsSubWhenDeleteFails(t *testing.T) {
	h, v, ss, _ := newConsoleRig(t)
	base := v.Count()
	if rec := consoleCall(h.handleAPICreateUser, http.MethodPost, "/console/api/users", `{"username":"gina","code":"abc123"}`); rec.Code != 200 {
		t.Fatalf("create = %d", rec.Code)
	}
	if _, err := ss.ndb.db.Exec(`CREATE TRIGGER f_del BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	rec := consoleCall(h.handleAPIDeleteUser, http.MethodDelete, "/console/api/users?slug=ginaabc123", "")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("delete = %d, want 500", rec.Code)
	}
	if _, ok := ss.GetUserSub("ginaabc123"); !ok {
		t.Fatal("subscription deleted although the db delete failed")
	}
	if v.Count() != base+1 {
		t.Fatalf("token count = %d, want %d", v.Count(), base+1)
	}
	if _, err := ss.ndb.db.Exec(`DROP TRIGGER f_del`); err != nil {
		t.Fatal(err)
	}
	if rec := consoleCall(h.handleAPIDeleteUser, http.MethodDelete, "/console/api/users?slug=ginaabc123", ""); rec.Code != 200 {
		t.Fatalf("delete after recovery = %d", rec.Code)
	}
	if v.Count() != base {
		t.Fatalf("token count after delete = %d, want %d", v.Count(), base)
	}
}

// verifyHookStore 包装账号库：Verify 之后立刻执行钩子（模拟 Verify 与 Issue 之间改密码）。
type verifyHookStore struct {
	AdminAccountStore
	afterVerify func()
	verifyErr   error
}

func (s *verifyHookStore) Verify(u, p string) (bool, int64, error) {
	if s.verifyErr != nil {
		return false, 0, s.verifyErr
	}
	ok, epoch, err := s.AdminAccountStore.Verify(u, p)
	if s.afterVerify != nil {
		s.afterVerify()
	}
	return ok, epoch, err
}

func loginReq(srv *Server, user, pass, ip string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	req := httptest.NewRequest(http.MethodPost, ConsoleShellPath(testConsoleKey)+"login", bytes.NewReader(body))
	req.RemoteAddr = ip
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

// 回归（E3-2）：Verify 与 Issue 之间改了密码，旧密码不能换到新 epoch 的会话。
func TestConsoleLoginRejectsPasswordChangedBetweenVerifyAndIssue(t *testing.T) {
	srv, _, user, pass, _ := setupTestConsoleWithSession(t, testConsoleKey)
	defer srv.Close()
	inner := srv.consoleHandler.accounts
	hook := &verifyHookStore{AdminAccountStore: inner}
	hook.afterVerify = func() {
		if _, err := inner.SetPassword("BrandNewPassword!42"); err != nil {
			t.Errorf("SetPassword: %v", err)
		}
	}
	srv.consoleHandler.accounts = hook
	rec := loginReq(srv, user, pass, "198.51.100.61:1")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("login racing a password change = %d %s, want 401", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"token"`) {
		t.Fatal("a session token was issued with the old password")
	}
}

// 登录路径遇到存储错误：500 并且不计入封禁表（管理员不应被自己的坏文件锁在外面）。
func TestConsoleLoginStorageErrorIs500AndNotJailed(t *testing.T) {
	srv, _, user, pass, _ := setupTestConsoleWithSession(t, testConsoleKey)
	defer srv.Close()
	srv.consoleHandler.accounts = &verifyHookStore{AdminAccountStore: srv.consoleHandler.accounts, verifyErr: errors.New("parse admin account: boom")}
	for i := 0; i < 6; i++ {
		if rec := loginReq(srv, user, pass, "198.51.100.62:1"); rec.Code != http.StatusInternalServerError {
			t.Fatalf("login #%d with broken account store = %d, want 500", i, rec.Code)
		}
	}
	if srv.quicServer.AuthJail().IsBanned("198.51.100.62") {
		t.Fatal("storage errors were counted as authentication failures")
	}
}

func signSessionPayload(s *ConsoleSessions, p consoleSessionPayload) string {
	raw, _ := json.Marshal(p)
	body := "v1." + base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// E3 建议：本节点签名但 iat 在未来、exp 远超 TTL 的 token 不被接受。
func TestConsoleSessionRejectsAbnormalTimes(t *testing.T) {
	dir := t.TempDir()
	accts := OpenAdminAccountStore(dir)
	if _, _, err := accts.Init(); err != nil {
		t.Fatal(err)
	}
	acct, _ := accts.Load()
	s, err := NewConsoleSessions(dir, accts)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	good := consoleSessionPayload{U: acct.Username, E: acct.Epoch, Iat: now.Unix(), Exp: now.Add(consoleSessionTTL).Unix()}
	if _, _, ok := s.Verify(signSessionPayload(s, good)); !ok {
		t.Fatal("well-formed session rejected")
	}
	futureIat := good
	futureIat.Iat = now.Add(time.Hour).Unix()
	if _, _, ok := s.Verify(signSessionPayload(s, futureIat)); ok {
		t.Fatal("token with iat in the future accepted")
	}
	longExp := good
	longExp.Exp = now.Add(10 * 365 * 24 * time.Hour).Unix()
	if _, _, ok := s.Verify(signSessionPayload(s, longExp)); ok {
		t.Fatal("token with exp far beyond TTL accepted")
	}
}

// 回归（E3 建议）：两个存储实例（相当于命令行与服务两个进程）并发改密码，
// 不能返回相同的 epoch（后写者覆盖先写者而不自知）。
func TestAdminAccountSetPasswordConcurrentWritersGetDistinctEpochs(t *testing.T) {
	dir := t.TempDir()
	a := OpenAdminAccountStore(dir)
	b := OpenAdminAccountStore(dir)
	if _, _, err := a.Init(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	seen := map[int64]int{}
	for i, st := range []AdminAccountStore{a, b, a, b} {
		wg.Add(1)
		go func(i int, st AdminAccountStore) {
			defer wg.Done()
			ep, err := st.SetPassword("ConcurrentPassword!" + string(rune('A'+i)))
			if err != nil {
				if !errors.Is(err, ErrAdminAccountChanged) {
					t.Errorf("SetPassword: %v", err)
				}
				return
			}
			mu.Lock()
			seen[ep]++
			mu.Unlock()
		}(i, st)
	}
	wg.Wait()
	for ep, n := range seen {
		if n > 1 {
			t.Fatalf("epoch %d returned to %d writers: concurrent password changes overwrote each other", ep, n)
		}
	}
}
