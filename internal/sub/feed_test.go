// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"
)

type feedFixture struct {
	t      *testing.T
	store  *FeedNotifyStore
	usage  *UsageCollector
	feed   *FeedService
	issuer *TokenIssuer
	key    string
}

func newFeedFixture(t *testing.T) *feedFixture {
	t.Helper()
	store := NewFeedNotifyStore(NewMemoryUserStore())
	usage := newLedger(t, store)
	issuer, err := LoadOrCreateTokenIssuer(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("ab", 32)
	if err := usage.eps.Upsert(EndpointInfo{VPSID: 7, Host: "n7.example.com", Port: 443, Installed: true, FeedKeyHash: sha256Hex(key)}); err != nil {
		t.Fatal(err)
	}
	feed, err := NewFeedService(usage, store, issuer, usage.eps)
	if err != nil {
		t.Fatal(err)
	}
	store.SetNotifier(feed.Notify)
	usage.SetAccountNotifier(feed.Notify)
	return &feedFixture{t: t, store: store, usage: usage, feed: feed, issuer: issuer, key: key}
}

func (fx *feedFixture) user(name string, mutate func(*User)) *User {
	fx.t.Helper()
	u := &User{Username: name, UUID: "u_" + name, Status: true, SubToken: "aero_tok_" + name, ExpireAt: time.Now().Add(24 * time.Hour), AssignMode: AssignAll}
	if mutate != nil {
		mutate(u)
	}
	id, err := fx.store.CreateUser(u)
	if err != nil {
		fx.t.Fatal(err)
	}
	got, err := fx.store.GetUser(id)
	if err != nil {
		fx.t.Fatal(err)
	}
	fx.sync()
	return got
}

func (fx *feedFixture) sync() {
	fx.t.Helper()
	if err := fx.feed.ProcessDirty(); err != nil {
		fx.t.Fatal(err)
	}
}

func (fx *feedFixture) get(ctx context.Context, key, query, remote string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/v1/edge/feed?"+query, nil).WithContext(ctx)
	req.RemoteAddr = remote
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	rec := httptest.NewRecorder()
	fx.feed.ServeHTTP(rec, req)
	return rec
}

// verify 按契约验签并解析载荷（与 edge 的校验步骤一致）。
func (fx *feedFixture) verify(rec *httptest.ResponseRecorder) feedPayload {
	fx.t.Helper()
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		fx.t.Fatalf("status %d %s", rec.Code, rec.Body.String())
	}
	var env feedEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		fx.t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(fx.issuer.PublicKeyBase64())
	sig, err := base64.RawURLEncoding.DecodeString(env.Sig)
	if err != nil || env.Kid != fx.issuer.Kid() || !ed25519.Verify(pub, []byte(feedSignPrefix+env.Payload), sig) {
		fx.t.Fatalf("signature does not verify with token_issuers key")
	}
	if ed25519.Verify(pub, []byte("aero1."+env.Payload), sig) {
		fx.t.Fatal("signature must be domain-separated from C3 tokens")
	}
	raw, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		fx.t.Fatal(err)
	}
	var p feedPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		fx.t.Fatal(err)
	}
	if p.V != 1 || p.Kid != env.Kid || p.NodeID != "fk-"+sha256Hex(fx.key)[:16] {
		fx.t.Fatalf("payload header: %+v", p)
	}
	return p
}

func entryFor(p feedPayload, uid string) *feedEntry {
	for i := range p.Entries {
		if p.Entries[i].UID == uid {
			return &p.Entries[i]
		}
	}
	return nil
}

// 缺失/错误密钥：404（与未知路径不可区分），失败计入限速；合法密钥不受他人失败影响。
func TestFeedAuth(t *testing.T) {
	fx := newFeedFixture(t)
	remote := "198.51.100.77:1234"
	for i := 0; i < loginMaxFails; i++ {
		key := ""
		if i%2 == 1 {
			key = strings.Repeat("cd", 32)
		}
		if rec := fx.get(context.Background(), key, "", remote); rec.Code != http.StatusNotFound {
			t.Fatalf("attempt %d: %d", i, rec.Code)
		}
	}
	if rec := fx.get(context.Background(), "wrongwrongwrongwrongwrongwrongwrong", "", remote); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("after %d failures: %d, want 429", loginMaxFails, rec.Code)
	}
	if rec := fx.get(context.Background(), fx.key, "", remote); rec.Code != http.StatusOK {
		t.Fatalf("valid key from same address: %d", rec.Code)
	}
	limited := httptest.NewRequest(http.MethodGet, "/", nil)
	limited.RemoteAddr = remote
	loginLimiter.reset(feedLimitKey(limited)) // 与实际请求同一来源，-count>1 重复运行不受上一轮失败计数影响
}

// 条目内容：签名可验、绑定节点；token 哈希含账户 token 与启用中的订阅 token；状态按账户计算。
func TestFeedEntriesAndStates(t *testing.T) {
	fx := newFeedFixture(t)
	active := fx.user("active", nil)
	if err := fx.store.CreateSubscription(&Subscription{SubID: "sub_x", UserID: active.ID, SubSlug: "activex", SubToken: "aero_paid_tok",
		Status: true, SwitchStatus: "on", ExpireAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := fx.store.CreateSubscription(&Subscription{SubID: "sub_off", UserID: active.ID, SubSlug: "activeoff", SubToken: "aero_off_tok",
		Status: true, SwitchStatus: "off", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	fx.user("off", func(u *User) { u.Status = false })
	fx.user("old", func(u *User) { u.ExpireAt = time.Now().Add(-time.Minute) })
	staff := fx.user("boss", func(u *User) { u.IsStaff = true; u.ExpireAt = time.Time{} })
	full := fx.user("full", nil)
	if _, err := fx.usage.ResetTrafficPeriod(full, "order:f", time.Now().Add(-2*time.Hour), 100); err != nil {
		t.Fatal(err)
	}
	putUsage(t, fx.usage, "other-node", tokenUID(full), time.Now().Add(-time.Hour), 150)
	if err := fx.usage.ApplyPeriods(); err != nil {
		t.Fatal(err)
	}
	fx.sync()

	p := fx.verify(fx.get(context.Background(), fx.key, "since=0", "192.0.2.1:1"))
	if !p.Full || p.HasMore || len(p.Entries) != 5 {
		t.Fatalf("full snapshot: full=%v more=%v n=%d", p.Full, p.HasMore, len(p.Entries))
	}
	want := map[string]string{"active": accountActive, "off": accountDisabled, "old": accountExpired, "boss": accountActive, "full": accountQuotaExceeded}
	for name, st := range want {
		u, _ := fx.store.GetUserByUsername(name)
		e := entryFor(p, tokenUID(u))
		if e == nil || e.State != st {
			t.Fatalf("%s: %+v, want %s", name, e, st)
		}
	}
	e := entryFor(p, tokenUID(active))
	got := strings.Join(e.TokenSHA256, ",")
	if !strings.Contains(got, sha256Hex("aero_tok_active")) || !strings.Contains(got, sha256Hex("aero_paid_tok")) || strings.Contains(got, sha256Hex("aero_off_tok")) {
		t.Fatalf("token hashes: %v", e.TokenSHA256)
	}
	if s := entryFor(p, tokenUID(staff)); s.ExpireAt != 0 || s.Quota.LimitBytes != -1 {
		t.Fatalf("staff: %+v", s)
	}
	if f := entryFor(p, tokenUID(full)); f.Quota.LimitBytes != 100 || f.Quota.UsedElsewhereBytes != 150 {
		t.Fatalf("quota: %+v (node never metered: all usage is elsewhere)", f.Quota)
	}
}

// 增量游标：只含 rev > since；没有变化时不前进；since 大于当前最大 rev（中台回滚）或早于压缩点时返回全量。
func TestFeedIncrementalFullAndCompaction(t *testing.T) {
	fx := newFeedFixture(t)
	a := fx.user("a", nil)
	b := fx.user("b", nil)
	p0 := fx.verify(fx.get(context.Background(), fx.key, "since=0", "192.0.2.1:1"))
	if !p0.Full || len(p0.Entries) != 2 {
		t.Fatalf("initial: %+v", p0)
	}
	fx.feed.Notify(a.ID) // 内容未变：不前进
	fx.sync()
	p1 := fx.verify(fx.get(context.Background(), fx.key, fmt.Sprintf("since=%d", p0.Next), "192.0.2.1:1"))
	if p1.Full || len(p1.Entries) != 0 || p1.Next != p0.Next {
		t.Fatalf("no change: %+v", p1)
	}
	off := false
	if err := fx.store.UpdateUser(b.ID, UpdateUserParams{Status: &off}); err != nil {
		t.Fatal(err)
	}
	fx.sync()
	p2 := fx.verify(fx.get(context.Background(), fx.key, fmt.Sprintf("since=%d", p0.Next), "192.0.2.1:1"))
	if p2.Full || len(p2.Entries) != 1 || p2.Entries[0].UID != tokenUID(b) || p2.Entries[0].State != accountDisabled || p2.Next <= p0.Next {
		t.Fatalf("after disable: %+v", p2)
	}
	if p := fx.verify(fx.get(context.Background(), fx.key, "since=999999", "192.0.2.1:1")); !p.Full || len(p.Entries) != 2 {
		t.Fatalf("since beyond max rev must give full snapshot: %+v", p)
	}
	// 删除：下发一次 disabled，快照中不再出现
	if err := fx.store.DeleteUser(a.ID); err != nil {
		t.Fatal(err)
	}
	fx.sync()
	p3 := fx.verify(fx.get(context.Background(), fx.key, fmt.Sprintf("since=%d", p2.Next), "192.0.2.1:1"))
	if len(p3.Entries) != 1 || p3.Entries[0].UID != tokenUID(a) || p3.Entries[0].State != accountDisabled || p3.Entries[0].ExpireAt != 1 {
		t.Fatalf("tombstone: %+v", p3)
	}
	if p := fx.verify(fx.get(context.Background(), fx.key, "since=0", "192.0.2.1:1")); len(p.Entries) != 1 {
		t.Fatalf("snapshot must omit deleted: %+v", p)
	}
	// 压缩：删除标记超过保留期后清除，落后于压缩点的游标拿全量
	fx.feed.now = func() time.Time { return time.Now().Add(feedTombstoneKeep + time.Hour) }
	if err := fx.feed.compact(); err != nil {
		t.Fatal(err)
	}
	if p := fx.verify(fx.get(context.Background(), fx.key, fmt.Sprintf("since=%d", p2.Next), "192.0.2.1:1")); !p.Full {
		t.Fatalf("cursor before compaction point must get full snapshot: %+v", p)
	}
}

// 审核建议 1：只有种子、没有账户 token 的老账户，订阅按节点主机派生 token（DeriveNodeToken）；
// 该节点收到的条目必须含这个派生 token 的哈希（否则节点不认识它，既不计量也不执行配额/停用）。
func TestFeedIncludesDerivedNodeTokens(t *testing.T) {
	fx := newFeedFixture(t)
	u := fx.user("seedonly", func(u *User) { u.SubToken, u.SubTicketSeed = "", "seed-abc" })
	p := fx.verify(fx.get(context.Background(), fx.key, "since=0", "192.0.2.1:1"))
	want := sha256Hex(DeriveNodeToken("seed-abc", "n7.example.com"))
	var got []string
	for _, e := range p.Entries {
		if e.UID == tokenUID(u) {
			got = e.TokenSHA256
		}
	}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("derived token hash missing for this node: %v", got)
	}
	// 种子变化：rev 前进，节点拿到新派生 token
	seed2 := "seed-xyz"
	mem := fx.store.UserStore.(*MemoryUserStore)
	mem.mu.Lock()
	mem.users[u.ID].SubTicketSeed = seed2
	mem.mu.Unlock()
	fx.feed.Notify(u.ID)
	fx.sync()
	p2 := fx.verify(fx.get(context.Background(), fx.key, fmt.Sprintf("since=%d", p.Next), "192.0.2.1:1"))
	if len(p2.Entries) != 1 || p2.Entries[0].TokenSHA256[0] != sha256Hex(DeriveNodeToken(seed2, "n7.example.com")) {
		t.Fatalf("seed change not delivered: %+v", p2.Entries)
	}
}

// 审核建议 2：issued_at 跨进程单调——中台重启且时钟回拨后，签发值不低于上次进程签发过的值（节点不会一直拒收）。
func TestFeedIssuedAtMonotonicAcrossRestartAndClockRollback(t *testing.T) {
	fx := newFeedFixture(t)
	fx.user("mono", nil)
	p1 := fx.verify(fx.get(context.Background(), fx.key, "since=0", "192.0.2.1:1"))
	f2, err := NewFeedService(fx.usage, fx.store, fx.issuer, fx.usage.eps) // 模拟重启
	if err != nil {
		t.Fatal(err)
	}
	f2.now = func() time.Time { return time.Now().Add(-time.Hour) } // 时钟回拨 1 小时
	fx.feed = f2
	p2 := fx.verify(fx.get(context.Background(), fx.key, "since=0", "192.0.2.1:1"))
	if p2.IssuedAtMs < p1.IssuedAtMs {
		t.Fatalf("issued_at went backwards after restart: %d < %d", p2.IssuedAtMs, p1.IssuedAtMs)
	}
}

// 回归（审核 M1）：压缩点之后的全量快照超过一页时，续拉页（snapshot=1）不得再被判成全量，快照必须能完成。
func TestFeedMultiPageSnapshotAfterCompaction(t *testing.T) {
	fx := newFeedFixture(t)
	var users []*User
	for i := 0; i < 12; i++ {
		users = append(users, fx.user(fmt.Sprintf("snap%02d", i), nil))
	}
	fx.sync()
	if err := fx.store.DeleteUser(users[3].ID); err != nil {
		t.Fatal(err)
	}
	fx.sync()
	fx.feed.now = func() time.Time { return time.Now().Add(feedTombstoneKeep + time.Hour) }
	if err := fx.feed.compact(); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	since, pages := int64(0), 0
	for {
		q := fmt.Sprintf("since=%d&limit=5&wait=5", since)
		if pages > 0 {
			q += "&snapshot=1"
		}
		start := time.Now()
		p := fx.verify(fx.get(context.Background(), fx.key, q, "192.0.2.1:1"))
		if pages > 0 && (p.Full || time.Since(start) > 2*time.Second) {
			t.Fatalf("continuation page %d restarted the snapshot or long-polled: full=%v", pages, p.Full)
		}
		for _, e := range p.Entries {
			seen[e.UID] = true
		}
		since, pages = p.Next, pages+1
		if !p.HasMore {
			break
		}
		if pages > 10 {
			t.Fatal("snapshot never completes")
		}
	}
	if len(seen) != 11 || seen[tokenUID(users[3])] {
		t.Fatalf("snapshot has %d accounts (want 11, deleted excluded)", len(seen))
	}
	// 不带 snapshot=1 的同一游标仍按压缩点给全量（增量落后的节点）
	if p := fx.verify(fx.get(context.Background(), fx.key, "since=5&limit=5", "192.0.2.1:1")); !p.Full {
		t.Fatalf("cursor before compaction without snapshot flag must get full: %+v", p)
	}
}

// 分页：limit 超过 1000 按 1000；全量对账分页遍历全部用户（不受 1000 截断）。
func TestFeedPagingAndFullScanBeyond1000(t *testing.T) {
	fx := newFeedFixture(t)
	mem := fx.store.UserStore.(*MemoryUserStore)
	for i := 0; i < 1003; i++ {
		if _, err := mem.CreateUser(&User{Username: fmt.Sprintf("bulk%04d", i), UUID: fmt.Sprintf("u_bulk%04d", i), Status: true, SubToken: fmt.Sprintf("t%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := fx.feed.FullScan(); err != nil {
		t.Fatal(err)
	}
	p := fx.verify(fx.get(context.Background(), fx.key, "since=0&limit=5000", "192.0.2.1:1"))
	if len(p.Entries) != feedPageMax || !p.HasMore {
		t.Fatalf("page: n=%d more=%v", len(p.Entries), p.HasMore)
	}
	p2 := fx.verify(fx.get(context.Background(), fx.key, fmt.Sprintf("since=%d&limit=5000", p.Next), "192.0.2.1:1"))
	if len(p2.Entries) != 3 || p2.HasMore || p2.Full {
		t.Fatalf("second page: n=%d more=%v full=%v", len(p2.Entries), p2.HasMore, p2.Full)
	}
}

// 长轮询：无变化时挂起，变化后立即返回；挂起数达上限返回 429；请求取消后挂起计数归零。
func TestFeedLongPoll(t *testing.T) {
	fx := newFeedFixture(t)
	u := fx.user("lp", nil)
	p0 := fx.verify(fx.get(context.Background(), fx.key, "since=0", "192.0.2.1:1"))
	q := fmt.Sprintf("since=%d&wait=20", p0.Next)

	capN := fx.feed.waiterCap()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	results := make(chan *httptest.ResponseRecorder, capN)
	for i := 0; i < capN; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- fx.get(ctx, fx.key, q, "192.0.2.1:1")
		}()
	}
	waitFor(t, func() bool { fx.feed.mu.Lock(); defer fx.feed.mu.Unlock(); return fx.feed.waiting == capN })
	if rec := fx.get(context.Background(), fx.key, q, "192.0.2.1:1"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over cap: %d", rec.Code)
	}
	start := time.Now()
	off := false
	if err := fx.store.UpdateUser(u.ID, UpdateUserParams{Status: &off}); err != nil {
		t.Fatal(err)
	}
	fx.sync()
	wg.Wait()
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("long poll returned after %v", el)
	}
	close(results)
	for rec := range results {
		if p := fx.verify(rec); len(p.Entries) != 1 || p.Entries[0].State != accountDisabled {
			t.Fatalf("woken page: %+v", p)
		}
	}
	// 取消：挂起的请求随 ctx 退出
	p1 := fx.verify(fx.get(context.Background(), fx.key, "since=0", "192.0.2.1:1"))
	done := make(chan struct{})
	go func() {
		defer close(done)
		fx.get(ctx, fx.key, fmt.Sprintf("since=%d&wait=20", p1.Next), "192.0.2.1:1")
	}()
	waitFor(t, func() bool { fx.feed.mu.Lock(); defer fx.feed.mu.Unlock(); return fx.feed.waiting == 1 })
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("waiting request did not exit on cancel")
	}
	fx.feed.mu.Lock()
	defer fx.feed.mu.Unlock()
	if fx.feed.waiting != 0 {
		t.Fatalf("waiting = %d after cancel", fx.feed.waiting)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// 用户库读错误不能被当作删除（否则会把账户下发为 disabled）。
type feedFlakyStore struct {
	UserStore
	fail atomic.Bool
}

func (s *feedFlakyStore) GetUser(id uint64) (*User, error) {
	if s.fail.Load() {
		return nil, errors.New("database is locked")
	}
	return s.UserStore.GetUser(id)
}

func TestFeedReadErrorIsNotDeletion(t *testing.T) {
	fx := newFeedFixture(t)
	u := fx.user("keep", nil)
	flaky := &feedFlakyStore{UserStore: fx.store}
	fx.feed.users = flaky
	flaky.fail.Store(true)
	fx.feed.Notify(u.ID)
	if err := fx.feed.ProcessDirty(); err == nil {
		t.Fatal("read error must be reported")
	}
	var deleted bool
	if err := fx.feed.db.QueryRow(`SELECT deleted FROM feed_state WHERE user_id = ?`, u.ID).Scan(&deleted); err != nil || deleted {
		t.Fatalf("deleted=%v err=%v", deleted, err)
	}
	flaky.fail.Store(false)
	if err := fx.feed.ProcessDirty(); err != nil { // 失败的账户留在待重算集合
		t.Fatal(err)
	}
}

// 按节点渲染 used_elsewhere：节点 A 只看到其他节点的用量（扣除这些节点的 baseline）。
func TestFeedUsedElsewherePerNode(t *testing.T) {
	fx := newFeedFixture(t)
	u := fx.user("multi", nil)
	start := time.Now().UTC().Add(-3 * time.Hour)
	putUsage(t, fx.usage, "node-a", tokenUID(u), start, 40) // 起点小时：baseline
	if _, err := fx.usage.ResetTrafficPeriod(u, "order:m", start, 1<<40); err != nil {
		t.Fatal(err)
	}
	putUsage(t, fx.usage, "node-a", tokenUID(u), start.Add(time.Hour), 1000)
	putUsage(t, fx.usage, "node-b", tokenUID(u), start.Add(time.Hour), 300)
	if _, err := fx.usage.db.Exec(`INSERT INTO node_cursor (vps_id, node_id, cursor) VALUES (7, 'node-a', '1')`); err != nil {
		t.Fatal(err)
	}
	if err := fx.usage.ApplyPeriods(); err != nil {
		t.Fatal(err)
	}
	fx.sync()
	p := fx.verify(fx.get(context.Background(), fx.key, "since=0", "192.0.2.1:1"))
	if e := entryFor(p, tokenUID(u)); e == nil || e.Quota.UsedElsewhereBytes != 300 {
		t.Fatalf("elsewhere for node-a: %+v", e)
	}
}

// 全量遍历用户不能只取前 1000 个（分配计数与迁移依赖它）。
func TestForEachUserPageCoversAll(t *testing.T) {
	for name, store := range adminSeedStores(t) {
		t.Run(name, func(t *testing.T) {
			for i := 0; i < 1203; i++ {
				if _, err := store.CreateUser(&User{Username: fmt.Sprintf("pg%04d", i), UUID: fmt.Sprintf("u_pg%04d", i), Email: fmt.Sprintf("pg%04d@x.com", i), Status: true}); err != nil {
					t.Fatal(err)
				}
			}
			seen := map[uint64]bool{}
			if err := forEachUserPage(store, feedScanPageSize, func(us []*User) error {
				if len(us) > feedScanPageSize {
					t.Fatalf("page of %d", len(us))
				}
				for _, u := range us {
					seen[u.ID] = true
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if len(seen) != 1203 {
				t.Fatalf("visited %d users, want 1203", len(seen))
			}
		})
	}
}

// 回归（端到端发现）：生产入口经 FSWebHandler 分发，/v1/edge/feed 曾落到 SPA（返回 index.html），节点拉取全部失败。
func TestFSWebHandlerRoutesFeedToAPI(t *testing.T) {
	var hit atomic.Bool
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit.Store(true) })
	h := NewFSWebHandler(fstest.MapFS{"web/index.html": {Data: []byte("<html>")}}, WebPaths{}, api)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/edge/feed?since=0", nil))
	if !hit.Load() {
		t.Fatalf("feed request not routed to API: %d %q", rec.Code, rec.Body.String())
	}
}

// 服务退出排空时 Stop 必须唤醒挂起的长轮询（最长 25 秒），否则 Shutdown 要等满；Stop 可重复调用、nil 安全。
func TestFeedStopWakesLongPoll(t *testing.T) {
	fx := newFeedFixture(t)
	fx.user("stop", nil)
	p0 := fx.verify(fx.get(context.Background(), fx.key, "since=0", "192.0.2.1:1"))
	q := fmt.Sprintf("since=%d&wait=20", p0.Next)

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- fx.get(context.Background(), fx.key, q, "192.0.2.1:1") }()
	waitFor(t, func() bool { fx.feed.mu.Lock(); defer fx.feed.mu.Unlock(); return fx.feed.waiting == 1 })

	start := time.Now()
	fx.feed.Stop()
	fx.feed.Stop() // 重复调用不应 panic
	select {
	case rec := <-done:
		if rec.Code != http.StatusOK {
			t.Errorf("Stop 后应返回当前状态，状态码 = %d", rec.Code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Stop 之后长轮询没有及时返回")
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("唤醒耗时 %v", el)
	}
	var nilFeed *FeedService
	nilFeed.Stop() // nil 安全
}

// 两种存储都要验证：MemoryUserStore 与真实 SQLite（AeroDB）。
func adminSeedStores(t *testing.T) map[string]UserStore {
	t.Helper()
	db, err := NewAeroDB(filepath.Join(t.TempDir(), "aero.db"), nil)
	if err != nil {
		t.Fatalf("NewAeroDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return map[string]UserStore{"memory": NewMemoryUserStore(), "sqlite": db}
}
