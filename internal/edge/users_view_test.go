// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// usersFixture 在完整 Server 上准备一批用户：5 个本地用户 + 3 个 sub 账户 + 一个在线连接 + 本地用量。
type usersFixture struct {
	t   *testing.T
	srv *Server
	now time.Time
}

func putSubEntry(t *testing.T, tbl *AccountTable, e *accountEntry) {
	t.Helper()
	if e.Rev == 0 {
		e.Rev = 1
	}
	if !e.valid() {
		t.Fatalf("invalid test entry %+v", e)
	}
	tbl.mu.Lock()
	tbl.putLocked(e)
	tbl.mu.Unlock()
}

func newUsersFixture(t *testing.T) *usersFixture {
	t.Helper()
	liveConns(t, map[*quic.Conn]bool{})
	// 夹具里的连接是零值 quic.Conn，不能真的关闭：关闭函数换成空操作（EnforceNow、踢下线都会走到它）
	prevU, prevK := closeUnauthorizedConn, closeKickedConn
	closeUnauthorizedConn, closeKickedConn = func(*quic.Conn) {}, func(*quic.Conn) {}
	t.Cleanup(func() { closeUnauthorizedConn, closeKickedConn = prevU, prevK })
	f := newRemoteFixture(t, nil)
	srv := f.srv
	now := time.Now()
	mk := func(name string, mut func(*UserSub)) {
		u := UserSub{Username: name, Slug: name + "111111", Token: "tok-" + name, CreatedAt: now.Add(-time.Duration(len(name)) * time.Hour).Unix()}
		if mut != nil {
			mut(&u)
		}
		if err := srv.subStore.UpsertUserSub(u); err != nil {
			t.Fatal(err)
		}
	}
	mk("alice", nil) // 正常，不限量
	mk("bobby", func(u *UserSub) { u.Disabled = true })
	mk("carol", func(u *UserSub) { u.ExpireAt = now.Add(-time.Hour).Unix() })                      // 已到期
	mk("dave1", func(u *UserSub) { u.ExpireAt = now.Add(3 * 24 * time.Hour).Unix() })              // 3 天后到期：即将耗尽
	mk("erin1", func(u *UserSub) { u.TrafficLimitBytes = 1000; u.Tier = "vip"; u.MaxDevices = 5 }) // 用量 900 = 90%：即将耗尽
	mk("gina1", func(u *UserSub) { u.TrafficLimitBytes = 100 })                                    // 下面标记为本周期流量用尽

	// sub 账户（C4）
	tbl := srv.accounts
	subSum := sha256.Sum256([]byte("sub-token"))
	putSubEntry(t, tbl, &accountEntry{UID: "u_aaaaaa-1", State: acctActive, TokenSHA256: []string{hex.EncodeToString(subSum[:])}, Quota: struct {
		WindowStart        int64 `json:"window_start"`
		LimitBytes         int64 `json:"limit_bytes"`
		UsedElsewhereBytes int64 `json:"used_elsewhere_bytes"`
	}{WindowStart: now.Add(-24 * time.Hour).Unix(), LimitBytes: -1, UsedElsewhereBytes: 7}})
	putSubEntry(t, tbl, &accountEntry{UID: "u_bbbbbb-2", State: acctDisabled})
	putSubEntry(t, tbl, &accountEntry{UID: "u_cccccc-3", State: acctActive, ExpireAt: now.Add(-time.Minute).Unix()})

	// 计量：erin 用了 900/1000；alice 用了 5
	if _, err := srv.setUsageAPI(true); err != nil {
		t.Fatal(err)
	}
	m := srv.quicServer.usageMeter.Load()
	if m == nil {
		t.Fatal("usage meter not running")
	}
	uidOf := func(name string) string {
		u, _ := srv.subStore.GetUserSub(name + "111111")
		return u.uid()
	}
	windows := map[string]int64{}
	for _, name := range []string{"erin1", "alice", "gina1"} {
		u, _ := srv.subStore.GetUserSub(name + "111111")
		windows[u.uid()] = u.periodStart() // 与执行器同步的窗口一致，否则 EnforceNow 会把计数当成换了周期而清零
	}
	if err := m.SyncPeriods(windows); err != nil {
		t.Fatal(err)
	}
	m.CellFor(uidOf("erin1"), "edge").Add(400, 500)
	m.CellFor(uidOf("alice"), "edge").Add(2, 3)
	m.CellFor(uidOf("gina1"), "edge").Add(100, 50) // 150 > 限额 100：执行器会标记流量用尽

	srv.quicServer.validator.AddToken("tok-alice", "user:alice", time.Hour) // 在线连接的 token 必须有效，否则 EnforceNow 会把它们当失效连接关闭
	// alice 在线 2 个连接，u_aaaaaa-1 在线 1 个
	for i := 0; i < 2; i++ {
		srv.quicServer.connTracker.BindOrVerify(new(quic.Conn), "tok-alice", uidOf("alice"), 5)
	}
	srv.quicServer.connTracker.BindOrVerify(new(quic.Conn), "sub-token", "u_aaaaaa-1", 5)
	srv.quicServer.EnforceNow() // 执行器的一个 tick：重算单节点硬限标记（gina 用尽）
	return &usersFixture{t: t, srv: srv, now: now}
}

func (f *usersFixture) uid(name string) string {
	u, ok := f.srv.subStore.GetUserSub(name + "111111")
	if !ok {
		f.t.Fatalf("no user %s", name)
	}
	return u.uid()
}

func (f *usersFixture) list(q UserListQuery) UserList {
	f.t.Helper()
	l, err := f.srv.listUsers(q)
	if err != nil {
		f.t.Fatal(err)
	}
	return l
}

func uidsOf(l UserList) []string {
	out := make([]string, len(l.Items))
	for i, v := range l.Items {
		out[i] = v.UID
	}
	return out
}

// 汇总口径：total/online/exhausted/expiring_soon/disabled/enabled，与列表同一快照，不受筛选影响。
func TestUserListSummary(t *testing.T) {
	f := newUsersFixture(t)
	l := f.list(UserListQuery{})
	want := UserSummary{Total: 9, Online: 2, Exhausted: 3 /* carol、u_cccccc-3 到期 + gina 流量用尽 */, ExpiringSoon: 2 /* dave、erin */, Disabled: 2 /* bobby、u_bbbbbb-2 */, Enabled: 7}
	if l.Summary != want || l.Total != 9 || len(l.Items) != 9 {
		t.Fatalf("summary %+v total %d items %d, want %+v / 9 / 9", l.Summary, l.Total, len(l.Items), want)
	}
	// 筛选只改变 items/total，汇总不变
	l = f.list(UserListQuery{Owner: ownerSub})
	if l.Summary != want || l.Total != 3 {
		t.Fatalf("filtered: summary %+v total %d", l.Summary, l.Total)
	}
}

// 每个用户的状态、用量、在线数与字段（local 与 sub）。
func TestUserViewFields(t *testing.T) {
	f := newUsersFixture(t)
	byUID := map[string]UserView{}
	for _, v := range f.list(UserListQuery{}).Items {
		byUID[v.UID] = v
	}
	alice := byUID[f.uid("alice")]
	if alice.Owner != ownerLocal || alice.Username != "alice" || alice.Status != acctActive || !alice.Enabled || alice.OnlineSessions != 2 ||
		alice.TrafficUsedBytes == nil || *alice.TrafficUsedBytes != 5 || alice.MaxDevices != defaultLocalMaxDevices || alice.Rev < 1 {
		t.Fatalf("alice: %+v", alice)
	}
	if v := byUID[f.uid("gina1")]; v.Status != acctQuotaExceeded || v.Enabled != true {
		t.Fatalf("gina (quota exhausted): %+v", v)
	}
	if v := byUID[f.uid("bobby")]; v.Status != acctDisabled || v.Enabled {
		t.Fatalf("bobby: %+v", v)
	}
	if v := byUID[f.uid("carol")]; v.Status != acctExpired || v.ExpiringSoon {
		t.Fatalf("carol (expired) must not be expiring_soon: %+v", v)
	}
	if v := byUID[f.uid("dave1")]; !v.ExpiringSoon || v.Status != acctActive {
		t.Fatalf("dave (3 days left): %+v", v)
	}
	erin := byUID[f.uid("erin1")]
	if !erin.ExpiringSoon || erin.TrafficUsedBytes == nil || *erin.TrafficUsedBytes != 900 || erin.TrafficLimitBytes != 1000 || erin.Tier != "vip" || erin.MaxDevices != 5 {
		t.Fatalf("erin (90%% used): %+v", erin)
	}
	sub := byUID["u_aaaaaa-1"]
	if sub.Owner != ownerSub || sub.Username != "" || sub.Status != acctActive || sub.OnlineSessions != 1 ||
		sub.UsedElsewhereBytes == nil || *sub.UsedElsewhereBytes != 7 || sub.TrafficLimitBytes != 0 {
		t.Fatalf("sub account: %+v", sub)
	}
	if v := byUID["u_bbbbbb-2"]; v.Status != acctDisabled || v.Enabled {
		t.Fatalf("sub disabled: %+v", v)
	}
	if v := byUID["u_cccccc-3"]; v.Status != acctExpired {
		t.Fatalf("sub expired: %+v", v)
	}
}

func TestUserListFilters(t *testing.T) {
	f := newUsersFixture(t)
	yes, no := true, false
	cases := []struct {
		name string
		q    UserListQuery
		want int
	}{
		{"exhausted", UserListQuery{Exhausted: &yes}, 3}, // 与汇总的 exhausted 同口径：到期 2 + 流量用尽 1
		{"not exhausted", UserListQuery{Exhausted: &no}, 6},
		{"owner local", UserListQuery{Owner: ownerLocal}, 6},
		{"owner sub", UserListQuery{Owner: ownerSub}, 3},
		{"status disabled", UserListQuery{Status: acctDisabled}, 2},
		{"status expired", UserListQuery{Status: acctExpired}, 2},
		{"status active", UserListQuery{Status: acctActive}, 4},
		{"status quota_exceeded", UserListQuery{Status: acctQuotaExceeded}, 1},
		{"online", UserListQuery{Online: &yes}, 2},
		{"expiring soon", UserListQuery{ExpiringSoon: &yes}, 2},
		{"q username (case-insensitive)", UserListQuery{Q: "ALI"}, 1},
		{"q uid", UserListQuery{Q: "u_bbbbbb"}, 1},
	}
	for _, c := range cases {
		if got := f.list(c.q); got.Total != c.want || len(got.Items) != c.want {
			t.Errorf("%s: total=%d items=%d, want %d", c.name, got.Total, len(got.Items), c.want)
		}
	}
	// q 不匹配 slug（slug 含订阅码）：用户名 alice，slug alice111111，搜 "111111" 不得命中
	if got := f.list(UserListQuery{Q: "111111"}); got.Total != 0 {
		t.Fatalf("q matched a slug/subscription code: %v", uidsOf(got))
	}
}

// 排序与分页：并列按 uid 固定顺序，翻页不重不漏；降序；各排序键。
func TestUserListSortAndPaging(t *testing.T) {
	f := newUsersFixture(t)
	all := uidsOf(f.list(UserListQuery{Sort: "online_sessions", Order: "desc", Limit: 200}))
	var paged []string
	for off := 0; off < 9; off += 3 {
		paged = append(paged, uidsOf(f.list(UserListQuery{Sort: "online_sessions", Order: "desc", Limit: 3, Offset: off}))...)
	}
	if strings.Join(all, ",") != strings.Join(paged, ",") || len(all) != 9 {
		t.Fatalf("paging dropped or repeated rows:\n all  %v\n page %v", all, paged)
	}
	if all[0] != f.uid("alice") { // 在线 2 个连接，降序第一
		t.Fatalf("online_sessions desc first = %s, want alice", all[0])
	}
	byName := f.list(UserListQuery{Owner: ownerLocal, Sort: "username"})
	var names []string
	for _, v := range byName.Items {
		names = append(names, v.Username)
	}
	if strings.Join(names, ",") != "alice,bobby,carol,dave1,erin1,gina1" {
		t.Fatalf("username asc: %v", names)
	}
	if first := f.list(UserListQuery{Sort: "traffic_used_bytes", Order: "desc", Limit: 1}).Items[0]; first.UID != f.uid("erin1") {
		t.Fatalf("traffic_used_bytes desc first = %s, want erin", first.UID)
	}
	if got := f.list(UserListQuery{Offset: 100}); len(got.Items) != 0 || got.Total != 9 {
		t.Fatalf("offset beyond end: items=%d total=%d", len(got.Items), got.Total)
	}
}

func TestUserListQueryValidation(t *testing.T) {
	f := newUsersFixture(t)
	for name, q := range map[string]UserListQuery{
		"sort": {Sort: "slug"}, "order": {Order: "up"}, "limit hi": {Limit: 201}, "limit neg": {Limit: -1},
		"offset": {Offset: -1}, "owner": {Owner: "x"}, "status": {Status: "gone"}, "q long": {Q: strings.Repeat("a", 65)},
	} {
		if _, err := f.srv.listUsers(q); !errors.Is(err, errInvalidUserQuery) {
			t.Errorf("%s: err=%v, want errInvalidUserQuery", name, err)
		}
	}
}

// 详情：local 返回 slug（调用方拼订阅链接）；sub 没有 slug；不存在返回 errUserNotFound。
func TestGetUser(t *testing.T) {
	f := newUsersFixture(t)
	v, slug, err := f.srv.getUser(f.uid("alice"))
	if err != nil || v.Username != "alice" || slug != "alice111111" {
		t.Fatalf("local: %+v %q %v", v, slug, err)
	}
	if v, slug, err = f.srv.getUser("u_aaaaaa-1"); err != nil || v.Owner != ownerSub || slug != "" {
		t.Fatalf("sub: %+v %q %v", v, slug, err)
	}
	if _, _, err = f.srv.getUser("edge_0000000000000000"); !errors.Is(err, errUserNotFound) {
		t.Fatalf("missing: %v", err)
	}
}

// 用户 token 与节点主人 token 同一字符串：标出 token_conflict（主人优先，用户连不上，运维要处理）。
func TestUserListFlagsTokenConflictWithOwner(t *testing.T) {
	f := newUsersFixture(t)
	if err := f.srv.tokenStore.Ensure("owner-secret-token", "default", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.subStore.UpsertUserSub(UserSub{Username: "frank", Slug: "frank111111", Token: "owner-secret-token"}); err != nil {
		t.Fatal(err)
	}
	var flagged []string
	for _, v := range f.list(UserListQuery{Limit: 200}).Items {
		if v.TokenConflict {
			flagged = append(flagged, v.Username)
		}
	}
	if fmt.Sprint(flagged) != "[frank]" {
		t.Fatalf("token_conflict flagged %v, want only frank", flagged)
	}
}

// 新用户缺省值：内置缺省、配置补齐、范围校验、坏配置退回内置缺省。
func TestUserDefaults(t *testing.T) {
	f := newUsersFixture(t)
	if d := f.srv.userDefaults(); d != (UserDefaults{ExpireDays: 0, TrafficLimitBytes: 0, MaxDevices: 3, ExpiringDays: 7, ExhaustingPercent: 80}) {
		t.Fatalf("builtin defaults: %+v", d)
	}
	f.srv.cfgMu.Lock()
	f.srv.cfg.UserDefaults = &UserDefaults{ExpireDays: 30} // 只写一项，其余补内置缺省
	f.srv.cfgMu.Unlock()
	if d := f.srv.userDefaults(); d.ExpireDays != 30 || d.MaxDevices != 3 || d.ExpiringDays != 7 || d.ExhaustingPercent != 80 {
		t.Fatalf("partial config: %+v", d)
	}
	f.srv.cfgMu.Lock()
	f.srv.cfg.UserDefaults = &UserDefaults{MaxDevices: 99}
	f.srv.cfgMu.Unlock()
	if d := f.srv.userDefaults(); d != builtinUserDefaults() {
		t.Fatalf("invalid config must fall back to builtin: %+v", d)
	}
	ok := builtinUserDefaults()
	for name, mut := range map[string]func(*UserDefaults){
		"expire_days hi": func(d *UserDefaults) { d.ExpireDays = 3651 }, "expire_days neg": func(d *UserDefaults) { d.ExpireDays = -1 },
		"traffic neg": func(d *UserDefaults) { d.TrafficLimitBytes = -1 }, "devices 0": func(d *UserDefaults) { d.MaxDevices = 0 },
		"devices 65": func(d *UserDefaults) { d.MaxDevices = 65 }, "expiring 0": func(d *UserDefaults) { d.ExpiringDays = 0 },
		"expiring 366": func(d *UserDefaults) { d.ExpiringDays = 366 }, "percent 49": func(d *UserDefaults) { d.ExhaustingPercent = 49 },
		"percent 100": func(d *UserDefaults) { d.ExhaustingPercent = 100 },
	} {
		d := ok
		mut(&d)
		if err := d.validate(); !errors.Is(err, errInvalidUserDefaults) {
			t.Errorf("%s: err=%v", name, err)
		}
	}
	if err := ok.validate(); err != nil {
		t.Fatalf("builtin defaults must validate: %v", err)
	}
}

// 限额接近 int64 上限（有人用超大值表示"不限"）时 expiring_soon 不得因乘法溢出恒为 true；停用的用户即时显示 disabled。
func TestUserExpiringSoonNoOverflowAndDisabledImmediate(t *testing.T) {
	f := newUsersFixture(t)
	if err := f.srv.subStore.UpsertUserSub(UserSub{Username: "huge1", Slug: "huge1111111", Token: "tok-huge", TrafficLimitBytes: 1 << 62}); err != nil {
		t.Fatal(err)
	}
	m := f.srv.quicServer.usageMeter.Load()
	uid := f.uid("huge1")
	if err := m.SyncPeriods(map[string]int64{uid: 1, f.uid("erin1"): 1, f.uid("alice"): 1}); err != nil {
		t.Fatal(err)
	}
	m.CellFor(uid, "edge").Add(1, 1)
	v, _, err := f.srv.getUser(uid)
	if err != nil || v.ExpiringSoon {
		t.Fatalf("limit 2^62 with 2 bytes used must not be expiring_soon: %+v %v", v, err)
	}
	// 刚停用、账户表还没同步（直接写库，不触发 onLocalUsersChange）：状态以用户行为准
	u, _ := f.srv.subStore.GetUserSub("huge1111111")
	u.Disabled = true
	if _, err := f.srv.subStore.ndb.putUser(u); err != nil {
		t.Fatal(err)
	}
	f.srv.subStore.mu.Lock()
	f.srv.subStore.meta.UserSubs[u.Slug] = u
	f.srv.subStore.mu.Unlock()
	if v, _, _ := f.srv.getUser(uid); v.Status != acctDisabled || v.Enabled {
		t.Fatalf("freshly disabled user must show disabled immediately: %+v", v)
	}
}
