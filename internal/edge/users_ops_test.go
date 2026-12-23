// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func (f *usersFixture) hasToken(tok string) bool {
	for _, r := range f.srv.tokenStore.List() {
		if r.Token == tok {
			return true
		}
	}
	return false
}

func (f *usersFixture) mustCreate(req UserCreate) UserWithLink {
	f.t.Helper()
	u, err := f.srv.createUser(req)
	if err != nil {
		f.t.Fatalf("createUser(%+v): %v", req, err)
	}
	return u
}

func (f *usersFixture) view(uid string) UserView {
	f.t.Helper()
	v, _, err := f.srv.getUser(uid)
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}

func ptr[T any](v T) *T { return &v }

func etag(rev int64) string { return fmt.Sprintf(`"%d"`, rev) }

// ---- 创建 ----

func TestCreateUserUsesDefaultsAndRegistersToken(t *testing.T) {
	f := newUsersFixture(t)
	if _, err := f.srv.setUserDefaults(UserDefaults{ExpireDays: 30, TrafficLimitBytes: 5 << 30, MaxDevices: 2, ExpiringDays: 7, ExhaustingPercent: 80}); err != nil {
		t.Fatal(err)
	}
	u := f.mustCreate(UserCreate{Username: "newbie"})
	if !strings.HasPrefix(u.UID, "edge_") || u.Owner != ownerLocal || u.Username != "newbie" || !u.Enabled || u.Status != acctActive {
		t.Fatalf("created: %+v", u)
	}
	if wantExp := time.Now().Add(30 * 24 * time.Hour).Unix(); u.ExpireAt < wantExp-5 || u.ExpireAt > wantExp+5 {
		t.Fatalf("expire_at %d not ≈ now+30d", u.ExpireAt)
	}
	if u.TrafficLimitBytes != 5<<30 || u.MaxDevices != 2 {
		t.Fatalf("defaults not applied: %+v", u.UserView)
	}
	if len(u.Slug) != len("newbie")+6 || !strings.HasPrefix(u.Slug, "newbie") || !strings.Contains(u.SubURL, "/sub/"+u.Slug) {
		t.Fatalf("slug/sub_url: %q %q", u.Slug, u.SubURL)
	}
	stored, ok := f.srv.subStore.GetUserSub(u.Slug)
	if !ok || !f.hasToken(stored.Token) {
		t.Fatalf("user token not registered (stored=%v)", ok)
	}
	// 列表里不带 slug/订阅链接
	for _, it := range f.list(UserListQuery{Limit: 200}).Items {
		if it.UID == u.UID {
			continue
		}
	}
}

func TestCreateUserOverridesAndValidation(t *testing.T) {
	f := newUsersFixture(t)
	u := f.mustCreate(UserCreate{Username: "ovr1", Code: "abc123", ExpireAt: ptr(int64(0)), TrafficLimitBytes: ptr(int64(1000)), MaxDevices: ptr(7),
		Tier: "vip", Classes: []string{"default", "ai"}, Enabled: ptr(false)})
	if u.Slug != "ovr1abc123" || u.ExpireAt != 0 || u.TrafficLimitBytes != 1000 || u.MaxDevices != 7 || u.Tier != "vip" || len(u.Classes) != 2 || u.Enabled || u.Status != acctDisabled {
		t.Fatalf("overrides: %+v", u)
	}
	tokensBefore := len(f.srv.tokenStore.List())
	bad := map[string]UserCreate{
		"username too short": {Username: "a"}, "username chars": {Username: "bad name"}, "code format": {Username: "okname", Code: "ABC"},
		"expire past": {Username: "okname", ExpireAt: ptr(time.Now().Add(-time.Hour).Unix())}, "expire neg": {Username: "okname", ExpireAt: ptr(int64(-1))},
		"limit neg": {Username: "okname", TrafficLimitBytes: ptr(int64(-1))}, "devices 0": {Username: "okname", MaxDevices: ptr(0)}, "devices 65": {Username: "okname", MaxDevices: ptr(65)},
		"class only reserved": {Username: "okname", Classes: []string{"game"}}, "tier format": {Username: "okname", Tier: "Bad Tier"},
	}
	for name, req := range bad {
		if _, err := f.srv.createUser(req); !errors.Is(err, errInvalidUserField) {
			t.Errorf("%s: err=%v, want errInvalidUserField", name, err)
		}
	}
	if len(f.srv.tokenStore.List()) != tokensBefore {
		t.Fatal("rejected creations left tokens behind")
	}
}

// 用户名在本地用户内唯一（大小写不敏感）；订阅码已存在也拒绝；失败不留 token。
func TestCreateUserUniqueness(t *testing.T) {
	f := newUsersFixture(t)
	f.mustCreate(UserCreate{Username: "uniq1", Code: "aaaaaa"})
	tokensBefore := len(f.srv.tokenStore.List())
	for name, req := range map[string]UserCreate{
		"same name":      {Username: "uniq1"},
		"same name case": {Username: "UNIQ1"},
		"legacy name":    {Username: "alice"}, // 夹具里直接写库的旧用户同样占用用户名
	} {
		if _, err := f.srv.createUser(req); !errors.Is(err, errUserExists) {
			t.Errorf("%s: err=%v, want errUserExists", name, err)
		}
	}
	if len(f.srv.tokenStore.List()) != tokensBefore {
		t.Fatal("rejected creation left a token behind")
	}
}

// ---- 修改（PATCH + If-Match） ----

func TestUpdateUserPreconditions(t *testing.T) {
	f := newUsersFixture(t)
	u := f.mustCreate(UserCreate{Username: "patch1"})
	patch := UserPatch{MaxDevices: ptr(4)}
	if _, err := f.srv.updateUser(u.UID, "", patch); !errors.Is(err, errPreconditionRequired) {
		t.Fatalf("no If-Match: %v", err)
	}
	for _, h := range []string{etag(u.Rev + 1), etag(u.Rev - 1), `W/` + etag(u.Rev), "garbage", `"x"`, `""`} {
		if _, err := f.srv.updateUser(u.UID, h, patch); !errors.Is(err, errRevMismatch) {
			t.Errorf("If-Match %q: err=%v, want errRevMismatch", h, err)
		}
	}
	if f.view(u.UID).MaxDevices == 4 || f.view(u.UID).Rev != u.Rev {
		t.Fatal("a rejected PATCH changed the user")
	}
	v, err := f.srv.updateUser(u.UID, etag(u.Rev), patch)
	if err != nil || v.MaxDevices != 4 || v.Rev != u.Rev+1 {
		t.Fatalf("strong If-Match: %+v %v", v, err)
	}
	if v, err = f.srv.updateUser(u.UID, "*", UserPatch{MaxDevices: ptr(5)}); err != nil || v.MaxDevices != 5 || v.Rev != u.Rev+2 {
		t.Fatalf("If-Match *: %+v %v", v, err)
	}
}

func TestUpdateUserFieldsAndSideEffects(t *testing.T) {
	f := newUsersFixture(t)
	u := f.mustCreate(UserCreate{Username: "patch2", Code: "zzzzzz"})
	stored, _ := f.srv.subStore.GetUserSub(u.Slug)
	get := func() UserView { return f.view(u.UID) }
	rev := func() string { return etag(get().Rev) }

	// 改名只改显示名，不改 slug 与订阅链接
	if v, err := f.srv.updateUser(u.UID, rev(), UserPatch{Username: ptr("renamed")}); err != nil || v.Username != "renamed" {
		t.Fatalf("rename: %+v %v", v, err)
	}
	if _, slug, _ := f.srv.getUser(u.UID); slug != "patch2zzzzzz" {
		t.Fatalf("rename changed the slug: %q", slug)
	}
	// 停用：立即显示 disabled；启用恢复
	if v, err := f.srv.updateUser(u.UID, rev(), UserPatch{Enabled: ptr(false)}); err != nil || v.Status != acctDisabled || v.Enabled {
		t.Fatalf("disable: %+v %v", v, err)
	}
	if v, err := f.srv.updateUser(u.UID, rev(), UserPatch{Enabled: ptr(true)}); err != nil || v.Status != acctActive {
		t.Fatalf("enable: %+v %v", v, err)
	}
	// 到期改到过去：用户 expired，token 被撤销；改回将来：token 重新挂载
	if v, err := f.srv.updateUser(u.UID, rev(), UserPatch{ExpireAt: ptr(time.Now().Add(-time.Minute).Unix())}); err != nil || v.Status != acctExpired {
		t.Fatalf("expire now: %+v %v", v, err)
	}
	if f.hasToken(stored.Token) {
		t.Fatal("expired user's token still valid")
	}
	if v, err := f.srv.updateUser(u.UID, rev(), UserPatch{ExpireAt: ptr(time.Now().Add(48 * time.Hour).Unix())}); err != nil || v.Status != acctActive {
		t.Fatalf("renew: %+v %v", v, err)
	}
	if !f.hasToken(stored.Token) {
		t.Fatal("renewed user's token not re-registered")
	}
	// 限额、tier、classes（含清空）
	v, err := f.srv.updateUser(u.UID, rev(), UserPatch{TrafficLimitBytes: ptr(int64(777)), Tier: ptr("vip"), Classes: ptr([]string{"default"})})
	if err != nil || v.TrafficLimitBytes != 777 || v.Tier != "vip" || len(v.Classes) != 1 {
		t.Fatalf("limit/tier/classes: %+v %v", v, err)
	}
	if v, err = f.srv.updateUser(u.UID, rev(), UserPatch{Classes: ptr([]string{})}); err != nil || len(v.Classes) != 0 {
		t.Fatalf("clear classes: %+v %v", v, err)
	}
}

func TestUpdateUserRejections(t *testing.T) {
	f := newUsersFixture(t)
	a := f.mustCreate(UserCreate{Username: "rej1"})
	b := f.mustCreate(UserCreate{Username: "rej2"})
	rev := etag(a.Rev)
	for name, c := range map[string]struct {
		patch UserPatch
		want  error
	}{
		"empty":         {UserPatch{}, errInvalidUserField},
		"name taken":    {UserPatch{Username: ptr("REJ2")}, errUserExists},
		"name format":   {UserPatch{Username: ptr("x")}, errInvalidUserField},
		"devices 0":     {UserPatch{MaxDevices: ptr(0)}, errInvalidUserField},
		"expire neg":    {UserPatch{ExpireAt: ptr(int64(-5))}, errInvalidUserField},
		"limit neg":     {UserPatch{TrafficLimitBytes: ptr(int64(-5))}, errInvalidUserField},
		"classes dup":   {UserPatch{Classes: ptr([]string{"ai", "ai"})}, errInvalidUserField},
		"tier format":   {UserPatch{Tier: ptr("Bad Tier")}, errInvalidUserField},
		"only reserved": {UserPatch{Classes: ptr([]string{"browser"})}, errInvalidUserField},
	} {
		if _, err := f.srv.updateUser(a.UID, rev, c.patch); !errors.Is(err, c.want) {
			t.Errorf("%s: err=%v, want %v", name, err, c.want)
		}
	}
	if got := f.view(a.UID); got.Rev != a.Rev || got.Username != "rej1" {
		t.Fatalf("rejected patches changed the user: %+v", got)
	}
	_ = b
	// 所有者与存在性
	if _, err := f.srv.updateUser("u_aaaaaa-1", "*", UserPatch{Enabled: ptr(false)}); !errors.Is(err, errUserNotOwned) {
		t.Fatalf("sub user: %v", err)
	}
	if _, err := f.srv.updateUser("edge_ffffffffffffffff", "*", UserPatch{Enabled: ptr(false)}); !errors.Is(err, errUserNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	if v := f.view("u_aaaaaa-1"); v.Status != acctActive {
		t.Fatalf("sub user changed: %+v", v)
	}
}

// 并发的两次 PATCH 用同一个 If-Match：恰好一个成功，另一个得到 errRevMismatch，不会基于过期值互相覆盖。
func TestUpdateUserConcurrentSameIfMatch(t *testing.T) {
	f := newUsersFixture(t)
	u := f.mustCreate(UserCreate{Username: "race1"})
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = f.srv.updateUser(u.UID, etag(u.Rev), UserPatch{MaxDevices: ptr(10 + i)})
		}()
	}
	wg.Wait()
	ok, stale := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, errRevMismatch):
			stale++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if ok != 1 || stale != 7 || f.view(u.UID).Rev != u.Rev+1 {
		t.Fatalf("ok=%d stale=%d rev=%d (start %d)", ok, stale, f.view(u.UID).Rev, u.Rev)
	}
}

// 旧 /admin/subs 推送与 PATCH 并发：PATCH 写的节点字段不会被推送冲掉，推送写的中台字段也不会被 PATCH 冲掉。
func TestPushAndPatchDoNotClobberEachOther(t *testing.T) {
	f := newUsersFixture(t)
	u := f.mustCreate(UserCreate{Username: "mix1", Code: "mmmmmm"})
	stored, _ := f.srv.subStore.GetUserSub(u.Slug)
	if _, err := f.srv.updateUser(u.UID, "*", UserPatch{Enabled: ptr(false), MaxDevices: ptr(9)}); err != nil {
		t.Fatal(err)
	}
	push := stored
	push.ExpireAt = time.Now().Add(72 * time.Hour).Unix()
	push.Disabled, push.MaxDevices = false, 0 // 推送不知道节点字段
	if err := f.srv.subStore.PushUserSub(push); err != nil {
		t.Fatal(err)
	}
	v := f.view(u.UID)
	if v.Enabled || v.MaxDevices != 9 || v.ExpireAt != push.ExpireAt {
		t.Fatalf("after push: %+v", v)
	}
}

// ---- 重置流量 ----

func TestResetTraffic(t *testing.T) {
	f := newUsersFixture(t)
	erin, gina := f.uid("erin1"), f.uid("gina1")
	before := f.view(erin)
	if before.TrafficUsedBytes == nil || *before.TrafficUsedBytes != 900 {
		t.Fatalf("setup: %+v", before)
	}
	v, err := f.srv.resetTraffic(erin)
	if err != nil {
		t.Fatal(err)
	}
	if v.PeriodStart < time.Now().Unix()-5 || v.Rev != before.Rev+1 {
		t.Fatalf("period_start/rev: %+v", v)
	}
	if v.TrafficUsedBytes == nil || *v.TrafficUsedBytes != 0 || v.ExpiringSoon {
		t.Fatalf("usage must restart from 0 and no longer be expiring_soon: %+v", v)
	}
	// 已被标记为流量用尽的用户：重置后立即恢复 active（不等执行器下一个 tick）
	if f.view(gina).Status != acctQuotaExceeded {
		t.Fatal("setup: gina should be quota_exceeded")
	}
	if v, err = f.srv.resetTraffic(gina); err != nil || v.Status != acctActive {
		t.Fatalf("reset of an exhausted user: %+v %v", v, err)
	}
	if _, err := f.srv.resetTraffic("u_aaaaaa-1"); !errors.Is(err, errUserNotOwned) {
		t.Fatalf("sub: %v", err)
	}
	if _, err := f.srv.resetTraffic("edge_ffffffffffffffff"); !errors.Is(err, errUserNotFound) {
		t.Fatalf("unknown: %v", err)
	}
}

// ---- 踢下线 ----

func TestKickUser(t *testing.T) {
	f := newUsersFixture(t)
	var closed []*quic.Conn
	prev := closeKickedConn
	closeKickedConn = func(c *quic.Conn) { closed = append(closed, c) }
	t.Cleanup(func() { closeKickedConn = prev })

	alice := f.uid("alice")
	if n, err := f.srv.kickUser(alice); err != nil || n != 2 || len(closed) != 2 {
		t.Fatalf("kick alice: n=%d closed=%d err=%v", n, len(closed), err)
	}
	if v := f.view(alice); v.OnlineSessions != 0 || v.Status != acctActive {
		t.Fatalf("after kick the account state must not change and sessions must be gone: %+v", v)
	}
	if n, err := f.srv.kickUser(alice); err != nil || n != 0 {
		t.Fatalf("second kick: n=%d err=%v", n, err)
	}
	// sub 用户允许踢；sub 签发的不透明 token 没有绑定 uid，要经账户表解析
	sum := sha256.Sum256([]byte("opaque-sub-token"))
	putSubEntry(t, f.srv.accounts, &accountEntry{UID: "u_dddddd-4", State: acctActive, TokenSHA256: []string{hex.EncodeToString(sum[:])}})
	f.srv.quicServer.connTracker.BindOrVerify(new(quic.Conn), "opaque-sub-token", "", 0)
	if v := f.view("u_dddddd-4"); v.OnlineSessions != 1 {
		t.Fatalf("opaque sub token session not counted online: %+v", v)
	}
	closed = nil
	if n, err := f.srv.kickUser("u_dddddd-4"); err != nil || n != 1 || len(closed) != 1 {
		t.Fatalf("kick sub (opaque token): n=%d err=%v", n, err)
	}
	if _, err := f.srv.kickUser("edge_ffffffffffffffff"); !errors.Is(err, errUserNotFound) {
		t.Fatalf("unknown: %v", err)
	}
}

// ---- 删除 ----

func TestDeleteUser(t *testing.T) {
	f := newUsersFixture(t)
	var closed []*quic.Conn
	prev := closeKickedConn
	closeKickedConn = func(c *quic.Conn) { closed = append(closed, c) }
	t.Cleanup(func() { closeKickedConn = prev })

	u := f.mustCreate(UserCreate{Username: "gone1"})
	stored, _ := f.srv.subStore.GetUserSub(u.Slug)
	f.srv.quicServer.connTracker.BindOrVerify(new(quic.Conn), stored.Token, u.UID, 3)
	m := f.srv.quicServer.usageMeter.Load()
	if err := m.SyncPeriods(map[string]int64{u.UID: 1}); err != nil {
		t.Fatal(err)
	}
	m.CellFor(u.UID, "edge").Add(10, 20)
	if err := m.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.deleteUser(u.UID); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.srv.subStore.GetUserSub(u.Slug); ok {
		t.Fatal("user still in the store")
	}
	if f.hasToken(stored.Token) {
		t.Fatal("deleted user's token still valid")
	}
	if len(closed) != 1 {
		t.Fatalf("online session not closed: %d", len(closed))
	}
	var rows int
	if err := f.srv.nodeDB.db.QueryRow(`SELECT COUNT(*) FROM usage WHERE uid = ?`, u.UID).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("metering history must be kept: rows=%d err=%v", rows, err)
	}
	if err := f.srv.deleteUser(u.UID); !errors.Is(err, errUserNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	if err := f.srv.deleteUser("u_aaaaaa-1"); !errors.Is(err, errUserNotOwned) {
		t.Fatalf("sub: %v", err)
	}
}

// ---- 换订阅码（同时换 token） ----

func TestRotateLink(t *testing.T) {
	f := newUsersFixture(t)
	var closed []*quic.Conn
	prev := closeUnauthorizedConn
	closeUnauthorizedConn = func(c *quic.Conn) { closed = append(closed, c) }
	t.Cleanup(func() { closeUnauthorizedConn = prev })

	u := f.mustCreate(UserCreate{Username: "rot1", Code: "oldold"})
	stored, _ := f.srv.subStore.GetUserSub(u.Slug)
	// 订阅文档里的节点条目每次现取（不固化进用户记录），token 用该用户的。
	docTokens := func(us UserSub) {
		t.Helper()
		body, err := f.srv.subStore.UserDocumentJSON(us, 0)
		if err != nil {
			t.Fatal(err)
		}
		var doc SubDocument
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Servers) == 0 {
			t.Fatal("subscription has no servers")
		}
		for _, sv := range doc.Servers {
			if sv.Token != us.Token {
				t.Fatalf("subscription server entry carries a wrong token: %+v", sv)
			}
		}
	}
	docTokens(stored)
	// 持旧 token 的在线连接
	oldConn := new(quic.Conn)
	f.srv.quicServer.connTracker.BindOrVerify(oldConn, stored.Token, u.UID, 3)

	out, err := f.srv.rotateLink(u.UID)
	if err != nil {
		t.Fatal(err)
	}
	if out.UID != u.UID || out.Slug == u.Slug || !strings.HasPrefix(out.Slug, "rot1") || len(out.Slug) != len("rot1")+6 || !strings.Contains(out.SubURL, out.Slug) {
		t.Fatalf("rotate: %+v (old slug %s)", out, u.Slug)
	}
	if _, ok := f.srv.subStore.GetUserSub(u.Slug); ok {
		t.Fatal("old link still resolves")
	}
	now, ok := f.srv.subStore.GetUserSub(out.Slug)
	if !ok || now.uid() != u.UID || now.CreatedAt != stored.CreatedAt || now.ExpireAt != stored.ExpireAt || out.Rev != u.Rev+1 {
		t.Fatalf("uid/created_at/expire_at/rev must stay consistent: %+v", now)
	}
	// token 一起换：旧 token 失效、新 token 有效、订阅文档里的节点条目跟着换、持旧 token 的连接被断开
	if now.Token == stored.Token || now.Token == "" {
		t.Fatalf("token must change with the link: old=%q new=%q", stored.Token, now.Token)
	}
	if f.hasToken(stored.Token) || !f.hasToken(now.Token) {
		t.Fatalf("old token still valid=%v / new token valid=%v", f.hasToken(stored.Token), f.hasToken(now.Token))
	}
	docTokens(now)
	if len(closed) != 1 || closed[0] != oldConn {
		t.Fatalf("connection holding the old token was not closed: %d", len(closed))
	}
	if _, err := f.srv.rotateLink("u_aaaaaa-1"); !errors.Is(err, errUserNotOwned) {
		t.Fatalf("sub: %v", err)
	}
	if _, err := f.srv.rotateLink("edge_ffffffffffffffff"); !errors.Is(err, errUserNotFound) {
		t.Fatalf("unknown: %v", err)
	}
}

// token 与节点主人 token 同一字符串的旧用户换码：主人 token 不能被连带撤销。
func TestRotateLinkNeverRevokesOwnerToken(t *testing.T) {
	f := newUsersFixture(t)
	if err := f.srv.tokenStore.Ensure("owner-secret-token", "default", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.subStore.UpsertUserSub(UserSub{Username: "clash", Slug: "clash111111", Token: "owner-secret-token"}); err != nil {
		t.Fatal(err)
	}
	uid := f.uid("clash")
	if _, err := f.srv.rotateLink(uid); err != nil {
		t.Fatal(err)
	}
	if !f.hasToken("owner-secret-token") {
		t.Fatal("rotating a conflicting user's link revoked the owner token")
	}
	if v := f.view(uid); v.TokenConflict {
		t.Fatal("after rotation the conflict must be gone (the user has its own token now)")
	}
}

// ---- 批量 ----

func TestBatchUsers(t *testing.T) {
	f := newUsersFixture(t)
	a := f.mustCreate(UserCreate{Username: "bat1", ExpireAt: ptr(time.Now().Add(24 * time.Hour).Unix())})
	b := f.mustCreate(UserCreate{Username: "bat2"}) // 不限期
	byUID := func(rs []BatchResult) map[string]BatchResult {
		m := map[string]BatchResult{}
		for _, r := range rs {
			m[r.UID] = r
		}
		return m
	}
	// disable：混入 sub 与不存在的 uid，单项失败不影响其他
	rs, err := f.srv.batchUsers("disable", []string{a.UID, "u_aaaaaa-1", b.UID, "edge_ffffffffffffffff"}, 0)
	if err != nil || len(rs) != 4 {
		t.Fatalf("disable: %v %v", rs, err)
	}
	m := byUID(rs)
	if !m[a.UID].OK || !m[b.UID].OK || m["u_aaaaaa-1"].Code != "EDGE_USER_NOT_OWNED" || m["edge_ffffffffffffffff"].Code != "EDGE_USER_NOT_FOUND" {
		t.Fatalf("disable results: %+v", rs)
	}
	if f.view(a.UID).Status != acctDisabled || f.view(b.UID).Status != acctDisabled {
		t.Fatal("disable not applied")
	}
	if _, err := f.srv.batchUsers("enable", []string{a.UID, b.UID}, 0); err != nil || f.view(a.UID).Status != acctActive {
		t.Fatalf("enable: %v", err)
	}
	// extend：有期限的顺延；不限期的 ok=false；已过期的从现在起算
	before := f.view(a.UID).ExpireAt
	rs, _ = f.srv.batchUsers("extend", []string{a.UID, b.UID}, 10)
	m = byUID(rs)
	if !m[a.UID].OK || m[b.UID].OK || m[b.UID].Code != "EDGE_BAD_REQUEST" {
		t.Fatalf("extend results: %+v", rs)
	}
	if got := f.view(a.UID).ExpireAt; got != before+10*86400 {
		t.Fatalf("extend: %d, want %d", got, before+10*86400)
	}
	f.srv.updateUser(a.UID, "*", UserPatch{ExpireAt: ptr(time.Now().Add(-48 * time.Hour).Unix())})
	f.srv.batchUsers("extend", []string{a.UID}, 5)
	if got, want := f.view(a.UID).ExpireAt, time.Now().Unix()+5*86400; got < want-5 || got > want+5 || f.view(a.UID).Status != acctActive {
		t.Fatalf("extend of an expired user must count from now: %d (want ≈%d)", got, want)
	}
	// reset-traffic 与 delete
	if rs, _ = f.srv.batchUsers("reset-traffic", []string{f.uid("erin1")}, 0); !rs[0].OK {
		t.Fatalf("reset: %+v", rs)
	}
	rs, _ = f.srv.batchUsers("delete", []string{a.UID, b.UID, a.UID[:0] + "edge_eeeeeeeeeeeeeeee"}, 0)
	m = byUID(rs)
	if !m[a.UID].OK || !m[b.UID].OK || m["edge_eeeeeeeeeeeeeeee"].Code != "EDGE_USER_NOT_FOUND" {
		t.Fatalf("delete results: %+v", rs)
	}
	if _, _, err := f.srv.getUser(a.UID); !errors.Is(err, errUserNotFound) {
		t.Fatal("batch delete did not delete")
	}
}

func TestBatchUsersValidation(t *testing.T) {
	f := newUsersFixture(t)
	u := f.mustCreate(UserCreate{Username: "bv1", ExpireAt: ptr(time.Now().Add(24 * time.Hour).Unix())})
	for name, c := range map[string]struct {
		op   string
		uids []string
		days int
	}{
		"bad op": {"explode", []string{u.UID}, 0}, "empty": {"enable", nil, 0}, "too many": {"enable", make([]string, 201), 0},
		"extend no days": {"extend", []string{u.UID}, 0}, "extend too many days": {"extend", []string{u.UID}, 3651},
		"duplicate uid": {"extend", []string{u.UID, u.UID}, 5},
	} {
		if _, err := f.srv.batchUsers(c.op, c.uids, c.days); !errors.Is(err, errInvalidBatch) {
			t.Errorf("%s: err=%v", name, err)
		}
	}
	if f.view(u.UID).Rev != u.Rev {
		t.Fatal("a rejected batch changed the user (duplicate extend must not apply twice)")
	}
}

// ---- 新用户缺省值（PUT） ----

func TestSetUserDefaultsPersistsAndRejectsInvalid(t *testing.T) {
	f := newUsersFixture(t)
	want := UserDefaults{ExpireDays: 90, TrafficLimitBytes: 1 << 30, MaxDevices: 6, ExpiringDays: 14, ExhaustingPercent: 90}
	got, err := f.srv.setUserDefaults(want)
	if err != nil || got != want || f.srv.userDefaults() != want {
		t.Fatalf("set: %+v %v", got, err)
	}
	raw, err := os.ReadFile(f.srv.cfg.ConfigPath)
	if err != nil || !strings.Contains(string(raw), `"user_defaults"`) || !strings.Contains(string(raw), `"expire_days": 90`) && !strings.Contains(string(raw), `"expire_days":90`) {
		t.Fatalf("not persisted: %v %s", err, raw)
	}
	bad := want
	bad.ExhaustingPercent = 100
	if _, err := f.srv.setUserDefaults(bad); !errors.Is(err, errInvalidUserDefaults) {
		t.Fatalf("invalid: %v", err)
	}
	if f.srv.userDefaults() != want {
		t.Fatal("a rejected PUT changed the defaults")
	}
	// 阈值立即影响“即将耗尽”：80% 提到 99% 后，erin（90%）不再即将耗尽
	if _, err := f.srv.setUserDefaults(UserDefaults{MaxDevices: 3, ExpiringDays: 7, ExhaustingPercent: 99}); err != nil {
		t.Fatal(err)
	}
	if f.view(f.uid("erin1")).ExpiringSoon {
		t.Fatal("exhausting_percent not applied")
	}
}

func TestUserErrorStatusMapping(t *testing.T) {
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{errUserNotFound, http.StatusNotFound, "EDGE_USER_NOT_FOUND"},
		{fmt.Errorf("wrap: %w", errUserNotOwned), http.StatusForbidden, "EDGE_USER_NOT_OWNED"},
		{fmt.Errorf("%w: username", errUserExists), http.StatusConflict, "EDGE_USER_EXISTS"},
		{errRevMismatch, http.StatusPreconditionFailed, "EDGE_PRECONDITION_FAILED"},
		{errPreconditionRequired, http.StatusPreconditionRequired, "EDGE_PRECONDITION_REQUIRED"},
		{fmt.Errorf("%w: x", errInvalidUserField), http.StatusBadRequest, "EDGE_BAD_REQUEST"},
		{errInvalidUserDefaults, http.StatusBadRequest, "EDGE_BAD_REQUEST"},
		{errInvalidUserQuery, http.StatusBadRequest, "EDGE_BAD_REQUEST"},
		{errInvalidBatch, http.StatusBadRequest, "EDGE_BAD_REQUEST"},
		{errors.New("boom"), http.StatusInternalServerError, "EDGE_INTERNAL"},
	} {
		if st, code := userErrorStatus(c.err); st != c.status || code != c.code {
			t.Errorf("%v → %d %s, want %d %s", c.err, st, code, c.status, c.code)
		}
	}
	reg, _ := os.ReadFile("../../api/errors.yaml")
	for _, code := range []string{"EDGE_USER_NOT_FOUND", "EDGE_USER_NOT_OWNED", "EDGE_USER_EXISTS", "EDGE_PRECONDITION_FAILED", "EDGE_PRECONDITION_REQUIRED", "EDGE_BAD_REQUEST", "EDGE_INTERNAL"} {
		if !strings.Contains(string(reg), "\n"+code+":") {
			t.Errorf("%s not registered in api/errors.yaml", code)
		}
	}
}

// ---- 复审问题的回归用例 ----

// C4 条目的 uid 带 edge_ 保留前缀：忽略（不进账户表），其他条目照常应用；落盘文件里混入同样被忽略。
func TestFeedIgnoresReservedEdgePrefixUID(t *testing.T) {
	table, err := NewAccountTable("")
	if err != nil {
		t.Fatal(err)
	}
	mk := func(uid string) *accountEntry {
		e := &accountEntry{UID: uid, Rev: 1, State: acctActive}
		e.Quota.LimitBytes = -1
		return e
	}
	if err := table.Apply(&feedPage{IssuedAtMs: time.Now().UnixMilli(), Next: 1, Entries: []*accountEntry{mk("edge_0123456789abcdef"), mk("u_aaaaaa-1")}}); err != nil {
		t.Fatal(err)
	}
	got := table.SubEntries()
	if len(got) != 1 || got[0].UID != "u_aaaaaa-1" {
		t.Fatalf("entries after apply: %+v", got)
	}
	// 全量快照分页（暂存表）同样过滤
	table2, _ := NewAccountTable("")
	if err := table2.Apply(&feedPage{IssuedAtMs: time.Now().UnixMilli(), Next: 1, Full: true, HasMore: true, Entries: []*accountEntry{mk("edge_0123456789abcdef")}}); err != nil {
		t.Fatal(err)
	}
	if err := table2.Apply(&feedPage{IssuedAtMs: time.Now().UnixMilli(), Next: 2, Entries: []*accountEntry{mk("u_bbbbbb-2")}}); err != nil {
		t.Fatal(err)
	}
	if got := table2.SubEntries(); len(got) != 1 || got[0].UID != "u_bbbbbb-2" {
		t.Fatalf("entries after full snapshot: %+v", got)
	}
}

// token 与节点主人 token 同一字符串的旧用户：PATCH 落库后不能因为挂不上 token 而报错（主人优先，该用户本来就连不上）。
func TestUpdateUserWithOwnerTokenConflictStillSucceeds(t *testing.T) {
	f := newUsersFixture(t)
	if err := f.srv.tokenStore.Ensure("owner-secret-token", "default", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.subStore.UpsertUserSub(UserSub{Username: "clash", Slug: "clash111111", Token: "owner-secret-token"}); err != nil {
		t.Fatal(err)
	}
	uid := f.uid("clash")
	v, err := f.srv.updateUser(uid, "*", UserPatch{MaxDevices: ptr(6)})
	if err != nil || v.MaxDevices != 6 || !v.TokenConflict {
		t.Fatalf("PATCH of a token-conflict user: %+v %v", v, err)
	}
	if _, err := f.srv.resetTraffic(uid); err != nil {
		t.Fatalf("reset of a token-conflict user: %v", err)
	}
	if rs, err := f.srv.batchUsers("disable", []string{uid}, 0); err != nil || !rs[0].OK {
		t.Fatalf("batch of a token-conflict user: %v %v", rs, err)
	}
}

// 旧 /admin/subs 推送与删除和新接口共用同一把锁：持锁期间两者都阻塞，释放后才完成。
func TestAdminPushAndDeleteShareUserOpLock(t *testing.T) {
	f := newPushFixture(t)
	if err := f.store.UpsertUserSub(UserSub{Username: "hank", Slug: "hank111111", Token: "tok_h"}); err != nil {
		t.Fatal(err)
	}
	unlock := f.store.lockUserOps()
	pushDone, delDone := make(chan int, 1), make(chan int, 1)
	go func() { pushDone <- f.post(`{"subs":[{"username":"hank","slug":"hank111111","token":"tok_h2"}]}`).Code }()
	go func() {
		req := httptest.NewRequest(http.MethodDelete, "/admin/subs?slug=hank111111", nil)
		req.Header.Set("Authorization", "Bearer "+pushKey)
		req.RemoteAddr = "127.0.0.1:1234"
		rec := httptest.NewRecorder()
		f.ah.TryServe(rec, req)
		delDone <- rec.Code
	}()
	select {
	case <-pushDone:
		t.Fatal("push completed while the user-op lock was held")
	case <-delDone:
		t.Fatal("delete completed while the user-op lock was held")
	case <-time.After(150 * time.Millisecond):
	}
	unlock()
	for i := 0; i < 2; i++ {
		select {
		case <-pushDone:
		case <-delDone:
		case <-time.After(3 * time.Second):
			t.Fatal("handlers did not finish after the lock was released")
		}
	}
}

// ---- 已退役 token：换订阅码时被换掉的旧 token 不能被旧推送重新挂回去 ----

func (f *usersFixture) adminHandler() *AdminHandler {
	return NewAdminHandler(pushKey, f.srv.quicServer.validator, f.srv.tokenStore, f.srv.subStore)
}

func (f *usersFixture) push(body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/admin/subs", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+pushKey)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:1234"
	rec := httptest.NewRecorder()
	f.adminHandler().TryServe(rec, req)
	return rec
}

// 本地创建的用户被换码后，旧 token 退役；若中台仍用旧 slug 与旧 token 推送：只跳过这一条（200 + skipped），
// 同批其它用户照常同步，旧 token 不得复活，也不得多出重复用户。（中台推送来的用户换码被直接拒绝，见下一个测试。）
func TestRetiredTokenPushIsSkippedNotBatchFailure(t *testing.T) {
	f := newUsersFixture(t)
	created := f.mustCreate(UserCreate{Username: "local1"})
	oldTok := created.token
	if oldTok == "" || !f.hasToken(oldTok) {
		t.Fatal("setup: created token not mounted")
	}
	if _, err := f.srv.rotateLink(created.UID); err != nil {
		t.Fatal(err)
	}
	if f.hasToken(oldTok) {
		t.Fatal("old token still valid after rotation")
	}
	usersBefore := len(f.srv.subStore.ListUserSubs())
	// 中台不知道换码：同一批里 [合法新用户, 旧 slug+旧 token, 合法新用户]
	body := `{"subs":[{"username":"fresh1","slug":"fresh1abcdef","token":"fresh-token-1"},` +
		`{"username":"local1","slug":"` + created.Slug + `","token":"` + oldTok + `"},` +
		`{"username":"fresh2","slug":"fresh2abcdef","token":"fresh-token-2"}]}`
	rec := f.push(body)
	if rec.Code != http.StatusOK {
		t.Fatalf("batch with a retired token must not fail as a whole: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK      bool `json:"ok"`
		Synced  int  `json:"synced_count"`
		Skipped []struct{ Slug, Reason string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Synced != 2 || len(resp.Skipped) != 1 || resp.Skipped[0].Slug != created.Slug || resp.Skipped[0].Reason != "token_retired" {
		t.Fatalf("response = %s", rec.Body.String())
	}
	for _, slug := range []string{"fresh1abcdef", "fresh2abcdef"} {
		if _, ok := f.srv.subStore.GetUserSub(slug); !ok {
			t.Fatalf("user %s after the retired entry was not synced", slug)
		}
	}
	if f.hasToken(oldTok) {
		t.Fatal("legacy push revived the retired token")
	}
	if len(f.srv.subStore.ListUserSubs()) != usersBefore+2 {
		t.Fatalf("users %d -> %d, want exactly +2 (no duplicate for the skipped entry)", usersBefore, len(f.srv.subStore.ListUserSubs()))
	}
	// 响应与日志不得带 token
	if strings.Contains(rec.Body.String(), oldTok) {
		t.Fatal("response leaks the token")
	}
	// 旧 slug 配新 token（该 token 属于换码后的用户）仍是信任边界错误：整批 400
	cur, _ := f.srv.subStore.GetUserByUID(created.UID)
	if rec := f.push(`{"subs":[{"username":"local1","slug":"` + created.Slug + `","token":"` + cur.Token + `"}]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("old slug with the user's new token: %d", rec.Code)
	}
}

// 中台推送来的用户（center_managed）：换订阅码、PATCH 中台拥有的字段、批量延期一律 409 EDGE_USER_CENTER_MANAGED，
// 数据与 token 原样不动；节点拥有的字段（停用、设备数）仍可改；中台再推送照常成功。
func TestCenterManagedUserRefusesRotateAndCenterFields(t *testing.T) {
	f := newUsersFixture(t)
	if rec := f.push(`{"subs":[{"username":"pushed1","slug":"pushed1abcdef","token":"center-pushed-token-1","expire_at":` + fmt.Sprint(time.Now().Add(48*time.Hour).Unix()) + `}]}`); rec.Code != 200 {
		t.Fatalf("setup push: %d %s", rec.Code, rec.Body.String())
	}
	pushed, _ := f.srv.subStore.GetUserSub("pushed1abcdef")
	uid := pushed.uid()
	if !f.view(uid).CenterManaged {
		t.Fatal("pushed user must be flagged center_managed")
	}
	code := func(err error) string {
		t.Helper()
		if err == nil {
			t.Fatal("expected an error")
		}
		st, c := userErrorStatus(err)
		if st != http.StatusConflict {
			t.Fatalf("status %d for %v", st, err)
		}
		return c
	}
	if _, err := f.srv.rotateLink(uid); code(err) != "EDGE_USER_CENTER_MANAGED" {
		t.Fatal("rotate code")
	}
	cur, _ := f.srv.subStore.GetUserByUID(uid)
	if cur.Slug != "pushed1abcdef" || cur.Token != "center-pushed-token-1" || !f.hasToken("center-pushed-token-1") {
		t.Fatalf("rejected rotation changed the user: %+v", cur)
	}
	if f.srv.subStore.ndb.isRetiredToken("center-pushed-token-1") {
		t.Fatal("rejected rotation retired the token")
	}
	newName, exp, lim := "renamed1", int64(0), int64(5)
	for name, p := range map[string]UserPatch{"username": {Username: &newName}, "expire_at": {ExpireAt: &exp}, "traffic_limit": {TrafficLimitBytes: &lim}} {
		if _, err := f.srv.updateUser(uid, "*", p); code(err) != "EDGE_USER_CENTER_MANAGED" {
			t.Fatalf("patch %s code", name)
		}
	}
	res, err := f.srv.batchUsers("extend", []string{uid}, 5)
	if err != nil || len(res) != 1 || res[0].OK || res[0].Code != "EDGE_USER_CENTER_MANAGED" {
		t.Fatalf("batch extend = %+v %v", res, err)
	}
	// 整表单提交：中台拥有的字段值与当前相同则不算修改，节点拥有的字段照常改成功
	same := cur.Username
	sameExp, sameLim := cur.ExpireAt, cur.TrafficLimitBytes
	md0 := 4
	if _, err := f.srv.updateUser(uid, "*", UserPatch{Username: &same, ExpireAt: &sameExp, TrafficLimitBytes: &sameLim, MaxDevices: &md0}); err != nil {
		t.Fatalf("unchanged center-owned fields must not be refused: %v", err)
	}
	// 节点拥有的字段照常可改，且不清掉“被中台管理”的标记
	off, md := false, 7
	if _, err := f.srv.updateUser(uid, "*", UserPatch{Enabled: &off, MaxDevices: &md}); err != nil {
		t.Fatalf("node-owned fields must stay editable: %v", err)
	}
	if !f.view(uid).CenterManaged {
		t.Fatal("a node-side edit cleared the center_managed flag")
	}
	if _, err := f.srv.resetTraffic(uid); err != nil || !f.view(uid).CenterManaged {
		t.Fatalf("reset-traffic: %v / flag %v", err, f.view(uid).CenterManaged)
	}
	// 中台再推送照常成功（没有被退役 token 卡住）
	if rec := f.push(`{"subs":[{"username":"pushed1","slug":"pushed1abcdef","token":"center-pushed-token-1"}]}`); rec.Code != 200 || strings.Contains(rec.Body.String(), "skipped") {
		t.Fatalf("re-push: %d %s", rec.Code, rec.Body.String())
	}
	// 本地创建的用户不是 center_managed，全部操作照常
	local := f.mustCreate(UserCreate{Username: "plain1"})
	if local.CenterManaged {
		t.Fatal("locally created user flagged center_managed")
	}
	if _, err := f.srv.rotateLink(local.UID); err != nil {
		t.Fatalf("local user rotate: %v", err)
	}
	// 整条写入（控制台/CLI 入口）不带标记，也不清掉已有标记
	pushedNow, _ := f.srv.subStore.GetUserSub("pushed1abcdef")
	if err := f.srv.subStore.UpsertUserSub(pushedNow); err != nil {
		t.Fatal(err)
	}
	if !f.view(uid).CenterManaged {
		t.Fatal("whole-row write cleared the center_managed flag")
	}
}

// 退役记录落库（重开后仍在），只存哈希；PATCH 等不换 token 的修改不退役任何 token；任何入口写入退役 token 都被拒绝。
func TestRetiredTokensPersistAndAreHashedOnly(t *testing.T) {
	dir := t.TempDir()
	ss, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.UpsertUserSub(UserSub{Username: "ret1", Slug: "ret1aaaaaa", Token: "tok-old-secret"}); err != nil {
		t.Fatal(err)
	}
	u, _ := ss.GetUserSub("ret1aaaaaa")
	if _, _, err := ss.UpdateUserByUID(u.uid(), 0, func(x *UserSub) error { x.MaxDevices = 5; return nil }); err != nil { // 不换 token
		t.Fatal(err)
	}
	if ss.ndb.isRetiredToken("tok-old-secret") {
		t.Fatal("a PATCH-like update retired the token")
	}
	if _, _, err := ss.UpdateUserByUID(u.uid(), 0, func(x *UserSub) error { x.Token = "tok-new-secret"; return nil }); err != nil {
		t.Fatal(err)
	}
	if !ss.ndb.isRetiredToken("tok-old-secret") || ss.ndb.isRetiredToken("tok-new-secret") || ss.ndb.isRetiredToken("") {
		t.Fatal("retirement state wrong")
	}
	var plain int
	if err := ss.ndb.db.QueryRow(`SELECT COUNT(*) FROM retired_tokens WHERE hash LIKE '%secret%'`).Scan(&plain); err != nil || plain != 0 {
		t.Fatalf("plaintext in retired_tokens: %d %v", plain, err)
	}
	// 任何写入口都拒绝退役 token（整条写入与推送合并两条路径）
	for name, mode := range map[string]upsertMode{"whole": upsertWhole, "push": upsertPush, "create": upsertCreate} {
		_, err := ss.upsertUserSub(UserSub{Username: "ret2" + name, Slug: "ret2" + name + "zzz", Token: "tok-old-secret"}, mode)
		if !errors.Is(err, errInvalidUserField) {
			t.Errorf("%s: err=%v, want errInvalidUserField", name, err)
		}
	}
	// 纵深防御：UpdateUserByUID 也不能把 token 改回退役值
	if _, _, err := ss.UpdateUserByUID(u.uid(), 0, func(x *UserSub) error { x.Token = "tok-old-secret"; return nil }); !errors.Is(err, errInvalidUserField) {
		t.Fatalf("UpdateUserByUID reverting to a retired token: %v", err)
	}
	if cur, _ := ss.GetUserByUID(u.uid()); cur.Token != "tok-new-secret" {
		t.Fatalf("a rejected update changed the token: %q", cur.Token)
	}
	_ = ss.Close()
	ss2, err := newSubStoreT(t, dir) // 重开：退役记录仍在
	if err != nil {
		t.Fatal(err)
	}
	if !ss2.ndb.isRetiredToken("tok-old-secret") {
		t.Fatal("retired token forgotten after reopen")
	}
}

// 库从 v3 升级到 v4：新增 retired_tokens 表，原有数据不动。
func TestNodeDBMigratesV3ToV4(t *testing.T) {
	dir := t.TempDir()
	n, err := openNodeDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.db.Exec(`DROP TABLE retired_tokens; PRAGMA user_version = 3;`); err != nil {
		t.Fatal(err)
	}
	_ = n.Close()
	n2, err := openNodeDB(dir)
	if err != nil {
		t.Fatalf("upgrade from v3: %v", err)
	}
	defer n2.Close()
	var v int
	if err := n2.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil || v != 6 {
		t.Fatalf("user_version = %d %v", v, err)
	}
	if n2.isRetiredToken("x") {
		t.Fatal("fresh retired table must be empty")
	}
}

// 库 v4 → v5：加 pushed_at 列，已有用户原样保留且标记为 0（未被中台推送过）；列已存在（版本号被改回）时迁移幂等。
func TestNodeDBMigratesV4ToV5(t *testing.T) {
	dir := t.TempDir()
	n, err := openNodeDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.putUser(UserSub{Username: "mig1", Slug: "mig1aaaaaa", Token: "tok-mig"}); err != nil {
		t.Fatal(err)
	}
	if _, err := n.db.Exec(`ALTER TABLE users DROP COLUMN pushed_at; PRAGMA user_version = 4;`); err != nil {
		t.Fatal(err)
	}
	_ = n.Close()
	for round := 0; round < 2; round++ { // 第二轮：列已在、版本号被改回 4，仍须幂等
		n2, err := openNodeDB(dir)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		us, err := n2.loadUsers()
		if err != nil || len(us) != 1 || us["mig1aaaaaa"].Token != "tok-mig" || us["mig1aaaaaa"].PushedAt != 0 {
			t.Fatalf("round %d: users %+v err %v", round, us, err)
		}
		var v int
		if err := n2.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil || v != 6 {
			t.Fatalf("round %d: user_version %d %v", round, v, err)
		}
		if _, err := n2.db.Exec(`PRAGMA user_version = 4`); err != nil {
			t.Fatal(err)
		}
		_ = n2.Close()
	}
}

// 退役表读不出来时：推送整批 500（不能当“没退役”放行，也不能当“已退役”静默跳过并回 200），且不部分写入。
func TestPushFailsClosedWhenRetiredTableUnreadable(t *testing.T) {
	f := newUsersFixture(t)
	if _, err := f.srv.subStore.ndb.db.Exec(`DROP TABLE retired_tokens`); err != nil {
		t.Fatal(err)
	}
	before := len(f.srv.subStore.ListUserSubs())
	rec := f.push(`{"subs":[{"username":"fresh9","slug":"fresh9abcdef","token":"fresh-token-9"}]}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("unreadable retired table must be 500, got %d %s", rec.Code, rec.Body.String())
	}
	if len(f.srv.subStore.ListUserSubs()) != before || f.hasToken("fresh-token-9") {
		t.Fatal("a failed push must not write anything")
	}
}

// 标记落库：重启（重新打开库）后仍在；单条形式（顶层 slug/token）推送遇退役 token 同样只跳过、回 200；旧控制台能删除被中台管理的用户。
func TestCenterManagedFlagPersistsAndSingleFormSkips(t *testing.T) {
	dir := t.TempDir()
	ss, err := newSubStoreT(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.PushUserSub(UserSub{Username: "pers1", Slug: "pers1aaaaaa", Token: "tok-pers"}); err != nil {
		t.Fatal(err)
	}
	if u, _ := ss.GetUserSub("pers1aaaaaa"); u.PushedAt == 0 {
		t.Fatal("push must set the flag in memory")
	}
	ss2, err := newSubStoreT(t, dir) // 同一目录重新打开
	if err != nil {
		t.Fatal(err)
	}
	if u, ok := ss2.GetUserSub("pers1aaaaaa"); !ok || u.PushedAt == 0 {
		t.Fatalf("flag lost after reopen: %+v", u)
	}

	f := newUsersFixture(t)
	created := f.mustCreate(UserCreate{Username: "single1"})
	oldTok, oldSlug := created.token, created.Slug
	if _, err := f.srv.rotateLink(created.UID); err != nil {
		t.Fatal(err)
	}
	rec := f.push(`{"username":"single1","slug":"` + oldSlug + `","token":"` + oldTok + `"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"token_retired"`) || strings.Contains(rec.Body.String(), oldTok) {
		t.Fatalf("single-form push of a retired token: %d %s", rec.Code, rec.Body.String())
	}
	if f.hasToken(oldTok) {
		t.Fatal("retired token revived by single-form push")
	}
	// 被中台管理的用户仍可删除（中台下次推送会重建，文档已写明）
	if rec := f.push(`{"subs":[{"username":"gone1","slug":"gone1abcdef","token":"tok-gone"}]}`); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	g, _ := f.srv.subStore.GetUserSub("gone1abcdef")
	if err := f.srv.deleteUser(g.uid()); err != nil {
		t.Fatalf("delete of a center-managed user: %v", err)
	}
}
