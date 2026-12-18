// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// ---- 旧 /admin/subs 推送的合并语义（ADR-0031 第 3 部分） ----

type pushFixture struct {
	t     *testing.T
	store *SubStore
	ah    *AdminHandler
}

const pushKey = "secretKey123"

func newPushFixture(t *testing.T) *pushFixture {
	t.Helper()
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
	return &pushFixture{t: t, store: store, ah: NewAdminHandler(pushKey, validator, tokenStore, store)}
}

func (f *pushFixture) post(body string) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/admin/subs", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+pushKey)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:1234"
	rec := httptest.NewRecorder()
	if !f.ah.TryServe(rec, req) {
		f.t.Fatal("admin handler did not serve /admin/subs")
	}
	return rec
}

// 节点拥有的字段（停用、设备数、带宽、档位、场景、周期起点）与已有的 createdAt：中台推送（不带这些字段）不得清零；
// 中台拥有的字段（token、到期、限额）照常覆盖；uid 不变、rev 递增。
func TestAdminPushKeepsNodeOwnedFields(t *testing.T) {
	f := newPushFixture(t)
	created, period := time.Now().Add(-48*time.Hour).Unix(), time.Now().Add(-24*time.Hour).Unix()
	if err := f.store.UpsertUserSub(UserSub{Username: "hank", Slug: "hank111111", Token: "tok_old", CreatedAt: created,
		Disabled: true, MaxDevices: 2, BwBps: 5_000_000, Tier: "vip", Classes: []string{"default", "ai"}, PeriodStart: period}); err != nil {
		t.Fatal(err)
	}
	before := mustUser(t, f.store, "hank111111")

	exp := time.Now().Add(30 * 24 * time.Hour).Unix()
	body := `{"subs":[{"username":"hank","slug":"hank111111","token":"tok_new","expire_at":` + itoa(exp) + `,"traffic_limit_bytes":1000000}]}`
	if rec := f.post(body); rec.Code != http.StatusOK {
		t.Fatalf("push: %d %s", rec.Code, rec.Body.String())
	}
	after := mustUser(t, f.store, "hank111111")
	if !after.Disabled || after.MaxDevices != 2 || after.BwBps != 5_000_000 || after.Tier != "vip" ||
		len(after.Classes) != 2 || after.PeriodStart != period {
		t.Fatalf("node-owned fields were reset by a push: %+v", after)
	}
	if after.CreatedAt != created {
		t.Fatalf("created_at reset by a push without createdAt: %d -> %d (would reset the quota period)", created, after.CreatedAt)
	}
	if after.Token != "tok_new" || after.ExpireAt != exp || after.TrafficLimitBytes != 1_000_000 {
		t.Fatalf("center-owned fields not applied: %+v", after)
	}
	if after.UID != before.UID || after.Rev != before.Rev+1 {
		t.Fatalf("uid/rev: %q rev %d -> %q rev %d", before.UID, before.Rev, after.UID, after.Rev)
	}
}

// 推送里带了节点拥有的字段：对已存在的用户同样被忽略（只有节点自己的入口能改）。
func TestAdminPushIgnoresNodeOwnedFieldsForExistingUser(t *testing.T) {
	f := newPushFixture(t)
	if err := f.store.UpsertUserSub(UserSub{Username: "hank", Slug: "hank111111", Token: "tok_h", MaxDevices: 2, Tier: "vip"}); err != nil {
		t.Fatal(err)
	}
	if rec := f.post(`{"subs":[{"username":"hank","slug":"hank111111","token":"tok_h","max_devices":9,"disabled":true,"tier":"free","bw_bps":1,"classes":["ai"],"period_start":1}]}`); rec.Code != http.StatusOK {
		t.Fatalf("push: %d %s", rec.Code, rec.Body.String())
	}
	u := mustUser(t, f.store, "hank111111")
	if u.MaxDevices != 2 || u.Disabled || u.Tier != "vip" || u.BwBps != 0 || len(u.Classes) != 0 || u.PeriodStart != 0 {
		t.Fatalf("push overwrote node-owned fields: %+v", u)
	}
}

// 新用户：按推送里的值创建（含初值），之后才受上面的保护。
func TestAdminPushNewUserTakesInitialValues(t *testing.T) {
	f := newPushFixture(t)
	if rec := f.post(`{"subs":[{"username":"ivy","slug":"ivy2222222","token":"tok_i","max_devices":4,"tier":"vip"}]}`); rec.Code != http.StatusOK {
		t.Fatalf("push: %d %s", rec.Code, rec.Body.String())
	}
	if u := mustUser(t, f.store, "ivy2222222"); u.MaxDevices != 4 || u.Tier != "vip" {
		t.Fatalf("initial values not applied to a new user: %+v", u)
	}
}

// 节点自己的入口（控制台、CLI 走 UpsertUserSub）仍是整条写入：能改节点拥有的字段。
func TestUpsertUserSubStillWritesWholeRow(t *testing.T) {
	f := newPushFixture(t)
	if err := f.store.UpsertUserSub(UserSub{Username: "hank", Slug: "hank111111", Token: "tok_h", Disabled: true, MaxDevices: 2}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.UpsertUserSub(UserSub{Username: "hank", Slug: "hank111111", Token: "tok_h"}); err != nil {
		t.Fatal(err)
	}
	if u := mustUser(t, f.store, "hank111111"); u.Disabled || u.MaxDevices != 0 {
		t.Fatalf("node entry must be able to change node-owned fields: %+v", u)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---- 执行：Disabled、MaxDevices ----

// 停用的本地用户：新连接被拒；改回启用后恢复（执行器对在线会话的断开走同一个 Check）。
func TestLocalDisabledUserRejected(t *testing.T) {
	f := newSignedAuthFixture(t)
	liveConns(t, map[*quic.Conn]bool{})
	table, err := NewAccountTable("")
	if err != nil {
		t.Fatal(err)
	}
	f.qs.SetAccountTable(table)
	f.qs.validator.AddToken("local-token-alice", "user:alice", time.Hour)
	set := func(disabled bool) {
		table.SetLocal(localAccountEntries([]UserSub{{Slug: "alice", Token: "local-token-alice", CreatedAt: time.Now().Unix(), Disabled: disabled}}))
	}
	set(false)
	if ok, rec := f.auth("local-token-alice", new(quic.Conn), "203.0.113.50"); !ok {
		t.Fatalf("enabled user rejected: %d", rec.Code)
	}
	set(true)
	if ok, _ := f.auth("local-token-alice", new(quic.Conn), "203.0.113.50"); ok {
		t.Fatal("disabled user must be rejected")
	}
	if err := table.Check(localUID("alice"), ""); err != ErrTokenRevoked {
		t.Fatalf("Check(disabled) = %v, want ErrTokenRevoked (the enforcer uses it to drop live sessions)", err)
	}
	set(false)
	if ok, rec := f.auth("local-token-alice", new(quic.Conn), "203.0.113.50"); !ok {
		t.Fatalf("re-enabled user still rejected: %d", rec.Code)
	}
}

// 每个本地用户自己的设备数上限：2 台的用户第 3 台踢掉最早的；0 取缺省（3）；5 台的用户不被踢。
func TestLocalMaxDevicesPerUser(t *testing.T) {
	f := newSignedAuthFixture(t)
	dead := map[*quic.Conn]bool{}
	liveConns(t, dead)
	var evicted []*quic.Conn
	prevClose := closeEvictedConn
	closeEvictedConn = func(c *quic.Conn) { evicted = append(evicted, c) }
	t.Cleanup(func() { closeEvictedConn = prevClose })
	table, err := NewAccountTable("")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	table.SetLocal(localAccountEntries([]UserSub{
		{Slug: "two", Token: "tok-two", CreatedAt: now, MaxDevices: 2},
		{Slug: "five", Token: "tok-five", CreatedAt: now, MaxDevices: 5},
		{Slug: "dflt", Token: "tok-dflt", CreatedAt: now},
	}))
	f.qs.SetAccountTable(table)
	for _, tk := range []string{"tok-two", "tok-five", "tok-dflt"} {
		f.qs.validator.AddToken(tk, "user:"+tk, time.Hour)
	}
	connect := func(tok, ip string, n int) []*quic.Conn {
		cs := make([]*quic.Conn, n)
		for i := range cs {
			cs[i] = new(quic.Conn)
			if ok, rec := f.auth(tok, cs[i], ip); !ok {
				t.Fatalf("%s conn %d rejected: %d", tok, i+1, rec.Code)
			}
		}
		return cs
	}
	two := connect("tok-two", "203.0.113.60", 3)
	if len(evicted) != 1 || evicted[0] != two[0] {
		t.Fatalf("max_devices=2: third device must evict only the oldest, evicted=%d", len(evicted))
	}
	evicted = nil
	connect("tok-five", "203.0.113.61", 5)
	if len(evicted) != 0 {
		t.Fatalf("max_devices=5: five devices must not evict, evicted=%d", len(evicted))
	}
	dflt := connect("tok-dflt", "203.0.113.62", defaultLocalMaxDevices+1)
	if len(evicted) != 1 || evicted[0] != dflt[0] {
		t.Fatalf("max_devices=0 means default %d, evicted=%d", defaultLocalMaxDevices, len(evicted))
	}
}
