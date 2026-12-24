// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// dfx 是按节点下发的测试台：可控时钟、内存账户、三台节点，每台节点按契约应用收到的页。
type dfx struct {
	t      *testing.T
	d      *Dispatcher
	clock  time.Time
	accts  map[string]DispatchAccount
	nodes  map[uint64]DispatchNode
	cursor map[uint64]int64
	table  map[uint64]map[string]feedEntry
	dir    string
	src    DispatchSource
}

const (
	ua = "0123456789abcdef0123456789abcdef"
	ub = "fedcba9876543210fedcba9876543210"
)

func nodeKey(id uint64) string { return strings.Repeat(strconv.FormatUint(id, 10), 40) }

func newDFX(t *testing.T, ids ...uint64) *dfx {
	t.Helper()
	f := &dfx{t: t, clock: time.Unix(1_800_000_000, 0), accts: map[string]DispatchAccount{}, nodes: map[uint64]DispatchNode{},
		cursor: map[uint64]int64{}, table: map[uint64]map[string]feedEntry{}}
	for _, id := range ids {
		f.addNode(id)
	}
	issuer := &TokenIssuer{kid: "sub-test", priv: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), now: time.Now}
	f.dir = t.TempDir()
	f.src = DispatchSource{
		Account: func(_ context.Context, uid string) (DispatchAccount, error) { return f.accts[uid], nil },
		UIDs: func(context.Context) ([]string, error) {
			var out []string
			for uid := range f.accts {
				out = append(out, uid)
			}
			slices.Sort(out)
			return out, nil
		},
		Nodes: func() []DispatchNode {
			var out []DispatchNode
			for _, n := range f.nodes {
				out = append(out, n)
			}
			return out
		},
	}
	f.open(issuer)
	t.Cleanup(func() { _ = f.d.Close() })
	f.pollAll()
	return f
}

func (f *dfx) open(issuer *TokenIssuer) {
	f.t.Helper()
	d, err := OpenDispatcher(context.Background(), f.dir, issuer, f.src)
	if err != nil {
		f.t.Fatal(err)
	}
	d.now = func() time.Time { return f.clock }
	d.started = f.clock
	f.d = d
}

func (f *dfx) sync() {
	f.t.Helper()
	if err := f.d.Sync(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *dfx) addNode(id uint64) {
	f.nodes[id] = DispatchNode{ID: id, Domain: "n" + strconv.FormatUint(id, 10) + ".example.com", FeedKeyHash: sha256Hex(nodeKey(id))}
}

func (f *dfx) paid(uid, name string) {
	f.accts[uid] = DispatchAccount{Username: name, ExpireAt: f.clock.Unix() + 30*86400, PaidUntil: f.clock.Unix() + 27*86400,
		PeriodStart: f.clock.Unix(), TrafficLimit: 1 << 30, MaxDevices: 3}
}

func (f *dfx) publish(uid string) {
	f.t.Helper()
	if err := f.d.publish(context.Background(), uid); err != nil {
		f.t.Fatal(err)
	}
}

func (f *dfx) get(key, query string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "https://mid.example.com/v1/edge/feed?"+query, nil)
	req.Header.Set("Authorization", "Bearer "+key)
	req.RemoteAddr = "198.51.100.9:1000"
	rec := httptest.NewRecorder()
	f.d.ServeHTTP(rec, req)
	return rec
}

func (f *dfx) page(id uint64, query string) feedPayload {
	f.t.Helper()
	rec := f.get(nodeKey(id), query)
	if rec.Code != http.StatusOK {
		f.t.Fatalf("node %d: status %d", id, rec.Code)
	}
	var env feedEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		f.t.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(env.Sig)
	if err != nil || !ed25519.Verify(f.d.issuer.priv.Public().(ed25519.PublicKey), []byte(feedSignPrefix+env.Payload), sig) {
		f.t.Fatal("bad signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		f.t.Fatal(err)
	}
	var p feedPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		f.t.Fatal(err)
	}
	if p.NodeID != feedNodeID(f.nodes[id].FeedKeyHash) {
		f.t.Fatalf("node_id %s", p.NodeID)
	}
	return p
}

// poll 让节点拉一次并应用。
func (f *dfx) poll(id uint64) feedPayload {
	f.t.Helper()
	p := f.page(id, "since="+strconv.FormatInt(f.cursor[id], 10))
	if p.Full || f.table[id] == nil {
		f.table[id] = map[string]feedEntry{}
	}
	for _, e := range p.Entries {
		f.table[id][e.UID] = e
	}
	f.cursor[id] = p.Next
	return p
}

func (f *dfx) pollAll() {
	for id := range f.nodes {
		f.poll(id)
	}
}

// state 返回节点上该账户的状态；没有条目返回空串。
func (f *dfx) state(id uint64, uid string) string { return f.table[id][uid].State }

func TestDispatchOnlyAssignedNodes(t *testing.T) {
	f := newDFX(t, 1, 2, 3)
	f.paid(ua, "alice")
	f.publish(ua)
	f.pollAll()
	primary, standby := f.table[1][ua], f.table[2][ua]
	if primary.State != accountActive || standby.State != accountActive || f.state(3, ua) != "" {
		t.Fatalf("应只给主备两台: %+v", f.table)
	}
	if !regexp.MustCompile(`^alice[a-z0-9]{6}$`).MatchString(primary.Slug) || len(primary.Token) < 26 {
		t.Fatalf("slug=%q", primary.Slug)
	}
	want := []string{"n1.example.com", "n2.example.com"}
	if !slices.Equal(primary.Hosts, want) || !slices.Equal(standby.Hosts, want) {
		t.Fatalf("hosts 应主在前: %v %v", primary.Hosts, standby.Hosts)
	}
	if !slices.Equal(primary.TokenSHA256, []string{sha256Hex(primary.Token)}) || primary.MaxDevices != 3 ||
		primary.Quota.LimitBytes != 1<<30 || primary.PaidUntil != primary.ExpireAt-3*86400 || standby.Quota.LimitBytes != 1<<30 || standby.Quota.UsedElsewhereBytes != 0 {
		t.Fatalf("%+v", primary)
	}
	// 事实没变：不产生新的 rev。
	rev := f.cursor[1]
	f.publish(ua)
	if p := f.poll(1); len(p.Entries) != 0 || p.Next != rev {
		t.Fatalf("重复发布不应下发: %+v", p)
	}
	// 主账户少的节点优先。
	f.paid(ub, "bobby")
	f.publish(ub)
	f.pollAll()
	if f.table[3][ub].Hosts[0] != "n3.example.com" {
		t.Fatalf("hosts=%v", f.table[3][ub].Hosts)
	}
}

func TestDispatchStopsAccounts(t *testing.T) {
	f := newDFX(t, 1, 2)
	// 从未开通：节点把 expire_at=0 当不限期，绝不能下发。
	f.accts[ua] = DispatchAccount{Username: "alice", TrafficLimit: -1, MaxDevices: 1}
	f.publish(ua)
	f.pollAll()
	if f.state(1, ua) != "" || f.state(2, ua) != "" {
		t.Fatal("没买过套餐不应下发")
	}
	f.paid(ua, "alice")
	f.publish(ua)
	f.pollAll()
	before := f.table[1][ua]

	stopped := func(what string) {
		t.Helper()
		f.publish(ua)
		f.pollAll()
		for id := uint64(1); id <= 2; id++ {
			e := f.table[id][ua]
			if e.State != accountDisabled || e.ExpireAt != 1 || e.Slug != "" || e.Token != "" || len(e.Hosts) != 0 ||
				!slices.Equal(e.TokenSHA256, before.TokenSHA256) || e.Quota != before.Quota {
				t.Fatalf("%s 节点 %d: %+v", what, id, e)
			}
		}
	}
	paid := f.accts[ua]
	refunded := paid
	refunded.ExpireAt = 0
	f.accts[ua] = refunded
	stopped("全额退款")

	disabled := paid
	disabled.Disabled = true
	f.accts[ua] = disabled
	stopped("停用")
	f.accts[ua] = paid
	f.publish(ua)
	f.pollAll()
	if got := f.table[1][ua]; got.State != accountActive || got.Slug != before.Slug || got.Token != before.Token {
		t.Fatalf("恢复后链接应不变: %+v", got)
	}

	f.accts[ua] = DispatchAccount{Closed: true, TrafficLimit: -1, MaxDevices: 1}
	stopped("注销")
	var left int
	if err := f.d.db.QueryRow(`SELECT (SELECT COUNT(*) FROM creds) + (SELECT COUNT(*) FROM assignments)
		+ (SELECT COUNT(*) FROM node_entries WHERE body LIKE '%alice%')`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("注销后不应残留订阅码: %d %v", left, err)
	}
	// 全量快照里仍带停用条目，节点按已知 token 拒绝、不计封禁。
	f.cursor[1] = 0
	if p := f.poll(1); !p.Full || f.state(1, ua) != accountDisabled {
		t.Fatalf("%+v", p)
	}
}

func TestDispatchExpiredKeepsNodes(t *testing.T) {
	f := newDFX(t, 1, 2)
	f.paid(ua, "alice")
	f.publish(ua)
	f.clock = f.clock.Add(40 * 24 * time.Hour)
	f.pollAll()
	f.publish(ua)
	f.pollAll()
	if e := f.table[1][ua]; e.State != accountActive || e.ExpireAt >= f.clock.Unix() {
		t.Fatalf("到期由节点按 expire_at 执行: %+v", e)
	}
}

func TestDispatchSwitchPrimary(t *testing.T) {
	f := newDFX(t, 1)
	f.paid(ua, "alice")
	f.publish(ua)
	f.pollAll()
	f.addNode(2)
	f.addNode(3)
	f.poll(2)
	f.poll(3)

	if err := f.d.SetNodes(context.Background(), ua, 2, 3); err != nil {
		t.Fatal(err)
	}
	f.poll(1)
	if e := f.table[1][ua]; e.State != accountActive || !slices.Equal(e.Hosts, []string{"n2.example.com", "n3.example.com", "n1.example.com"}) {
		t.Fatalf("新节点确认前旧节点照常服务: %+v", e)
	}
	f.poll(2) // 收到账户，还没确认
	f.sync()
	f.poll(1)
	if f.state(1, ua) != accountActive {
		t.Fatal("新节点确认前旧节点不应停")
	}
	f.poll(2) // 带着新游标再拉 = 确认已应用
	f.sync()
	f.poll(1)
	if f.state(1, ua) != accountDisabled || f.state(2, ua) != accountActive {
		t.Fatalf("确认后旧节点应停: %s %s", f.state(1, ua), f.state(2, ua))
	}
}

// 只有两台时换主节点就是主备对调：旧节点确认后转为备用，不停。
func TestDispatchSwapWithTwoNodes(t *testing.T) {
	f := newDFX(t, 1, 2)
	f.paid(ua, "alice")
	f.publish(ua)
	f.pollAll()
	if err := f.d.SetNodes(context.Background(), ua, 2); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		f.pollAll()
		f.sync()
	}
	for id := uint64(1); id <= 2; id++ {
		if e := f.table[id][ua]; e.State != accountActive || !slices.Equal(e.Hosts, []string{"n2.example.com", "n1.example.com"}) {
			t.Fatalf("节点 %d: %+v", id, e)
		}
	}
}

func TestDispatchSwitchWithLostNode(t *testing.T) {
	f := newDFX(t, 1, 2, 3)
	f.paid(ua, "alice")
	f.publish(ua) // 主 1 备 2
	f.pollAll()

	// 旧主节点失联：不等确认。
	f.clock = f.clock.Add(feedFresh + time.Second)
	f.poll(2)
	f.poll(3)
	if err := f.d.SetNodes(context.Background(), ua, 3, 2); err != nil {
		t.Fatal(err)
	}
	f.poll(1)
	if f.state(1, ua) != accountDisabled {
		t.Fatalf("失联的旧节点应立即记停用: %+v", f.table[1][ua])
	}

	// 新主节点失联：旧节点继续服务。
	f.clock = f.clock.Add(feedFresh + time.Second)
	f.poll(2)
	f.poll(3)
	if err := f.d.SetNodes(context.Background(), ua, 1); err != nil {
		t.Fatal(err)
	}
	f.publish(ua)
	f.poll(3)
	if f.state(3, ua) != accountActive {
		t.Fatalf("新节点没确认，旧节点不应停: %+v", f.table[3][ua])
	}
}

func TestDispatchRemovedNodeAndLateStandby(t *testing.T) {
	f := newDFX(t, 1)
	f.paid(ua, "alice")
	f.publish(ua)
	f.addNode(2)
	f.addNode(3)
	f.pollAll()
	f.sync()
	f.pollAll()
	if f.state(2, ua) != accountActive {
		t.Fatal("后来的节点应补作备用")
	}
	delete(f.nodes, 1)
	f.sync()
	f.pollAll()
	for _, id := range []uint64{2, 3} {
		if e := f.table[id][ua]; e.State != accountActive || !slices.Equal(e.Hosts, []string{"n2.example.com", "n3.example.com"}) {
			t.Fatalf("备用应顶上并补新备用: %d %+v", id, e)
		}
	}
	if rec := f.get(nodeKey(1), "since=0"); rec.Code != http.StatusNotFound {
		t.Fatalf("删掉的节点密钥应失效: %d", rec.Code)
	}
}

func TestDispatchCursorAndPaging(t *testing.T) {
	f := newDFX(t, 1)
	for _, u := range []struct{ uid, name string }{{ua, "alice"}, {ub, "bobby"}} {
		f.paid(u.uid, u.name)
		f.publish(u.uid)
	}
	// 旧下发的小游标、超前的游标（sub.db 重建或回滚）都拿全量。
	for _, since := range []string{"0", "57", "99999999999"} {
		if p := f.page(1, "since="+since); !p.Full || len(p.Entries) != 2 {
			t.Fatalf("since=%s: %+v", since, p)
		}
	}
	first := f.page(1, "since=0&limit=1")
	rest := f.page(1, "since="+strconv.FormatInt(first.Next, 10)+"&limit=1&snapshot=1")
	if !first.HasMore || rest.Full || rest.HasMore || len(rest.Entries) != 1 || rest.Entries[0].UID == first.Entries[0].UID {
		t.Fatalf("%+v %+v", first, rest)
	}
	if rest.IssuedAtMs < first.IssuedAtMs {
		t.Fatal("issued_at 回退")
	}
	f.clock = f.clock.Add(-time.Hour)
	if p := f.page(1, "since=0"); p.IssuedAtMs < rest.IssuedAtMs {
		t.Fatal("时钟回拨后 issued_at 回退")
	}
	if rec := f.get(strings.Repeat("x", 40), "since=0"); rec.Code != http.StatusNotFound {
		t.Fatalf("错误密钥应 404: %d", rec.Code)
	}
}

// 新主节点分页拉快照时，续页的游标不能当作确认。
func TestDispatchSnapshotPageIsNotConfirmation(t *testing.T) {
	f := newDFX(t, 1)
	for _, u := range []struct{ uid, name string }{{ua, "alice"}, {ub, "bobby"}} {
		f.paid(u.uid, u.name)
		f.publish(u.uid)
	}
	f.pollAll()
	f.addNode(2)
	f.addNode(3)
	f.page(2, "since=0")
	f.page(3, "since=0")
	for _, uid := range []string{ua, ub} {
		if err := f.d.SetNodes(context.Background(), uid, 2, 3); err != nil {
			t.Fatal(err)
		}
	}
	first := f.page(2, "since=0&limit=1")
	f.page(2, "since="+strconv.FormatInt(first.Next, 10)+"&limit=1&snapshot=1")
	f.sync()
	f.poll(1)
	if f.state(1, ua) != accountActive || f.state(1, ub) != accountActive {
		t.Fatalf("节点还没启用快照，旧节点不应停: %+v", f.table[1])
	}
}

// 重启（含从备份恢复）后：节点先全量一次，之后回到增量。即使新写入让 rev 超过了旧游标也不漏。
func TestDispatchReopenForcesOneSnapshot(t *testing.T) {
	f := newDFX(t, 1)
	f.paid(ua, "alice")
	f.paid(ub, "bobby")
	f.publish(ua)
	f.publish(ub)
	f.poll(1)
	// 模拟恢复到没有 bobby 的备份：节点手里比库里多。
	if _, err := f.d.db.Exec("DELETE FROM node_entries WHERE uid=?", ub); err != nil {
		t.Fatal(err)
	}
	delete(f.accts, ub)
	issuer := f.d.issuer
	if err := f.d.Close(); err != nil {
		t.Fatal(err)
	}
	f.open(issuer)
	disabled := f.accts[ua]
	disabled.Disabled = true
	f.accts[ua] = disabled
	f.sync() // 启动即核对，在节点来拉之前
	if p := f.poll(1); !p.Full || f.state(1, ua) != accountDisabled || f.table[1][ub].State != "" {
		t.Fatalf("应全量: %+v", p)
	}
	if p := f.poll(1); p.Full || len(p.Entries) != 0 {
		t.Fatalf("之后应回到增量: %+v", p)
	}
}

func TestDispatchLongPoll(t *testing.T) {
	f := newDFX(t, 1, 2, 3)
	f.pollAll()
	query := "wait=5&since=" + strconv.FormatInt(f.cursor[3], 10)
	got := make(chan *httptest.ResponseRecorder, 1)
	go func() { got <- f.get(nodeKey(3), query) }()
	waiting := func() bool {
		f.d.mu.Lock()
		defer f.d.mu.Unlock()
		return f.d.waiting == 1
	}
	for deadline := time.Now().Add(3 * time.Second); !waiting(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("没有挂起")
		}
	}
	f.paid(ua, "alice")
	f.publish(ua) // 只给节点 1、2：节点 3 不应被叫醒返回
	select {
	case <-got:
		t.Fatal("别的节点的变化不应让本节点返回")
	case <-time.After(100 * time.Millisecond):
	}
	if err := f.d.SetNodes(context.Background(), ua, 3); err != nil {
		t.Fatal(err)
	}
	select {
	case rec := <-got:
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("status %d", rec.Code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("有变化后没有返回")
	}
	f.d.Stop()
}

func TestAccountLinkAndReset(t *testing.T) {
	ctx := context.Background()
	f := newDFX(t, 1, 2)
	f.paid(ua, "alice")
	f.publish(ua)
	link, err := f.d.Link(ctx, ua)
	if err != nil {
		t.Fatal(err)
	}
	if link.Primary != 1 || !slices.Equal(link.Standby, []uint64{2}) ||
		!regexp.MustCompile(`^https://n1\.example\.com/sub/alice[a-z2-7]{6}$`).MatchString(link.URL) {
		t.Fatalf("link = %+v", link)
	}
	f.pollAll()
	before := f.table[1][ua]
	if err := f.d.ResetLink(ctx, ua); err != nil {
		t.Fatal(err)
	}
	f.pollAll()
	after := f.table[1][ua]
	if after.Slug == before.Slug || after.Token == before.Token || slices.Equal(after.TokenSHA256, before.TokenSHA256) {
		t.Fatalf("credentials not rotated: %+v %+v", before, after)
	}
	if got, err := f.d.Link(ctx, ua); err != nil || got.URL != "https://n1.example.com/sub/"+after.Slug {
		t.Fatalf("link after reset = %+v, %v", got, err)
	}
	// 旧 token 节点仍认得，只是停用：按“已吊销”拒绝，不算失败尝试。
	ghost := sha256Hex("retired:" + ua)[:32]
	for _, node := range []uint64{1, 2} {
		got, ok := f.table[node][ghost]
		if !ok || got.State != accountDisabled || !slices.Equal(got.TokenSHA256, before.TokenSHA256) {
			t.Fatalf("node %d retired = %+v", node, got)
		}
	}
	// 停用账户没有可用链接。
	a := f.accts[ua]
	a.Disabled = true
	f.accts[ua] = a
	f.publish(ua)
	if got, err := f.d.Link(ctx, ua); err != nil || got.URL != "" {
		t.Fatalf("disabled link = %+v, %v", got, err)
	}
	if got, err := f.d.Link(ctx, ub); err != nil || got.URL != "" || got.Primary != 0 {
		t.Fatalf("unknown account = %+v, %v", got, err)
	}
}

// 密钥错误按来源限速（窗口内 8 次）；持正确密钥的节点不受影响。
func TestDispatchBadKeyRateLimited(t *testing.T) {
	f := newDFX(t, 1)
	get := func(key string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://mid.example.com/v1/edge/feed", nil)
		req.Header.Set("Authorization", "Bearer "+key)
		req.RemoteAddr = "192.0.2.77:1000" // 本用例独占，限速表是进程级的
		rec := httptest.NewRecorder()
		f.d.ServeHTTP(rec, req)
		return rec
	}
	for i := range feedMaxFails {
		if code := get("wrong").Code; code != http.StatusNotFound {
			t.Fatalf("第 %d 次：%d", i+1, code)
		}
	}
	if rec := get("wrong"); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("超限后：%d %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if code := get(nodeKey(1)).Code; code != http.StatusOK {
		t.Fatalf("正确密钥：%d", code)
	}
}

func TestFailLimiterTableIsBounded(t *testing.T) {
	l := &failLimiter{m: map[string]*feedAttempt{}}
	now := time.Unix(1_800_000_000, 0)
	for i := range feedMaxEntries + 10 {
		l.fail(strconv.Itoa(i), now.Add(time.Duration(i)*time.Millisecond))
	}
	if _, oldest := l.m["0"]; len(l.m) != feedMaxEntries || oldest {
		t.Fatalf("entries=%d oldest kept=%v", len(l.m), oldest)
	}
	if l.fail("later", now.Add(2*feedFailWindow)); len(l.m) != 1 {
		t.Fatalf("过期项未清：%d", len(l.m))
	}
}

// 挂起的长轮询有上限；节点断开后让出名额；Stop 唤醒其余的。
func TestDispatchLongPollLimitAndStop(t *testing.T) {
	f := newDFX(t, 1, 2, 3)
	f.pollAll()
	query := "wait=20&since=" + strconv.FormatInt(f.cursor[3], 10)
	limit := max(4, 2*len(f.nodes))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{}, limit)
	for i := range limit {
		reqCtx := context.Background()
		if i == 0 {
			reqCtx = ctx
		}
		req := httptest.NewRequestWithContext(reqCtx, http.MethodGet, "https://mid.example.com/v1/edge/feed?"+query, nil)
		req.Header.Set("Authorization", "Bearer "+nodeKey(3))
		go func() {
			f.d.ServeHTTP(httptest.NewRecorder(), req)
			done <- struct{}{}
		}()
	}
	waiting := func(n int) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(time.Millisecond) {
			f.d.mu.Lock()
			got := f.d.waiting
			f.d.mu.Unlock()
			if got == n {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("挂起数 %d，期望 %d", got, n)
			}
		}
	}
	waiting(limit)
	if rec := f.get(nodeKey(3), query); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("超出挂起上限：%d", rec.Code)
	}
	cancel()
	waiting(limit - 1)
	f.d.Stop()
	for range limit {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("Stop 后长轮询没有返回")
		}
	}
	waiting(0)
}
