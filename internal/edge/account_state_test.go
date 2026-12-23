// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// C4 账户状态（api/sub-revocation.yaml，ADR-0022）：拉取、验签、防回滚、持久化与执行。

const testFeedKey = "feedkeyfeedkeyfeedkeyfeedkeyfeedkey01"

func tokHash(tok string) string {
	s := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(s[:])
}

func acctEntry(uid string, rev int64, state string, expire int64, limit, elsewhere, window int64, tokens ...string) *accountEntry {
	e := &accountEntry{UID: uid, Rev: rev, State: state, ExpireAt: expire, TokenSHA256: []string{}}
	e.Quota.LimitBytes, e.Quota.UsedElsewhereBytes, e.Quota.WindowStart = limit, elsewhere, window
	for _, t := range tokens {
		e.TokenSHA256 = append(e.TokenSHA256, tokHash(t))
	}
	return e
}

// fakeMid 按契约签名响应；pages 按 since 取（缺省返回空页）。
type fakeMid struct {
	mu       sync.Mutex
	priv     ed25519.PrivateKey
	kid      string
	nodeID   string
	issued   int64
	pages    map[int64]map[string]any // since → 载荷（node_id/kid/issued 自动补）
	mutate   func(env map[string]string)
	requests int
	queries  []string // 每次请求的查询串
}

func (m *fakeMid) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests++
	m.queries = append(m.queries, r.URL.RawQuery)
	if r.Header.Get("Authorization") != "Bearer "+testFeedKey {
		http.NotFound(w, r)
		return
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	p, ok := m.pages[since]
	if !ok {
		p = map[string]any{"since": since, "next": since, "has_more": false, "full": false, "entries": []any{}, "jti_revoked": []any{}}
	}
	cp := map[string]any{"v": 1, "kid": m.kid, "node_id": m.nodeID}
	for k, v := range p {
		cp[k] = v
	}
	if _, ok := cp["issued_at_ms"]; !ok {
		m.issued++
		cp["issued_at_ms"] = m.issued
	}
	raw, _ := json.Marshal(cp)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	env := map[string]string{"kid": m.kid, "payload": payload,
		"sig": base64.RawURLEncoding.EncodeToString(ed25519.Sign(m.priv, []byte(feedSignPrefix+payload)))}
	if m.mutate != nil {
		m.mutate(env)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(env)
}

func (m *fakeMid) set(since int64, p map[string]any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p["since"] = since
	if _, ok := p["jti_revoked"]; !ok {
		p["jti_revoked"] = []any{}
	}
	m.pages[since] = p
}

type feedFixture struct {
	mid    *fakeMid
	srv    *httptest.Server
	table  *AccountTable
	puller *FeedPuller
	path   string
}

func newFeedFixture(t *testing.T) *feedFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mid := &fakeMid{priv: priv, kid: "sub-1", nodeID: feedNodeID(testFeedKey), issued: time.Now().UnixMilli(), pages: map[int64]map[string]any{}}
	srv := httptest.NewTLSServer(mid)
	t.Cleanup(srv.Close)
	path := filepath.Join(t.TempDir(), "account_state.json")
	table, err := NewAccountTable(path)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := parseTokenIssuers(map[string]string{"sub-1": base64.StdEncoding.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewFeedPuller("https://example.com/v1/edge/feed", testFeedKey, keys, table)
	if err != nil {
		t.Fatal(err)
	}
	// 信任测试证书（SAN 含 example.com），并把 example.com 拨到测试服务器；生产用系统根证书严格校验
	tr := srv.Client().Transport.(*http.Transport).Clone()
	addr := srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	p.client = &http.Client{Transport: tr, Timeout: 5 * time.Second}
	p.wait = 0
	return &feedFixture{mid: mid, srv: srv, table: table, puller: p, path: path}
}

func entriesJSON(es ...*accountEntry) []any {
	out := make([]any, len(es))
	for i, e := range es {
		out[i] = e
	}
	return out
}

func TestFeedURLValidation(t *testing.T) {
	for _, bad := range []string{"http://mid.example.com/v1/edge/feed", "https://1.2.3.4/v1/edge/feed", "https://u:p@mid.example.com/x", "https://mid.example.com/x?a=1", "mid.example.com"} {
		if validFeedURL(bad) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if err := validFeedURL("https://mid.example.com/v1/edge/feed"); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFeedPuller("https://mid.example.com/v1/edge/feed", testFeedKey, nil, nil); err == nil {
		t.Fatal("puller without token_issuers accepted (responses could not be verified)")
	}
}

// 增量应用、持久化与重启加载；中台不可达时状态不变。
func TestFeedPullerAppliesPersistsAndSurvivesOutage(t *testing.T) {
	fx := newFeedFixture(t)
	exp := time.Now().Add(time.Hour).Unix()
	fx.mid.set(0, map[string]any{"next": 2, "has_more": false, "full": true, "entries": entriesJSON(
		acctEntry("user_ok_0001", 1, acctActive, exp, -1, 0, 0, "tok_ok"),
		acctEntry("user_off_001", 2, acctDisabled, exp, -1, 0, 0, "tok_off"))})
	if err := fx.puller.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fx.table.Rev() != 2 || fx.table.LastOK() == 0 {
		t.Fatalf("rev %d lastOK %d", fx.table.Rev(), fx.table.LastOK())
	}
	if err := fx.table.Check("user_off_001", ""); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("disabled: %v", err)
	}
	fx.mid.set(2, map[string]any{"next": 3, "has_more": false, "full": false, "entries": entriesJSON(
		acctEntry("user_ok_0001", 3, acctQuotaExceeded, exp, 10, 0, 0, "tok_ok"),
		acctEntry("user_off_001", 1, acctActive, exp, -1, 0, 0, "tok_off"))}) // rev 1 < 已存 2：丢弃
	if err := fx.puller.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := fx.table.Check("user_ok_0001", ""); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("quota: %v", err)
	}
	if err := fx.table.Check("user_off_001", ""); !errors.Is(err, ErrTokenRevoked) {
		t.Fatal("older rev overwrote newer state")
	}
	// 重启：先加载本地表
	reloaded, err := NewAccountTable(fx.path)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Rev() != 3 || !errors.Is(reloaded.Check("user_ok_0001", ""), ErrQuotaExceeded) {
		t.Fatalf("reloaded rev %d", reloaded.Rev())
	}
	if uid, ok := reloaded.UIDForToken("tok_off"); !ok || uid != "user_off_001" {
		t.Fatal("token index not rebuilt on load")
	}
	// 中台不可达：返回错误，沿用最后状态
	fx.srv.Close()
	if err := fx.puller.PollOnce(context.Background()); err == nil {
		t.Fatal("unreachable mid: no error")
	}
	if fx.table.Rev() != 3 || !errors.Is(fx.table.Check("user_ok_0001", ""), ErrQuotaExceeded) {
		t.Fatal("state changed while mid unreachable")
	}
}

// 篡改签名、未知 kid、发给其他节点、答非所问、签发时间回滚：整页拒绝，本地表不变。
func TestFeedPullerRejectsForgedReplayedAndRolledBack(t *testing.T) {
	exp := time.Now().Add(time.Hour).Unix()
	good := func() map[string]any {
		return map[string]any{"next": 9, "has_more": false, "full": true, "entries": entriesJSON(acctEntry("user_evil001", 9, acctActive, exp, -1, 0, 0, "tok_evil"))}
	}
	cases := map[string]func(fx *feedFixture){
		"bad signature": func(fx *feedFixture) {
			fx.mid.mutate = func(env map[string]string) { env["sig"] = base64.RawURLEncoding.EncodeToString(make([]byte, 64)) }
		},
		"payload swapped": func(fx *feedFixture) {
			fx.mid.mutate = func(env map[string]string) { env["payload"] = env["payload"][:len(env["payload"])-2] + "AA" }
		},
		"unknown kid": func(fx *feedFixture) {
			fx.mid.mutate = func(env map[string]string) { env["kid"] = "sub-9" }
		},
		"other node": func(fx *feedFixture) { fx.mid.nodeID = feedNodeID("someone-elses-feed-key-0000000000") },
		"wrong since": func(fx *feedFixture) {
			p := good()
			p["since"] = int64(5)
			fx.mid.mu.Lock()
			fx.mid.pages[0] = p
			fx.mid.mu.Unlock()
		},
		"cross-protocol (signed as C3)": func(fx *feedFixture) {
			fx.mid.mutate = func(env map[string]string) {
				env["sig"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(fx.mid.priv, []byte("aero1."+env["payload"])))
			}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			fx := newFeedFixture(t)
			fx.mid.set(0, good())
			setup(fx)
			if err := fx.puller.PollOnce(context.Background()); err == nil {
				t.Fatal("accepted")
			}
			if _, ok := fx.table.UIDForToken("tok_evil"); ok || fx.table.Rev() != 0 {
				t.Fatal("rejected page changed the table")
			}
		})
	}
	t.Run("rollback", func(t *testing.T) {
		fx := newFeedFixture(t)
		fx.mid.set(0, good())
		if err := fx.puller.PollOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		old := fx.table.IssuedAtMs()
		p := map[string]any{"next": 10, "has_more": false, "full": false, "issued_at_ms": old - 1,
			"entries": entriesJSON(acctEntry("user_evil001", 10, acctDisabled, exp, -1, 0, 0))}
		fx.mid.set(9, p)
		if err := fx.puller.PollOnce(context.Background()); !errors.Is(err, errFeedRollback) {
			t.Fatalf("replayed/older response: %v", err)
		}
		if fx.table.Check("user_evil001", "") != nil || fx.table.Rev() != 9 {
			t.Fatal("rolled-back response applied")
		}
	})
}

// 全量快照分页：最后一页到达前沿用旧表；到达后整体替换（旧表中不在快照里的账户消失）。
func TestFeedFullSnapshotIsStaged(t *testing.T) {
	fx := newFeedFixture(t)
	exp := time.Now().Add(time.Hour).Unix()
	fx.mid.set(0, map[string]any{"next": 1, "full": true, "has_more": false, "entries": entriesJSON(acctEntry("user_gone001", 1, acctDisabled, exp, -1, 0, 0, "tok_gone"))})
	if err := fx.puller.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// 中台回滚/压缩后：since=1 得到新的全量快照，分两页
	fx.mid.set(1, map[string]any{"next": 5, "full": true, "has_more": true, "entries": entriesJSON(acctEntry("user_new0001", 5, acctActive, exp, -1, 0, 0, "tok_new"))})
	fx.mid.set(5, map[string]any{"next": 6, "full": false, "has_more": false, "entries": entriesJSON(acctEntry("user_new0002", 6, acctActive, exp, -1, 0, 0, "tok_new2"))})
	// 只取第一页：暂存中，旧表不变
	p, err := fx.puller.fetch(context.Background(), fx.table.Rev(), 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.table.Apply(p); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(fx.table.Check("user_gone001", ""), ErrTokenRevoked) {
		t.Fatal("old table replaced before the snapshot completed")
	}
	if _, ok := fx.table.UIDForToken("tok_new"); ok {
		t.Fatal("staged entry visible before the snapshot completed")
	}
	if !fx.table.Staging() {
		t.Fatal("not staging after the first full page")
	}
	if err := fx.puller.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.mid.mu.Lock()
	cont := fx.mid.queries[len(fx.mid.queries)-1]
	fx.mid.mu.Unlock()
	if !strings.Contains(cont, "snapshot=1") || !strings.Contains(cont, "wait=0") {
		t.Fatalf("snapshot continuation must carry snapshot=1 and no long-poll: %q", cont)
	}
	if _, ok := fx.table.UIDForToken("tok_gone"); ok || fx.table.Check("user_gone001", "") != nil {
		t.Fatal("entry absent from snapshot still present")
	}
	for _, tok := range []string{"tok_new", "tok_new2"} {
		if _, ok := fx.table.UIDForToken(tok); !ok {
			t.Fatalf("%s missing after snapshot", tok)
		}
	}
	if fx.table.Rev() != 6 {
		t.Fatalf("rev %d", fx.table.Rev())
	}
}

// ---- 执行 ----

func newAcctServer(t *testing.T) (*QUICServer, *AccountTable) {
	t.Helper()
	table, err := NewAccountTable(filepath.Join(t.TempDir(), "acct.json"))
	if err != nil {
		t.Fatal(err)
	}
	qs := NewQUICServer(NewValidator(), nil, nil, nil, nil)
	t.Cleanup(qs.Close)
	qs.SetAccountTable(table)
	return qs, table
}

func authOpaque(qs *QUICServer, token, ip string, conn *quic.Conn) (bool, *httptest.ResponseRecorder) {
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.RemoteAddr = ip + ":4000"
	req.Header.Set("Authorization", "Bearer "+token)
	if conn != nil {
		req = req.WithContext(context.WithValue(req.Context(), quicConnKey{}, conn))
	}
	rec := httptest.NewRecorder()
	_, ok := qs.authRequest(rec, req)
	return ok, rec
}

func applyEntries(t *testing.T, table *AccountTable, es ...*accountEntry) {
	t.Helper()
	if err := table.Apply(&feedPage{IssuedAtMs: time.Now().UnixMilli(), Next: es[len(es)-1].Rev, Entries: es}); err != nil {
		t.Fatal(err)
	}
}

// 账户状态拒绝：错误码正确，30 次也不计入封禁；之后同一 IP 的正常 token 仍可连接。
// 未知 token 仍计入封禁（BASELINE #9）。哈希命中的不透明 token 不经 /admin/subs 也可连接。
func TestAccountStateRejectionsAreNotJailed(t *testing.T) {
	qs, table := newAcctServer(t)
	exp := time.Now().Add(time.Hour).Unix()
	applyEntries(t, table,
		acctEntry("user_ok_0001", 1, acctActive, exp, -1, 0, 0, "tok_paid_new"),
		acctEntry("user_off_001", 2, acctDisabled, exp, -1, 0, 0, "tok_off"),
		acctEntry("user_full001", 3, acctQuotaExceeded, exp, 10, 0, 0, "tok_full"),
		acctEntry("user_old0001", 4, acctActive, time.Now().Add(-time.Second).Unix(), -1, 0, 0, "tok_old"),
	)
	qs.validator.AddToken("tok_off", "pushed", time.Hour) // 本地表有效也不能绕过停用

	if ok, rec := authOpaque(qs, "tok_paid_new", "203.0.113.50", nil); !ok {
		t.Fatalf("hash-known opaque token rejected: %d", rec.Code)
	}
	for tok, want := range map[string]struct {
		code int
		err  string
	}{
		"tok_off":  {401, "EDGE_AUTH_TOKEN_REVOKED"},
		"tok_full": {403, "EDGE_QUOTA_EXCEEDED"},
		"tok_old":  {401, "EDGE_AUTH_TOKEN_EXPIRED"},
	} {
		for i := 0; i < 30; i++ {
			ok, rec := authOpaque(qs, tok, "203.0.113.51", nil)
			if ok || rec.Code != want.code || !strings.Contains(rec.Header().Get("Proxy-Status"), want.err) {
				t.Fatalf("%s: ok=%v code=%d status=%q", tok, ok, rec.Code, rec.Header().Get("Proxy-Status"))
			}
		}
	}
	if ok, rec := authOpaque(qs, "tok_paid_new", "203.0.113.51", nil); !ok {
		t.Fatalf("known-token rejections jailed the IP: %d", rec.Code)
	}
	// 未知 token：照旧计入封禁
	for i := 0; i < 5; i++ {
		authOpaque(qs, "tok_bruteforce", "203.0.113.52", nil)
	}
	if _, rec := authOpaque(qs, "tok_paid_new", "203.0.113.52", nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("unknown tokens no longer jailed: %d", rec.Code)
	}
}

// 不透明 token 自身过期：返回 EXPIRED 且不计封禁（改前：Validate=false → rejectAuth 计封禁，5 次后 429）。
func TestOpaqueExpiredTokenIsNotJailed(t *testing.T) {
	v := NewValidator()
	v.AddToken("tok_expired", "user", -time.Second)
	v.AddToken("tok_live", "user", time.Hour)
	qs := NewQUICServer(v, nil, nil, nil, nil)
	defer qs.Close()
	for i := 0; i < 20; i++ {
		ok, rec := authOpaque(qs, "tok_expired", "203.0.113.60", nil)
		if ok || rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("Proxy-Status"), "EDGE_AUTH_TOKEN_EXPIRED") {
			t.Fatalf("attempt %d: ok=%v code=%d status=%q", i, ok, rec.Code, rec.Header().Get("Proxy-Status"))
		}
	}
	if ok, rec := authOpaque(qs, "tok_live", "203.0.113.60", nil); !ok {
		t.Fatalf("renewed token from the same IP rejected (jailed?): %d", rec.Code)
	}
}

// 签名 token：账户停用或 jti 吊销 → REVOKED；账户到期 → EXPIRED。
func TestSignedTokenAccountState(t *testing.T) {
	f := newSignedAuthFixture(t)
	table, err := NewAccountTable(filepath.Join(t.TempDir(), "a.json"))
	if err != nil {
		t.Fatal(err)
	}
	f.qs.SetAccountTable(table)
	tok := f.token(t, "user_sig0001", 3, time.Hour)
	if ok, _ := f.auth(tok, nil, "203.0.113.70"); !ok {
		t.Fatal("signed token rejected without account entry")
	}
	applyEntries(t, table, acctEntry("user_sig0001", 1, acctDisabled, 0, -1, 0, 0))
	if ok, rec := f.auth(tok, nil, "203.0.113.70"); ok || !strings.Contains(rec.Header().Get("Proxy-Status"), "EDGE_AUTH_TOKEN_REVOKED") {
		t.Fatalf("disabled account: ok=%v %q", ok, rec.Header().Get("Proxy-Status"))
	}
	applyEntries(t, table, acctEntry("user_sig0001", 2, acctActive, time.Now().Add(-time.Minute).Unix(), -1, 0, 0))
	if ok, rec := f.auth(tok, nil, "203.0.113.70"); ok || !strings.Contains(rec.Header().Get("Proxy-Status"), "EDGE_AUTH_TOKEN_EXPIRED") {
		t.Fatalf("expired account: ok=%v %q", ok, rec.Header().Get("Proxy-Status"))
	}
	applyEntries(t, table, acctEntry("user_sig0001", 3, acctActive, 0, -1, 0, 0))
	if err := table.Apply(&feedPage{IssuedAtMs: time.Now().UnixMilli(), Next: 3, JTIRevoked: []struct {
		JTI string `json:"jti"`
		Exp int64  `json:"exp"`
	}{{JTI: "jti_user_sig0001_0123456789", Exp: time.Now().Add(time.Hour).Unix()}}}); err != nil {
		t.Fatal(err)
	}
	if ok, rec := f.auth(tok, nil, "203.0.113.70"); ok || !strings.Contains(rec.Header().Get("Proxy-Status"), "EDGE_AUTH_TOKEN_REVOKED") {
		t.Fatalf("revoked jti: ok=%v %q", ok, rec.Header().Get("Proxy-Status"))
	}
}

// fakeLocal 是可控的本地周期计数：window 变化时计数清零（与 UsageMeter.SyncPeriods 一致）。
type fakeLocal struct {
	mu     sync.Mutex
	window map[string]int64
	used   map[string]int64
	err    error
}

func (f *fakeLocal) SyncPeriods(want map[string]int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	for uid, w := range want {
		if old, ok := f.window[uid]; !ok || old != w {
			f.window[uid], f.used[uid] = w, 0
		}
	}
	return nil
}

func (f *fakeLocal) PeriodUsage() (map[string]int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	out := make(map[string]int64, len(f.window))
	for uid := range f.window {
		out[uid] = f.used[uid]
	}
	return out, nil
}

func (f *fakeLocal) set(uid string, n int64) {
	f.mu.Lock()
	f.used[uid] = n
	f.mu.Unlock()
}

// 单节点硬限：本周期本地累计 + used_elsewhere ≥ limit 即在一个 tick 内断开；新周期（续费）计数清零后恢复。
func TestHardLimitDisconnectsWithinTickAndRenewRestores(t *testing.T) {
	qs, table := newAcctServer(t)
	liveConns(t, map[*quic.Conn]bool{})
	exp := time.Now().Add(time.Hour).Unix()
	w1 := time.Now().Add(-2 * time.Hour).Unix()
	applyEntries(t, table, acctEntry("user_hard001", 1, acctActive, exp, 1000, 300, w1, "tok_hard"))
	local := &fakeLocal{window: map[string]int64{}, used: map[string]int64{}}
	if err := table.RefreshQuota(local); err != nil {
		t.Fatal(err)
	}
	local.set("user_hard001", 600)
	if err := table.RefreshQuota(local); err != nil {
		t.Fatal(err)
	}
	conn := new(quic.Conn)
	if ok, rec := authOpaque(qs, "tok_hard", "203.0.113.80", conn); !ok {
		t.Fatalf("under limit rejected: %d", rec.Code)
	}
	var closed []*quic.Conn
	local.set("user_hard001", 700) // 700+300 = 1000 ≥ 1000
	if err := table.RefreshQuota(local); err != nil {
		t.Fatal(err)
	}
	for c := range qs.connTracker.conns {
		if !qs.tokenStillValid(qs.connTracker.conns[c].token) {
			closed = append(closed, c)
		}
	}
	if len(closed) != 1 || closed[0] != conn {
		t.Fatalf("over-limit connection not selected for close: %v", closed)
	}
	if ok, rec := authOpaque(qs, "tok_hard", "203.0.113.80", nil); ok || rec.Code != http.StatusForbidden {
		t.Fatalf("new connection over limit: ok=%v code=%d", ok, rec.Code)
	}
	// 读计量失败：沿用上次标记，不放宽
	local.mu.Lock()
	local.err = errors.New("disk")
	local.mu.Unlock()
	_ = table.RefreshQuota(local)
	if !errors.Is(table.Check("user_hard001", ""), ErrQuotaExceeded) {
		t.Fatal("metering error relaxed the hard limit")
	}
	// 续费：新 window，本地计数清零
	local.mu.Lock()
	local.err = nil
	local.mu.Unlock()
	applyEntries(t, table, acctEntry("user_hard001", 2, acctActive, exp+3600, 1000, 0, time.Now().Unix(), "tok_hard"))
	if ok, rec := authOpaque(qs, "tok_hard", "203.0.113.80", nil); !ok { // 新周期到达即撤销标记，不等 tick
		t.Fatalf("after renewal still rejected before tick: %d", rec.Code)
	}
	if err := table.RefreshQuota(local); err != nil {
		t.Fatal(err)
	}
	if ok, rec := authOpaque(qs, "tok_hard", "203.0.113.80", nil); !ok {
		t.Fatalf("after renewal still rejected: %d", rec.Code)
	}
}

// 周期长于 90 天保留期：硬限以 period_usage 累计为准，清理旧小时记录不减少周期用量（修复少算）。
func TestPeriodCounterSurvivesRetention(t *testing.T) {
	meter, err := OpenUsageMeter(filepath.Join(t.TempDir(), "usage.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meter.Close() })
	base := time.Now().UTC().Truncate(time.Hour)
	now := base.Add(-200 * 24 * time.Hour)
	meter.now = func() time.Time { return now }
	window := now.Add(-30 * time.Minute).Unix() // 周期始于 200 天前
	table, err := NewAccountTable(filepath.Join(t.TempDir(), "acct.json"))
	if err != nil {
		t.Fatal(err)
	}
	applyEntries(t, table, acctEntry("user_long001", 1, acctActive, base.Add(200*24*time.Hour).Unix(), 1000, 0, window, "tok_long"))
	if err := table.RefreshQuota(meter); err != nil {
		t.Fatal(err)
	}
	cell := meter.CellFor("user_long001", "sub")
	for _, d := range []time.Duration{0, 50 * 24 * time.Hour, 150 * 24 * time.Hour} { // 前两笔在 90 天保留期之外
		now = base.Add(-200*24*time.Hour + d)
		cell.Add(200, 100)
		if err := meter.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	now = base
	if err := meter.store.prune(now.Add(-usageRetention).Unix()); err != nil {
		t.Fatal(err)
	}
	var kept int64
	if err := meter.store.db.QueryRow(`SELECT COALESCE(SUM(bytes_up+bytes_down),0) FROM usage WHERE uid='user_long001'`).Scan(&kept); err != nil || kept != 300 {
		t.Fatalf("retention did not prune old hours: kept=%d err=%v", kept, err)
	}
	if used, ok, err := meter.PeriodUsed("user_long001"); err != nil || !ok || used != 900 {
		t.Fatalf("period used %d ok=%v err=%v, want 900", used, ok, err)
	}
	cell.Add(100, 0) // 900+100 = 1000 ≥ 1000（只看保留期内记录只有 400，不会触发）
	if err := table.RefreshQuota(meter); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(table.Check("user_long001", ""), ErrQuotaExceeded) {
		t.Fatal("hard limit undercounted a period longer than retention")
	}
	// 当前小时内续费：新周期只计此后的流量（未落盘的 100 不算），计数清零
	applyEntries(t, table, acctEntry("user_long001", 2, acctActive, base.Add(400*24*time.Hour).Unix(), 1000, 0, now.Add(time.Minute).Unix(), "tok_long"))
	if err := table.RefreshQuota(meter); err != nil {
		t.Fatal(err)
	}
	if used, _, _ := meter.PeriodUsed("user_long001"); used != 0 {
		t.Fatalf("renewal did not restart period counter: %d", used)
	}
	if err := table.Check("user_long001", ""); err != nil {
		t.Fatalf("after renewal: %v", err)
	}
	if err := meter.Flush(); err != nil {
		t.Fatal(err)
	}
	cell.Add(5, 5)
	if used, _, _ := meter.PeriodUsed("user_long001"); used != 10 {
		t.Fatalf("new period used %d, want 10", used)
	}
	// 账户不再出现：计数删除
	if err := meter.SyncPeriods(map[string]int64{}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := meter.PeriodUsed("user_long001"); ok {
		t.Fatal("stale period counter kept")
	}
}

// 回归（端到端发现）：节点首次看到周期前已产生的流量必须计入（曾以 −未落盘计数 初始化，首个 tick 前的流量全部漏算，
// 实测越限 5.9 秒、多下行 6 MB 才断开）；同一小时内周期变化（续费）才只计此后的流量。
func TestPeriodCounterCountsTrafficBeforeFirstSync(t *testing.T) {
	meter, err := OpenUsageMeter(filepath.Join(t.TempDir(), "usage.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meter.Close() })
	now := time.Now().UTC().Truncate(time.Hour).Add(30 * time.Minute)
	meter.now = func() time.Time { return now }
	cell := meter.CellFor("user_first01", "sub")
	cell.Add(300, 0)
	if err := meter.Flush(); err != nil {
		t.Fatal(err)
	}
	cell.Add(500, 0) // 未落盘
	w1 := now.Add(-10 * time.Minute).Unix()
	if err := meter.SyncPeriods(map[string]int64{"user_first01": w1}); err != nil {
		t.Fatal(err)
	}
	if used, ok, err := meter.PeriodUsed("user_first01"); err != nil || !ok || used != 800 {
		t.Fatalf("first sync used %d ok=%v err=%v, want 800", used, ok, err)
	}
	if err := meter.SyncPeriods(map[string]int64{"user_first01": now.Unix()}); err != nil { // 同一小时内续费
		t.Fatal(err)
	}
	if used, _, _ := meter.PeriodUsed("user_first01"); used != 0 {
		t.Fatalf("in-hour renewal used %d, want 0", used)
	}
}

// v1 usage.db 升级到 v2：已有记录保留，补建 period_usage。
func TestUsageStoreMigratesV1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.db")
	m, err := OpenUsageMeter(path)
	if err != nil {
		t.Fatal(err)
	}
	m.CellFor("user_mig0001", "sub").Add(7, 0)
	if err := m.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.store.db.Exec(`DROP TABLE period_usage; PRAGMA user_version = 1;`); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err = OpenUsageMeter(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := m.SyncPeriods(map[string]int64{"user_mig0001": time.Now().Add(-2 * time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := m.PeriodUsed("user_mig0001"); err != nil || !ok || n != 7 {
		t.Fatalf("migrated period used %d %v %v", n, ok, err)
	}
}

// 执行器真实运行：标记超额后在一个 tick 内关闭已绑定连接。
func TestEnforcerClosesOverQuotaConnection(t *testing.T) {
	qs, table := newAcctServer(t)
	liveConns(t, map[*quic.Conn]bool{})
	meter, err := OpenUsageMeter(filepath.Join(t.TempDir(), "usage.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meter.Close() })
	qs.SetUsageMeter(meter)
	exp := time.Now().Add(time.Hour).Unix()
	applyEntries(t, table, acctEntry("user_tick001", 1, acctActive, exp, 1000, 0, time.Now().Add(-3*time.Hour).Unix(), "tok_tick"))
	conn := new(quic.Conn)
	if ok, _ := authOpaque(qs, "tok_tick", "203.0.113.90", conn); !ok {
		t.Fatal("rejected")
	}
	var mu sync.Mutex
	closedAt := time.Time{}
	prev := closeUnauthorizedConn
	closeUnauthorizedConn = func(c *quic.Conn) {
		mu.Lock()
		closedAt = time.Now()
		mu.Unlock()
	}
	t.Cleanup(func() { closeUnauthorizedConn = prev })
	qs.tokenEnforceInterval = 50 * time.Millisecond
	qs.startTokenEnforcer()
	cell := qs.usageCell("tok_tick") // 不透明 token 经哈希计量
	if cell == nil || cell.uid != "user_tick001" {
		t.Fatalf("opaque token not metered: %+v", cell)
	}
	start := time.Now()
	cell.Add(600, 400)
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		done := !closedAt.IsZero()
		mu.Unlock()
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("over-quota connection not closed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if el := closedAt.Sub(start); el > 500*time.Millisecond {
		t.Fatalf("closed after %v (> a few ticks)", el)
	}
}

// 中台停用账户：拉取到的那一刻即断开已绑定连接，不等执行器 tick（生产接线 onApplied = EnforceNow）。
func TestFeedAppliedDisableClosesConnectionImmediately(t *testing.T) {
	fx := newFeedFixture(t)
	qs := NewQUICServer(NewValidator(), nil, nil, nil, nil)
	t.Cleanup(qs.Close)
	qs.SetAccountTable(fx.table)
	fx.puller.onApplied = qs.EnforceNow
	liveConns(t, map[*quic.Conn]bool{})
	exp := time.Now().Add(time.Hour).Unix()
	fx.mid.set(0, map[string]any{"next": 1, "full": true, "has_more": false, "entries": entriesJSON(acctEntry("user_feed001", 1, acctActive, exp, -1, 0, 0, "tok_feed"))})
	if err := fx.puller.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	conn := new(quic.Conn)
	if ok, _ := authOpaque(qs, "tok_feed", "203.0.113.91", conn); !ok {
		t.Fatal("rejected")
	}
	var closed []*quic.Conn
	prev := closeUnauthorizedConn
	closeUnauthorizedConn = func(c *quic.Conn) { closed = append(closed, c) }
	t.Cleanup(func() { closeUnauthorizedConn = prev })
	// 执行器未启动（无 tick）：只有 onApplied 能触发断开
	fx.mid.set(1, map[string]any{"next": 2, "full": false, "has_more": false, "entries": entriesJSON(acctEntry("user_feed001", 2, acctDisabled, exp, -1, 0, 0, "tok_feed"))})
	if err := fx.puller.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(closed) != 1 || closed[0] != conn {
		t.Fatalf("disabled account connection not closed on apply: %d closed", len(closed))
	}
}

// 计量与 usage_api 解耦：不透明 token 流量写入 usage.db，uid 为账户 uid、iss=sub。
func TestOpaqueTokenUsageRecordedUnderAccountUID(t *testing.T) {
	qs, table := newAcctServer(t)
	meter, err := OpenUsageMeter(filepath.Join(t.TempDir(), "usage.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meter.Close() })
	qs.SetUsageMeter(meter)
	applyEntries(t, table, acctEntry("user_meter01", 1, acctActive, 0, -1, 0, 0, "tok_meter"))
	if qs.usageCell("tok_unknown") != nil {
		t.Fatal("unknown opaque token metered")
	}
	qs.usageCell("tok_meter").Add(123, 456)
	if err := meter.Flush(); err != nil {
		t.Fatal(err)
	}
	recs, _, err := meter.Page("", 10)
	if err != nil || len(recs) != 1 || recs[0].UID != "user_meter01" || recs[0].Iss != "sub" || recs[0].BytesUp+recs[0].BytesDown != 579 {
		t.Fatalf("records %+v err %v", recs, err)
	}
	if err := meter.SyncPeriods(map[string]int64{"user_meter01": time.Now().Add(-2 * time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := meter.PeriodUsed("user_meter01"); err != nil || !ok || n != 579 {
		t.Fatalf("PeriodUsed %d %v %v", n, ok, err)
	}
}

// C4 跨组件黄金向量（api/testdata/c4-golden.json，由 sub 的编码生成）：edge 必须验签通过并解析出相同条目。
func TestC4GoldenVectorVerifies(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "api", "testdata", "c4-golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Kid       string `json:"kid"`
		PublicKey string `json:"public_key"`
		FeedKey   string `json:"feed_key"`
		Envelope  string `json:"envelope"`
	}
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	keys, err := parseTokenIssuers(map[string]string{g.Kid: g.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewFeedPuller("https://mid.example.com/v1/edge/feed", g.FeedKey, keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	page, err := p.verify([]byte(g.Envelope), 3)
	if err != nil {
		t.Fatal(err)
	}
	if page.Next != 7 || page.IssuedAtMs != 1800000000123 || len(page.Entries) != 1 || len(page.JTIRevoked) != 1 {
		t.Fatalf("page %+v", page)
	}
	e := page.Entries[0]
	if !e.valid() || e.UID != "u_a1b2c3-42" || e.State != acctQuotaExceeded || e.Quota.LimitBytes != 107374182400 || e.Quota.UsedElsewhereBytes != 1234 || e.TokenSHA256[0] != tokHash("aero_golden_token") {
		t.Fatalf("entry %+v", e)
	}
	if _, err := p.verify([]byte(g.Envelope), 4); err == nil {
		t.Fatal("response to another cursor accepted")
	}
}

// localQuotaHarness 用真实的 AccountTable + UsageMeter + QUICServer 计量路径承载本地用户配额（替代已删除的 RecordTraffic 假累加）。
type localQuotaHarness struct {
	srv   *Server
	meter *UsageMeter
	store *SubStore
}

func newLocalQuotaHarness(t *testing.T, store *SubStore) *localQuotaHarness {
	t.Helper()
	table, err := NewAccountTable("")
	if err != nil {
		t.Fatal(err)
	}
	meter, err := OpenUsageMeter(filepath.Join(t.TempDir(), "usage.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meter.Close() })
	qs := NewQUICServer(NewValidator(), nil, nil, nil, nil)
	t.Cleanup(qs.Close)
	qs.SetAccountTable(table)
	qs.SetUsageMeter(meter)
	srv := &Server{accounts: table, quicServer: qs, subStore: store, usageMeter: meter}
	store.SetOnUsersChange(srv.onLocalUsersChange)
	srv.onLocalUsersChange()
	return &localQuotaHarness{srv: srv, meter: meter, store: store}
}

// use 经数据面计量路径（token 哈希 → 本地 uid）记 n 字节，并跑一次执行器的硬限重算。
func (h *localQuotaHarness) use(t *testing.T, slug string, n int64) {
	t.Helper()
	u, ok := h.store.GetUserSub(slug)
	if !ok {
		t.Fatalf("no user %s", slug)
	}
	if err := h.srv.accounts.RefreshQuota(h.meter); err != nil { // 先建周期计数
		t.Fatal(err)
	}
	cell := h.srv.quicServer.usageCell(u.Token)
	if cell == nil || cell.iss != "edge" {
		t.Fatalf("local user token not metered: %+v", cell)
	}
	cell.Add(n, 0)
	if err := h.srv.accounts.RefreshQuota(h.meter); err != nil {
		t.Fatal(err)
	}
}

// 本地用户（控制台）配额：真实计量达到上限后新连接 403、已有连接被执行器选中断开；删除上限后恢复。
func TestLocalUserQuotaEnforcedFromMeter(t *testing.T) {
	store, err := newSubStoreT(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := newLocalQuotaHarness(t, store)
	qs := h.srv.quicServer
	liveConns(t, map[*quic.Conn]bool{})
	qs.validator.AddToken("tok_local1", "user:loc123456", time.Hour)
	if err := store.UpsertUserSub(UserSub{Username: "loc", Slug: "loc123456", Token: "tok_local1", TrafficLimitBytes: 1000, CreatedAt: time.Now().Add(-time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	conn := new(quic.Conn)
	if ok, rec := authOpaque(qs, "tok_local1", "203.0.113.91", conn); !ok {
		t.Fatalf("local user rejected: %d", rec.Code)
	}
	h.use(t, "loc123456", 999)
	if used, metered, over := h.srv.localQuota(mustUser(t, store, "loc123456")); !metered || used != 999 || over {
		t.Fatalf("under limit: used=%d metered=%v over=%v", used, metered, over)
	}
	h.use(t, "loc123456", 1)
	if _, _, over := h.srv.localQuota(mustUser(t, store, "loc123456")); !over {
		t.Fatal("local quota not exceeded at limit")
	}
	if qs.tokenStillValid("tok_local1") {
		t.Fatal("over-quota local user connection would not be closed")
	}
	if ok, rec := authOpaque(qs, "tok_local1", "203.0.113.91", nil); ok || rec.Code != http.StatusForbidden {
		t.Fatalf("over-quota local user: ok=%v code=%d", ok, rec.Code)
	}
	if qs.authJail != nil && qs.authJail.IsBanned("203.0.113.91") {
		t.Fatal("known over-quota local token counted toward jail")
	}
	// 管理员取消上限：恢复
	if err := store.UpsertUserSub(UserSub{Username: "loc", Slug: "loc123456", Token: "tok_local1", CreatedAt: time.Now().Add(-time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	if err := h.srv.accounts.RefreshQuota(h.meter); err != nil {
		t.Fatal(err)
	}
	if !qs.tokenStillValid("tok_local1") {
		t.Fatal("unlimited local user still blocked")
	}
	// 删除用户：本地条目移除（token 是否有效由 tokens.json 决定）
	if err := store.DeleteUserSub("loc123456"); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.srv.accounts.LocalProfileForToken("tok_local1"); ok {
		t.Fatal("deleted local user still mapped")
	}
}

// 落盘降频：空返回（只推进签发时间）不重写状态文件，超过 accountPersistEvery 才写；条目变化立即写。
func TestAccountStatePersistThrottledWhenUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "acct.json")
	table, err := NewAccountTable(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	table.now = func() time.Time { return now }
	exp := now.Add(time.Hour).Unix()
	issued := now.UnixMilli()
	apply := func(p *feedPage) {
		t.Helper()
		issued++
		p.IssuedAtMs = issued
		if err := table.Apply(p); err != nil {
			t.Fatal(err)
		}
	}
	onDisk := func() int64 {
		t.Helper()
		reloaded, err := NewAccountTable(path)
		if err != nil {
			t.Fatal(err)
		}
		return reloaded.IssuedAtMs()
	}
	apply(&feedPage{Next: 1, Entries: []*accountEntry{acctEntry("user_pers001", 1, acctActive, exp, -1, 0, 0, "tok_p")}})
	first := onDisk()
	if first != issued {
		t.Fatalf("entry change not persisted: %d want %d", first, issued)
	}
	apply(&feedPage{Next: 1}) // 长轮询空返回
	if got := onDisk(); got != first {
		t.Fatalf("unchanged page rewrote the state file (issued %d → %d)", first, got)
	}
	now = now.Add(accountPersistEvery)
	apply(&feedPage{Next: 1})
	if got := onDisk(); got != issued {
		t.Fatalf("watermark not persisted after %v: %d want %d", accountPersistEvery, got, issued)
	}
	apply(&feedPage{Next: 2, Entries: []*accountEntry{acctEntry("user_pers001", 2, acctDisabled, exp, -1, 0, 0, "tok_p")}})
	if got := onDisk(); got != issued {
		t.Fatal("entry change within the throttle window not persisted")
	}
}

// 读取周期累计与落盘并发：读数只增不减（读库与读未落盘计数之间不得被 Flush 插入而少算）。
func TestPeriodUsageConsistentWithConcurrentFlush(t *testing.T) {
	meter, err := OpenUsageMeter(filepath.Join(t.TempDir(), "usage.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meter.Close() })
	const uid = "user_race001"
	if err := meter.SyncPeriods(map[string]int64{uid: time.Now().Add(-2 * time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	cell := meter.CellFor(uid, "sub")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			cell.Add(1, 0)
			if err := meter.Flush(); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	defer func() { close(stop); wg.Wait() }()
	var last int64
	for i := 0; i < 400; i++ {
		all, err := meter.PeriodUsage()
		if err != nil {
			t.Fatal(err)
		}
		n, _, err := meter.PeriodUsed(uid)
		if err != nil {
			t.Fatal(err)
		}
		if all[uid] < last || n < all[uid] {
			t.Fatalf("period usage went backwards: last %d batch %d single %d", last, all[uid], n)
		}
		last = n
	}
}

// mustUser 取出库里已存的用户（带库里不可变的 uid；直接构造的 UserSub 没有 uid，会按 slug 派生出另一个值）。
func mustUser(t *testing.T, s *SubStore, slug string) UserSub {
	t.Helper()
	u, ok := s.GetUserSub(slug)
	if !ok {
		t.Fatalf("user %s not found", slug)
	}
	return u
}
