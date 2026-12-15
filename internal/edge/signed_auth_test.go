// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// C3 签名 token 接入鉴权（api/token.md §3、§7）。

type signedAuthFixture struct {
	qs   *QUICServer
	priv ed25519.PrivateKey
	now  time.Time
}

// liveConns 让测试用的零值 quic.Conn 视为存活，dead 中的除外。
func liveConns(t *testing.T, dead map[*quic.Conn]bool) {
	t.Helper()
	prev := connAlive
	connAlive = func(c *quic.Conn) bool { return !dead[c] }
	t.Cleanup(func() { connAlive = prev })
}

func newSignedAuthFixture(t *testing.T) *signedAuthFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := parseTokenIssuers(map[string]string{"sub-1": base64.StdEncoding.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	qs := NewQUICServer(NewValidator(), nil, nil, nil, nil)
	t.Cleanup(qs.Close)
	f := &signedAuthFixture{qs: qs, priv: priv, now: time.Now()}
	v := NewTokenVerifier(keys)
	v.now = func() time.Time { return f.now }
	qs.SetTokenVerifier(v)
	return f
}

func (f *signedAuthFixture) token(t *testing.T, uid string, maxDevices int, ttl time.Duration) string {
	t.Helper()
	iat := f.now.Add(-time.Minute).Unix()
	tok, err := SignToken(f.priv, TokenClaims{
		V: 1, Iss: "sub", Kid: "sub-1", UID: uid, JTI: "jti_" + uid + "_0123456789", Tier: "pro",
		Classes: []string{"default"}, MaxDevices: maxDevices, Iat: iat, Exp: iat + int64(ttl/time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// auth 以给定连接（可为 nil）与来源 IP 发起一次鉴权，返回结果与状态码。
func (f *signedAuthFixture) auth(token string, conn *quic.Conn, ip string) (bool, *httptest.ResponseRecorder) {
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.RemoteAddr = ip + ":4000"
	req.Header.Set("Authorization", "Bearer "+token)
	if conn != nil {
		req = req.WithContext(context.WithValue(req.Context(), quicConnKey{}, conn))
	}
	rec := httptest.NewRecorder()
	_, ok := f.qs.authRequest(rec, req)
	return ok, rec
}

func TestSignedTokenAcceptedOnlyWhenEnabled(t *testing.T) {
	f := newSignedAuthFixture(t)
	tok := f.token(t, "user_alice01", 3, 24*time.Hour)
	if ok, rec := f.auth(tok, nil, "203.0.113.10"); !ok {
		t.Fatalf("valid signed token rejected: %d %s", rec.Code, rec.Header().Get("Proxy-Status"))
	}
	f.qs.SetTokenVerifier(nil) // auth_signed_token 关闭
	if ok, _ := f.auth(tok, nil, "203.0.113.11"); ok {
		t.Fatal("signed token accepted while auth_signed_token is off")
	}
	// 被篡改（换签发密钥）
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	f2 := newSignedAuthFixture(t)
	f2.priv = other
	if ok, _ := f2.auth(f2.token(t, "user_mallory", 3, time.Hour), nil, "203.0.113.12"); ok {
		t.Fatal("token signed with an unknown key accepted")
	}
}

// 过期是正常情况：401 EXPIRED，且不计入防爆破封禁。
func TestSignedTokenExpiredIsNotJailed(t *testing.T) {
	f := newSignedAuthFixture(t)
	expired := f.token(t, "user_bob0001", 3, time.Hour)
	f.now = f.now.Add(2 * time.Hour)
	for i := 0; i < 30; i++ {
		ok, rec := f.auth(expired, nil, "203.0.113.20")
		if ok || rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("Proxy-Status"), "EDGE_AUTH_TOKEN_EXPIRED") {
			t.Fatalf("expired token: ok=%v code=%d status=%q", ok, rec.Code, rec.Header().Get("Proxy-Status"))
		}
	}
	if ok, rec := f.auth(f.token(t, "user_bob0001", 3, time.Hour), nil, "203.0.113.20"); !ok {
		t.Fatalf("refreshed token from the same IP rejected after expiries (jailed?): %d", rec.Code)
	}
}

// 本节点设备数（C3 §3 第 7 步，2026-11-11 修订）：达到 max_devices 时接受新连接、断开该 uid 最早的连接；
// 已关闭的连接不占名额；同一连接上的后续请求不受影响；同一连接换 token 拒绝；其他用户互不影响。
func TestSignedTokenDeviceLimitEvictsOldest(t *testing.T) {
	f := newSignedAuthFixture(t)
	dead := map[*quic.Conn]bool{}
	liveConns(t, dead)
	var evicted []*quic.Conn
	prevClose := closeEvictedConn
	closeEvictedConn = func(c *quic.Conn) { evicted = append(evicted, c) }
	t.Cleanup(func() { closeEvictedConn = prevClose })

	tok := f.token(t, "user_carol01", 2, time.Hour)
	c1, c2, c3 := new(quic.Conn), new(quic.Conn), new(quic.Conn)
	for i, c := range []*quic.Conn{c1, c2, c3} {
		if ok, rec := f.auth(tok, c, "203.0.113.30"); !ok {
			t.Fatalf("connection %d rejected: %d", i+1, rec.Code)
		}
	}
	if len(evicted) != 1 || evicted[0] != c1 {
		t.Fatalf("evicted = %v, want only the oldest connection c1", evicted)
	}
	if _, tracked := f.qs.connTracker.conns[c1]; tracked {
		t.Fatal("evicted connection still tracked")
	}
	if ok, _ := f.auth(tok, c2, "203.0.113.30"); !ok {
		t.Fatal("follow-up request on a bound connection rejected")
	}
	if len(evicted) != 1 {
		t.Fatal("a follow-up request on an existing connection evicted another one")
	}
	if ok, _ := f.auth(f.token(t, "user_dave001", 2, time.Hour), c2, "203.0.113.30"); ok {
		t.Fatal("a different token accepted on a connection bound to another token")
	}
	if ok, _ := f.auth(f.token(t, "user_erin001", 1, time.Hour), new(quic.Conn), "203.0.113.31"); !ok || len(evicted) != 1 {
		t.Fatal("another user's connection affected carol's devices")
	}
	// 已关闭的连接不占名额：c2 关闭后再来一条，不应再踢掉 c3
	dead[c2] = true
	if ok, _ := f.auth(tok, new(quic.Conn), "203.0.113.30"); !ok || len(evicted) != 1 {
		t.Fatalf("closed connection still counted (evicted=%d)", len(evicted))
	}
}

// 执行器据此断开 token 已过期的已绑定连接（C3 §3：10 秒内断开）。
func TestTokenStillValidForSignedTokens(t *testing.T) {
	f := newSignedAuthFixture(t)
	tok := f.token(t, "user_frank01", 1, time.Hour)
	if !f.qs.tokenStillValid(tok) {
		t.Fatal("live signed token reported invalid")
	}
	f.now = f.now.Add(time.Hour)
	if f.qs.tokenStillValid(tok) {
		t.Fatal("expired signed token reported valid")
	}
	f.qs.SetTokenVerifier(nil)
	f.now = f.now.Add(-time.Hour)
	if f.qs.tokenStillValid(tok) {
		t.Fatal("signed token valid after auth_signed_token turned off")
	}
}

func TestParseTokenIssuers(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	good := base64.StdEncoding.EncodeToString(pub)
	if _, err := parseTokenIssuers(map[string]string{"sub-1": good, "sub-2": base64.RawURLEncoding.EncodeToString(pub)}); err != nil {
		t.Fatalf("valid issuers rejected: %v", err)
	}
	for name, m := range map[string]map[string]string{
		"empty":     {},
		"bad kid":   {"Sub_1": good},
		"short key": {"sub-1": base64.StdEncoding.EncodeToString(pub[:16])},
		"not b64":   {"sub-1": "%%%"},
	} {
		if _, err := parseTokenIssuers(m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// 地址租约按 uid：签名 token 轮换（同一 uid 的新 token）后仍拿回原地址，隧道内 TCP 不中断。
func TestSignedTokenLeaseFollowsUID(t *testing.T) {
	f := newSignedAuthFixture(t)
	liveConns(t, map[*quic.Conn]bool{})
	f.qs.validator.AddToken("tok_opaque", "legacy", time.Hour)
	c1, c2 := new(quic.Conn), new(quic.Conn)
	if ok, _ := f.auth(f.token(t, "user_grace01", 3, time.Hour), c1, "203.0.113.40"); !ok {
		t.Fatal("signed token rejected")
	}
	if got, _ := f.qs.connTracker.Limits(c1); got != "user_grace01" {
		t.Fatalf("UID = %q", got)
	}
	if ok, _ := f.auth("tok_opaque", c2, "203.0.113.41"); !ok {
		t.Fatal("opaque token rejected")
	}
	if uid2, _ := f.qs.connTracker.Limits(c2); uid2 != "" {
		t.Fatalf("opaque token connection must have no uid, got %q", uid2)
	}

	pool, err := NewIPPool("10.88.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	first, err := pool.AllocateFor("uid:user_grace01")
	if err != nil {
		t.Fatal(err)
	}
	pool.ReleaseFor("uid:user_grace01", first) // 旧连接关闭
	again, err := pool.AllocateFor("uid:user_grace01")
	if err != nil || again != first {
		t.Fatalf("after token rotation got %v (err %v), want the same address %v", again, err, first)
	}
}

// connect_ip=false：已鉴权的 CONNECT-IP 请求得到 503 与明确的 Proxy-Status，而不是进入隧道。
func TestConnectIPDisabledReturns503(t *testing.T) {
	f := newSignedAuthFixture(t)
	f.qs.connectIPDisabled = true
	req := httptest.NewRequest(http.MethodConnect, "/.well-known/masque/ip/*/*/", nil)
	req.RemoteAddr = "203.0.113.50:4000"
	req.Header.Set("Authorization", "Bearer "+f.token(t, "user_tun00001", 3, time.Hour))
	rec := httptest.NewRecorder()
	f.qs.serveConnectIP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Header().Get("Proxy-Status"), "connect_ip_disabled") {
		t.Fatalf("got %d %q", rec.Code, rec.Header().Get("Proxy-Status"))
	}
}

// 独立模式：控制台本地用户的不透明 token 同样限制设备数（缺省 3），超限时断开最早的连接；
// 没有账户条目的不透明 token 不限设备数。
func TestLocalDeviceLimitEvictsOldest(t *testing.T) {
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
	table.SetLocal(localAccountEntries([]UserSub{
		{Slug: "alice", Token: "local-token-alice", ExpireAt: time.Now().Add(time.Hour).Unix(), CreatedAt: time.Now().Unix()},
	}))
	f.qs.SetAccountTable(table)
	f.qs.validator.AddToken("local-token-alice", "alice", time.Hour)
	f.qs.validator.AddToken("bare-token", "static", time.Hour)

	conns := make([]*quic.Conn, 4)
	for i := range conns {
		conns[i] = new(quic.Conn)
		if ok, rec := f.auth("local-token-alice", conns[i], "203.0.113.40"); !ok {
			t.Fatalf("connection %d rejected: %d", i+1, rec.Code)
		}
		if want := 0; i < defaultLocalMaxDevices && len(evicted) != want {
			t.Fatalf("connection %d: 未超限却踢了 %d 条", i+1, len(evicted))
		}
	}
	if len(evicted) != 1 || evicted[0] != conns[0] {
		t.Fatalf("第 4 台设备应只踢掉最早的连接，实际 evicted=%v", evicted)
	}
	// 没有账户条目的不透明 token：不限设备数
	for i := 0; i < 5; i++ {
		if ok, _ := f.auth("bare-token", new(quic.Conn), "203.0.113.41"); !ok {
			t.Fatalf("bare token connection %d rejected", i+1)
		}
	}
	if len(evicted) != 1 {
		t.Fatalf("无账户条目的 token 不应触发设备数限制，evicted=%d", len(evicted))
	}
}

// 带宽令牌桶的键：有 uid 的用户所有连接共用一个桶（与 token 轮换无关）；管理员加 adm: 前缀；没有 uid 的退回按 token。
func TestBandwidthKeyIsPerUID(t *testing.T) {
	f := newSignedAuthFixture(t)
	table, err := NewAccountTable("")
	if err != nil {
		t.Fatal(err)
	}
	table.SetLocal(localAccountEntries([]UserSub{{Slug: "alice", Token: "local-token-alice", CreatedAt: time.Now().Unix()}}))
	f.qs.SetAccountTable(table)

	user := &TokenClaims{UID: "user_a", Tier: "standard"}
	f.qs.bandwidthLimiter = NewFairBandwidthLimiter(0, 1_000_000) // 限速启用时才计算键
	if k1, k2 := f.qs.bwKey("tok-a", user), f.qs.bwKey("tok-b", user); k1 != "uid:user_a" || k1 != k2 {
		t.Fatalf("同一用户轮换 token 后应共用一个桶：%q %q", k1, k2)
	}
	if k := f.qs.bwKey("tok-c", &TokenClaims{UID: "user_boss", Tier: "admin"}); k != "adm:user_boss" {
		t.Fatalf("管理员应使用 adm: 前缀，实际 %q", k)
	}
	if k := f.qs.bwKey("local-token-alice", nil); !strings.HasPrefix(k, "uid:edge_") {
		t.Fatalf("本地用户应按本地 uid 建桶，实际 %q", k)
	}
	if k := f.qs.bwKey("bare", nil); k != "tok:bare" {
		t.Fatalf("无 uid 的 token 应按 token 建桶，实际 %q", k)
	}
	// 出口的跳间凭证没有载荷、也不在校验器里：整个入口按凭证计为一个“用户”
	if k := f.qs.bwKey("hop-credential", nil); k != "tok:hop-credential" {
		t.Fatalf("跳间凭证应按 token 建桶，实际 %q", k)
	}
	// 独立模式的管理员订阅/引导 token：在校验器里、没有账户条目 → 管理员，不限
	f.qs.validator.AddToken("owner-bootstrap-token", "admin", time.Hour)
	if k := f.qs.bwKey("owner-bootstrap-token", nil); !strings.HasPrefix(k, adminKeyPrefix) {
		t.Fatalf("管理员引导 token 应使用 adm: 前缀，实际 %q", k)
	}
	// 用户订阅的 token（标签 "user:"）即使在校验器里、暂时没有本地 uid（同步异常的孤儿 token）也不得豁免
	f.qs.validator.AddToken("orphan-user-token", "user:bob123", time.Hour)
	if k := f.qs.bwKey("orphan-user-token", nil); k != "tok:orphan-user-token" {
		t.Fatalf("孤儿用户 token 不应豁免，应按 token 限速，实际 %q", k)
	}
	// 本地用户的 token 在真实环境里一定也在校验器里：必须仍按本地 uid 建桶（uid 判断先于管理员兜底）
	f.qs.validator.AddToken("local-token-alice", "user:alice", time.Hour)
	if k := f.qs.bwKey("local-token-alice", nil); !strings.HasPrefix(k, "uid:edge_") {
		t.Fatalf("本地用户在校验器里时仍应按 uid 建桶，实际 %q", k)
	}
	// 已过期的校验器 token 不再享受豁免
	f.qs.validator.AddToken("expired-owner-token", "admin", -time.Hour)
	if k := f.qs.bwKey("expired-owner-token", nil); strings.HasPrefix(k, adminKeyPrefix) {
		t.Fatalf("过期 token 不应豁免，实际 %q", k)
	}
	// sub 签发的不透明 token 按账户 uid 共享一个桶（同一账户的两个 token 同桶）
	applyEntries(t, table, acctEntry("u_sub_account", 1, acctActive, 0, -1, 0, 0, "sub-opaque-1", "sub-opaque-2"))
	if k1, k2 := f.qs.bwKey("sub-opaque-1", nil), f.qs.bwKey("sub-opaque-2", nil); k1 != "uid:u_sub_account" || k1 != k2 {
		t.Fatalf("sub 签发的不透明 token 应按账户共享：%q %q", k1, k2)
	}
	f.qs.bandwidthLimiter = NewBandwidthLimiter(0)
	if k := f.qs.bwKey("tok-a", user); k != "" {
		t.Fatalf("限速未启用时不应计算键，实际 %q", k)
	}
}

// bw_total_mbps 的换算与取值范围。
func TestBWTotalMbpsConfig(t *testing.T) {
	if got := bwTotalBytesPerSec(20); got != 2_500_000 {
		t.Fatalf("20 Mbit/s = %d B/s，want 2500000", got)
	}
	if got := bwTotalBytesPerSec(0); got != 0 {
		t.Fatalf("0 应保持不启用，got %d", got)
	}
	for _, bad := range []int{-1, maxBWTotalMbps + 1} {
		if _, err := NewServer(ServerConfig{BWTotalMbps: bad}); err == nil || !strings.Contains(err.Error(), "bw_total_mbps") {
			t.Fatalf("bw_total_mbps=%d 应被拒绝，err=%v", bad, err)
		}
	}
}
