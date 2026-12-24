// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aero-protocol/aero/internal/pay"
	"github.com/aero-protocol/aero/internal/sub"
)

// gateway 是只存在于测试里的收款渠道：接正式渠道就是照它实现一份。
type gateway struct {
	statement []pay.Event
	cancelErr error
}

func (*gateway) Name() string { return "mock" }
func (*gateway) Checkout(_ context.Context, o pay.Order) (pay.Checkout, error) {
	return pay.Checkout{Ref: "co-" + o.No, Info: "https://pay.example.com/" + o.No}, nil
}
func (*gateway) ParseCallback(_ context.Context, r pay.Request) ([]pay.Event, pay.Response, error) {
	if r.Header.Get("X-Sig") != "ok" {
		return nil, pay.Response{}, errors.New("bad signature")
	}
	var events []pay.Event
	err := json.Unmarshal(r.Body, &events)
	return events, pay.Response{Status: http.StatusOK, Body: []byte("received")}, err
}
func (g *gateway) Cancel(context.Context, string) error { return g.cancelErr }
func (*gateway) Refund(_ context.Context, o pay.Order, amount int64, key string) (pay.Event, error) {
	return pay.Event{ID: key, Kind: pay.EventRefunded, OrderNo: o.No, MovementRef: key, AmountCents: amount, Currency: o.Currency}, nil
}
func (g *gateway) Transactions(context.Context, time.Time, time.Time) ([]pay.Event, error) {
	return g.statement, nil
}

const testNodeKey = "0123456789012345678901234567890123456789"

type apiFixture struct {
	t    *testing.T
	acc  *accounts
	api  *accountAPI
	mux  *http.ServeMux
	gate *gateway
}

func newAPIFixture(t *testing.T) *apiFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	issuer, err := sub.LoadOrCreateTokenIssuer(dir)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(testNodeKey))
	nodes := func() []sub.DispatchNode {
		return []sub.DispatchNode{{ID: 1, Domain: "n1.example.com", FeedKeyHash: hex.EncodeToString(sum[:])}}
	}
	acc, err := startAccounts(ctx, dir, issuer, nodes)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(acc.close)
	f := &apiFixture{t: t, acc: acc, api: newAccountAPI(acc.service, acc.dispatch, nodes), mux: http.NewServeMux(), gate: &gateway{}}
	f.api.register(f.mux)
	f.mux.Handle("GET /v1/edge/feed", acc.dispatch)
	acc.service.AddChannel("mock", func([]byte) (pay.Channel, error) { return f.gate, nil })
	if err := acc.service.EnsureAdmin(ctx, "admin", func() (string, error) { return "admin-secret-1", nil }); err != nil {
		t.Fatal(err)
	}
	f.poll()                                       // 节点拉取过一次才会被分配账户
	if err := acc.dispatch.Sync(ctx); err != nil { // 线上由定时任务做
		t.Fatal(err)
	}
	return f
}

// call 发一个请求，期望状态码，返回 data。
func (f *apiFixture) call(method, path, token, body string, want int, data any) {
	f.t.Helper()
	req := httptest.NewRequest(method, "https://mid.example.com"+path, strings.NewReader(body))
	req.RemoteAddr = "198.51.100.7:4000"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if strings.HasPrefix(path, "/api/v1/webhooks/") {
		req.Header.Set("X-Sig", "ok")
	}
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	if rec.Code != want {
		f.t.Fatalf("%s %s = %d %s, want %d", method, path, rec.Code, rec.Body, want)
	}
	if data != nil {
		var envelope struct {
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
			f.t.Fatal(err)
		}
		if err := json.Unmarshal(envelope.Data, data); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *apiFixture) login(user, password string) string {
	f.t.Helper()
	var s sessionView
	f.call("POST", "/api/v1/auth/login", "", `{"username":"`+user+`","password":"`+password+`"}`, 200, &s)
	return s.Token
}

// nodeEntry 是节点从下发里看到的一条账户。
type nodeEntry struct {
	UID, State, Slug string
}

func (f *apiFixture) poll() []nodeEntry {
	f.t.Helper()
	req := httptest.NewRequest("GET", "https://mid.example.com/v1/edge/feed?since=0", nil)
	req.Header.Set("Authorization", "Bearer "+testNodeKey)
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		f.t.Fatalf("feed = %d %s", rec.Code, rec.Body)
	}
	var signed struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &signed); err != nil {
		f.t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(signed.Payload)
	if err != nil {
		f.t.Fatal(err)
	}
	var page struct {
		Entries []nodeEntry `json:"entries"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		f.t.Fatal(err)
	}
	return page.Entries
}

func (f *apiFixture) webhook(events ...pay.Event) {
	f.t.Helper()
	body, err := json.Marshal(events)
	if err != nil {
		f.t.Fatal(err)
	}
	f.call("POST", "/api/v1/webhooks/mock", "", string(body), 200, nil)
}

const monthPlan = `{"code":"","name":"月付","months":1,"days":0,"traffic_limit":-1,"max_devices":3,"price_cents":999,"currency":"USD","on_sale":true,"sort":1}`

func TestAccountAPIEndToEnd(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.login("admin", "admin-secret-1")
	f.call("PUT", "/api/v1/admin/channels/mock", admin, `{"enabled":true,"config":{}}`, 200, nil)
	f.call("PUT", "/api/v1/admin/plans/month", admin, monthPlan, 200, nil)

	var session sessionView
	f.call("POST", "/api/v1/auth/register", "", `{"username":"alice","email":"alice@example.com","password":"passw0rdx"}`, 200, &session)
	alice, uid := session.Token, session.Account.UID
	var plans []planView
	f.call("GET", "/api/v1/plans", "", "", 200, &plans)
	if len(plans) != 1 || plans[0].Code != "month" {
		t.Fatalf("plans = %+v", plans)
	}
	var channels []channelView
	f.call("GET", "/api/v1/channels", alice, "", 200, &channels)
	if len(channels) != 1 || channels[0] != (channelView{"mock", true}) {
		t.Fatalf("channels = %+v", channels)
	}
	var order orderView
	f.call("POST", "/api/v1/user/orders", alice, `{"plan_code":"month","channel":"mock","auto_renew":true}`, 200, &order)
	if order.Status != "pending" || order.Checkout != "https://pay.example.com/"+order.No {
		t.Fatalf("order = %+v", order)
	}

	paid := pay.Event{ID: "e1", Kind: pay.EventPaid, OrderNo: order.No, PaymentRef: "p1", AgreementRef: "ag1",
		AmountCents: order.AmountCents, Currency: order.Currency}
	f.webhook(paid)
	var mine subscriptionView
	f.call("GET", "/api/v1/user/subscription", alice, "", 200, &mine)
	link := regexp.MustCompile(`^https://n1\.example\.com/sub/alice[a-z2-7]{6}$`)
	if mine.PlanName != "月付" || mine.PaidUntil <= time.Now().Unix() || mine.AutoRenew != "active" || !link.MatchString(mine.URL) {
		t.Fatalf("subscription = %+v", mine)
	}
	slug := mine.URL[strings.LastIndex(mine.URL, "/")+1:]
	served := func() (slugs []string) {
		for _, e := range f.poll() {
			if e.State == "active" {
				slugs = append(slugs, e.Slug)
			}
		}
		return slugs
	}
	if got := served(); len(got) != 2 || (got[0] != slug && got[1] != slug) { // 管理员与 alice
		t.Fatalf("node serves %v, want %s", got, slug)
	}

	// 重置链接与改密码。
	var reset subscriptionView
	f.call("POST", "/api/v1/user/subscription/reset", alice, "", 200, &reset)
	if reset.URL == mine.URL || !link.MatchString(reset.URL) {
		t.Fatalf("reset = %+v", reset)
	}
	f.call("POST", "/api/v1/auth/password", alice, `{"old_password":"nope-1234","new_password":"newpass-123"}`, 400, nil)
	f.call("POST", "/api/v1/auth/password", alice, `{"old_password":"passw0rdx","new_password":"newpass-123"}`, 200, &session)
	f.call("GET", "/api/v1/auth/me", alice, "", 401, nil)
	alice = session.Token

	// 渠道自动续费回调：到期顺延。
	f.webhook(pay.Event{ID: "e2", Kind: pay.EventPaid, OrderNo: order.No, PaymentRef: "p2", AgreementRef: "ag1",
		AmountCents: order.AmountCents, Currency: order.Currency})
	var renewed subscriptionView
	f.call("GET", "/api/v1/user/subscription", alice, "", 200, &renewed)
	if renewed.PaidUntil <= mine.PaidUntil {
		t.Fatalf("renewal did not extend: %d -> %d", mine.PaidUntil, renewed.PaidUntil)
	}
	// 渠道侧取消失败：本地已停止续费，报待取消而不是出错。
	f.gate.cancelErr = errors.New("channel down")
	var state map[string]string
	f.call("POST", "/api/v1/user/autorenew/cancel", alice, "", 200, &state)
	if state["auto_renew"] != "cancel_pending" {
		t.Fatalf("cancel = %v", state)
	}
	f.call("POST", "/api/v1/admin/accounts/"+uid+"/close", admin, "", 409, nil)
	f.gate.cancelErr = nil
	f.call("POST", "/api/v1/user/autorenew/cancel", alice, "", 200, nil)
	var orders []orderView
	f.call("GET", "/api/v1/user/orders", alice, "", 200, &orders)
	if len(orders) != 2 {
		t.Fatalf("orders = %+v", orders)
	}

	// 管理员：部分退款、账本、详情、赠送、换节点。
	f.call("POST", "/api/v1/admin/orders/"+order.No+"/refund", admin, `{"refunded_before":0,"amount_cents":100}`, 200, nil)
	f.call("POST", "/api/v1/admin/orders/"+order.No+"/refund", admin, `{"refunded_before":0,"amount_cents":100}`, 409, nil)
	var ledger struct {
		Entries []ledgerView `json:"entries"`
		Summary []sumView    `json:"summary"`
	}
	f.call("GET", "/api/v1/admin/ledger", admin, "", 200, &ledger)
	if len(ledger.Entries) != 3 || len(ledger.Summary) != 2 {
		t.Fatalf("ledger = %+v", ledger)
	}
	f.call("POST", "/api/v1/admin/accounts/"+uid+"/grant", admin, `{"plan_code":"month"}`, 200, nil)
	f.call("PUT", "/api/v1/admin/accounts/"+uid+"/nodes", admin, `{"primary":1,"standby":[]}`, 200, nil)
	f.call("PUT", "/api/v1/admin/accounts/"+uid+"/nodes", admin, `{"primary":9,"standby":[]}`, 400, nil)
	f.call("PUT", "/api/v1/admin/accounts/nobody/nodes", admin, `{"primary":1}`, 404, nil)
	var detail detailView
	f.call("GET", "/api/v1/admin/accounts/"+uid, admin, "", 200, &detail)
	if detail.Account.Email != "alice@example.com" || detail.Primary != 1 || len(detail.Orders) != 3 || detail.URL != reset.URL {
		t.Fatalf("detail = %+v", detail)
	}
	var list []profileView
	f.call("GET", "/api/v1/admin/accounts", admin, "", 200, &list)
	var all []orderView
	f.call("GET", "/api/v1/admin/orders?status=paid", admin, "", 200, &all)
	var nodes []nodeView
	f.call("GET", "/api/v1/admin/nodes", admin, "", 200, &nodes)
	var infos []channelInfoView
	f.call("GET", "/api/v1/admin/channels", admin, "", 200, &infos)
	if len(list) != 2 || len(all) == 0 || len(nodes) != 1 || len(infos) != 2 {
		t.Fatalf("lists: %d %d %d %d", len(list), len(all), len(nodes), len(infos))
	}

	// 停用、恢复、改密、重置链接、注销。
	base := "/api/v1/admin/accounts/" + uid
	f.call("POST", base+"/disabled", admin, `{"disabled":true}`, 200, nil)
	f.call("GET", "/api/v1/auth/me", alice, "", 401, nil)
	if got := served(); len(got) != 1 {
		t.Fatalf("disabled account still served: %v", got)
	}
	f.call("POST", base+"/disabled", admin, `{"disabled":false}`, 200, nil)
	f.call("POST", base+"/password", admin, `{"password":"reset-by-admin1"}`, 200, nil)
	f.call("POST", base+"/reset-link", admin, "", 200, nil)
	f.call("POST", base+"/cancel-autorenew", admin, "", 200, nil)
	f.call("POST", base+"/force-canceled", admin, "", 200, nil)
	f.call("POST", base+"/close", admin, "", 200, nil)
	if got := served(); len(got) != 1 {
		t.Fatalf("closed account still served: %v", got)
	}
}

func TestAccountAPIManualPayment(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.login("admin", "admin-secret-1")
	f.call("PUT", "/api/v1/admin/channels/manual", admin, `{"enabled":true,"config":{"instructions":"转账到示例账户"}}`, 200, nil)
	f.call("PUT", "/api/v1/admin/plans/month", admin, monthPlan, 200, nil)
	var session sessionView
	f.call("POST", "/api/v1/auth/register", "", `{"username":"bob","email":"bob@example.com","password":"passw0rdx"}`, 200, &session)
	var order orderView
	f.call("POST", "/api/v1/user/orders", session.Token, `{"plan_code":"month","channel":"manual"}`, 200, &order)
	// config 传 null 与省略一样：沿用已存配置。
	f.call("PUT", "/api/v1/admin/channels/manual", admin, `{"enabled":true,"config":null}`, 200, nil)
	var infos []channelInfoView
	f.call("GET", "/api/v1/admin/channels", admin, "", 200, &infos)
	if len(infos) != 2 || infos[0].Instructions != "转账到示例账户" {
		t.Fatalf("channels = %+v", infos)
	}
	f.call("POST", "/api/v1/admin/orders/"+order.No+"/confirm", admin, `{"external_ref":"tx-1","amount_cents":999,"currency":"USD"}`, 200, nil)
	var mine subscriptionView
	f.call("GET", "/api/v1/user/subscription", session.Token, "", 200, &mine)
	if mine.URL == "" {
		t.Fatalf("subscription = %+v", mine)
	}
	f.call("POST", "/api/v1/admin/orders/"+order.No+"/record-refund", admin, `{"external_ref":"rf-1","amount_cents":999}`, 200, nil)
	f.call("GET", "/api/v1/user/subscription", session.Token, "", 200, &mine)
	if mine.URL != "" {
		t.Fatalf("refunded account still has a link: %+v", mine)
	}
	f.call("POST", "/api/v1/admin/orders/nothing/approve", admin, "", 404, nil)
}

func TestAccountAPIRejects(t *testing.T) {
	f := newAPIFixture(t)
	var session sessionView
	f.call("POST", "/api/v1/auth/register", "", `{"username":"carol","email":"carol@example.com","password":"passw0rdx"}`, 200, &session)
	f.call("GET", "/api/v1/auth/me", "", "", 401, nil)
	f.call("GET", "/api/v1/user/orders", "forged", "", 401, nil)
	f.call("GET", "/api/v1/admin/accounts", "", "", 401, nil)
	f.call("GET", "/api/v1/admin/accounts", session.Token, "", 403, nil)
	f.call("POST", "/api/v1/auth/register", "", `{"username":"carol","email":"c2@example.com","password":"passw0rdx"}`, 409, nil)
	f.call("POST", "/api/v1/auth/register", "", `{"username":"dave","admin":true}`, 400, nil)
	f.call("POST", "/api/v1/auth/login", "", `{"username":"carol"} {}`, 400, nil)
	f.call("POST", "/api/v1/auth/login", "", `{"username":"`+strings.Repeat("a", maxBody)+`"}`, 413, nil)
	f.call("POST", "/api/v1/user/orders", session.Token, `{"plan_code":"none","channel":"manual"}`, 404, nil)
	f.call("POST", "/api/v1/webhooks/none", "", "[]", 404, nil)
	f.call("POST", "/api/v1/webhooks/manual", "", "[]", 404, nil)

	// 签名不对的回调。
	f.call("PUT", "/api/v1/admin/channels/mock", f.login("admin", "admin-secret-1"), `{"enabled":true}`, 200, nil)
	req := httptest.NewRequest("POST", "https://mid.example.com/api/v1/webhooks/mock", strings.NewReader("[]"))
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned callback = %d %s", rec.Code, rec.Body)
	}

	// 超长登录名不进限速表。
	f.call("POST", "/api/v1/auth/login", "", `{"username":"`+strings.Repeat("x", maxLogin+1)+`","password":"wrong-pass1"}`, 401, nil)
	for key := range f.api.failures.m {
		if len(key) > maxLogin+64 {
			t.Fatalf("oversized limiter key: %d bytes", len(key))
		}
	}

	// 同一来源对同一账号连错 8 次后锁定，正确密码也不行。
	for range loginFailures {
		f.call("POST", "/api/v1/auth/login", "", `{"username":"carol","password":"wrong-pass1"}`, 401, nil)
	}
	f.call("POST", "/api/v1/auth/login", "", `{"username":"Carol ","password":"passw0rdx"}`, 429, nil)
}

func TestLimiterBoundsAndWindow(t *testing.T) {
	l := newLimiter(2, time.Minute)
	now := time.Unix(1000, 0)
	if !l.add("a", now) || !l.add("a", now) || l.add("a", now) {
		t.Fatal("limit not enforced")
	}
	if !l.add("a", now.Add(time.Minute)) {
		t.Fatal("window did not reset")
	}
	for i := range limiterKeys + 5 {
		l.add("k"+strings.Repeat("x", i%3)+time.Duration(i).String(), now.Add(time.Minute))
	}
	if len(l.m) > limiterKeys {
		t.Fatalf("limiter grew to %d", len(l.m))
	}
	for addr, want := range map[string]string{"[2001:db8:1:2:3::4]:5": "2001:db8:1:2::", "198.51.100.1:2": "198.51.100.1"} {
		if got := clientKey(&http.Request{RemoteAddr: addr}); got != want {
			t.Errorf("clientKey(%s) = %s, want %s", addr, got, want)
		}
	}
}

// 运维接口只放行管理员会话。
func TestAdminOnlyGuardsOps(t *testing.T) {
	f := newAPIFixture(t)
	ops := f.api.adminOnly(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	f.mux.Handle("/api/v1/vps/", ops)
	var session sessionView
	f.call("POST", "/api/v1/auth/register", "", `{"username":"carol","email":"carol@example.com","password":"passw0rdx"}`, 200, &session)
	f.call("GET", "/api/v1/vps/", "", "", 401, nil)
	f.call("GET", "/api/v1/vps/", "forged", "", 401, nil)
	f.call("GET", "/api/v1/vps/", session.Token, "", 403, nil)
	f.call("POST", "/api/v1/vps/1/probe/", session.Token, "", 403, nil)
	f.call("GET", "/api/v1/vps/", f.login("admin", "admin-secret-1"), "", 200, nil)
}

// 注册按来源限速，管理员代建账号不受限。
func TestRegisterLimitSkipsAdmin(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.login("admin", "admin-secret-1")
	body := func(i int) string {
		n := "user" + strconv.Itoa(i)
		return `{"username":"` + n + `","email":"` + n + `@example.com","password":"passw0rdx"}`
	}
	for i := range registerPerHour {
		f.call("POST", "/api/v1/auth/register", "", body(i), 200, nil)
	}
	f.call("POST", "/api/v1/auth/register", "", body(registerPerHour), 429, nil)
	f.call("POST", "/api/v1/auth/register", "forged", body(registerPerHour), 429, nil)
	f.call("POST", "/api/v1/auth/register", admin, body(registerPerHour), 200, nil)
}

// 只有管理员能改自己的用户名；改完用新名登录。
func TestChangeAdminUsername(t *testing.T) {
	f := newAPIFixture(t)
	var session sessionView
	f.call("POST", "/api/v1/auth/register", "", `{"username":"dave","email":"dave@example.com","password":"passw0rdx"}`, 200, &session)
	f.call("POST", "/api/v1/auth/username", session.Token, `{"password":"passw0rdx","username":"root1"}`, 403, nil)
	admin := f.login("admin", "admin-secret-1")
	f.call("POST", "/api/v1/auth/username", admin, `{"password":"wrong-pass-1","username":"boss"}`, 400, nil)
	f.call("POST", "/api/v1/auth/username", admin, `{"password":"admin-secret-1","username":"dave"}`, 409, nil)
	f.call("POST", "/api/v1/auth/username", admin, `{"password":"admin-secret-1","username":"boss"}`, 200, &session)
	if session.Account.Username != "boss" || !session.Account.Admin {
		t.Fatalf("account = %+v", session.Account)
	}
	f.login("boss", "admin-secret-1")
}
