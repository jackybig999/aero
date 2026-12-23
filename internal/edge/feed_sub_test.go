package edge

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 中台下发的账户（带 slug、token、hosts）由节点回订阅：主备顺序、到期、停用、token 不符。
func TestFeedAccountSubscription(t *testing.T) {
	store, err := NewSubStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := store.Ensure(EnsureSubParams{Name: "default", Address: "node2.example.com", IP: "192.0.2.2",
		Token: "node-token-0123456789", SNI: "node2.example.com"}); err != nil {
		t.Fatal(err)
	}
	table, err := NewAccountTable("")
	if err != nil {
		t.Fatal(err)
	}
	const token = "account-token-0123456789"
	rev := int64(0)
	apply := func(edit func(e *accountEntry)) {
		t.Helper()
		rev++
		e := acctEntry("u_feed_sub_0001", rev, acctActive, time.Now().Add(time.Hour).Unix(), -1, 0, 0, token)
		e.Slug, e.Token, e.Hosts = "alice123456", token, []string{"node1.example.com", "node2.example.com"}
		if edit != nil {
			edit(e)
		}
		if err := table.Apply(&feedPage{IssuedAtMs: time.Now().UnixMilli(), Next: rev, Entries: []*accountEntry{e}}); err != nil {
			t.Fatal(err)
		}
	}
	srv := &Server{accounts: table, subStore: store}
	h := &SubHandler{Store: store, Account: srv.feedAccount}
	get := func() (int, SubDocument) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/sub/alice123456", nil)
		r.RemoteAddr = "198.51.100.7:1234"
		w := httptest.NewRecorder()
		if !h.TryServe(w, r) {
			t.Fatal("not handled")
		}
		var doc SubDocument
		if w.Code == http.StatusOK {
			if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
		}
		return w.Code, doc
	}

	// 主备标记与已付到期日原样进订阅；放行看服务期限（含宽限），显示看已付到期日。
	paid := time.Now().Add(-time.Hour).Unix()
	apply(func(e *accountEntry) { e.PaidUntil = paid })
	if code, doc := get(); code != http.StatusOK || !doc.Failover || doc.PaidUntil != paid || doc.ExpireAt <= paid {
		t.Fatalf("宽限期内: code=%d doc=%+v", code, doc)
	}
	if list := table.SubEntries(); len(list) != 1 || list[0].ExpireAt != paid {
		t.Errorf("控制台应显示已付到期日: %+v", list)
	}

	apply(nil)
	code, doc := get()
	if code != http.StatusOK || len(doc.Servers) != 2 || doc.TrafficLimitBytes != 0 {
		t.Fatalf("code=%d doc=%+v", code, doc)
	}
	primary, standby := doc.Servers[0], doc.Servers[1]
	if primary.SNI != "node1.example.com" || primary.Token != token || len(primary.PinSPKI) != 0 || primary.IP != "" {
		t.Errorf("主节点条目: %+v", primary)
	}
	// 任何一条带指纹，2.3.0 客户端连另一台就会指纹不符。
	if standby.SNI != "node2.example.com" || standby.IP != "192.0.2.2" || standby.Token != token || len(standby.PinSPKI) != 0 {
		t.Errorf("本节点条目: %+v", standby)
	}
	for _, c := range []struct {
		name string
		edit func(e *accountEntry)
		want int
	}{
		{"中台判到期", func(e *accountEntry) { e.State = acctExpired }, http.StatusForbidden},
		{"到期时间已过", func(e *accountEntry) { e.ExpireAt = 1 }, http.StatusForbidden},
		{"停用", func(e *accountEntry) { e.State = acctDisabled }, http.StatusNotFound},
		{"token 与哈希不符", func(e *accountEntry) { e.Token = "another-token-0123456789" }, http.StatusNotFound},
		{"恢复", nil, http.StatusOK},
	} {
		apply(c.edit)
		if code, _ := get(); code != c.want {
			t.Errorf("%s: code=%d want %d", c.name, code, c.want)
		}
	}
	// 节点上残留的同名本地用户（已到期）不能盖过中台账户。
	if err := store.UpsertUserSub(UserSub{Username: "alice", Slug: "alice123456", Token: "stale-local-token-012345", ExpireAt: 1}); err != nil {
		t.Fatal(err)
	}
	if code, _ := get(); code != http.StatusOK {
		t.Errorf("中台账户应优先: %d", code)
	}
}

// 旧版本写的账户状态没有版本号：旧条目照常生效，游标归零以补拉新字段。
func TestAccountStateOldFileRefetches(t *testing.T) {
	path := filepath.Join(t.TempDir(), "account_state.json")
	old := `{"rev":7,"issued_at_ms":5,"last_ok":1,"entries":[{"uid":"u_old_state_001","rev":7,"state":"active","expire_at":0,"quota":{"window_start":0,"limit_bytes":-1,"used_elsewhere_bytes":0},"token_sha256":[]}],"jti_revoked":{}}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	table, err := NewAccountTable(path)
	if err != nil {
		t.Fatal(err)
	}
	if table.Rev() != 0 || len(table.SubEntries()) != 1 {
		t.Errorf("rev=%d entries=%d", table.Rev(), len(table.SubEntries()))
	}
}

// 本地用户不固化节点地址：节点换 IP 后订阅跟着变；早期固化的副本加载时丢弃。
func TestLocalUserFollowsNodeAddress(t *testing.T) {
	dir := t.TempDir()
	ensure := func(s *SubStore, ip string) {
		t.Helper()
		if err := s.Ensure(EnsureSubParams{Name: "default", Address: "node.example.com", IP: ip,
			Token: "node-token-0123456789", SNI: "node.example.com"}); err != nil {
			t.Fatal(err)
		}
	}
	open := func() *SubStore {
		t.Helper()
		s, err := NewSubStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	store := open()
	ensure(store, "192.0.2.1")
	frozen := SubServer{Name: "default", Host: "node.example.com", IP: "192.0.2.1", Token: "tok-old-0123456789", SNI: "node.example.com"}
	for _, u := range []UserSub{
		{Username: "old", Slug: "old123456", Token: frozen.Token, Servers: []SubServer{frozen}},
		{Username: "new", Slug: "new123456", Token: "tok-new-0123456789"},
	} {
		if err := store.UpsertUserSub(u); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = open()
	defer func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	}()
	ensure(store, "192.0.2.99")
	for slug, token := range map[string]string{"old123456": "tok-old-0123456789", "new123456": "tok-new-0123456789"} {
		u, ok := store.GetUserSub(slug)
		if !ok {
			t.Fatalf("%s 不存在", slug)
		}
		body, err := store.UserDocumentJSON(u, 0)
		if err != nil {
			t.Fatal(err)
		}
		var doc SubDocument
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Servers) != 1 || doc.Servers[0].IP != "192.0.2.99" || doc.Servers[0].Token != token {
			t.Errorf("%s: %+v", slug, doc.Servers)
		}
	}
}

// 任何出口都不下发证书指纹，库里或推送留下的旧值也一样。
func TestNoPinInAnySubscription(t *testing.T) {
	store, err := NewSubStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	stored := SubServer{Name: "n", Host: "node.example.com", Token: "tok-user-0123456789", SNI: "node.example.com", PinSPKI: []string{"old-pin"}}
	if err := store.Ensure(EnsureSubParams{Name: "default", Address: "node.example.com", Token: "node-token-0123456789", SNI: "node.example.com"}); err != nil {
		t.Fatal(err)
	}
	body, err := store.UserDocumentJSON(UserSub{Slug: "u123456", Token: stored.Token, Servers: []SubServer{stored}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var doc SubDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Servers) != 1 || len(doc.Servers[0].PinSPKI) != 0 {
		t.Errorf("servers=%+v", doc.Servers)
	}
}
