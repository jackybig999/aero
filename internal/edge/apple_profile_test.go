// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 订阅链接加 .mobileconfig：同一套账户校验，返回带节点地址与凭据的苹果描述文件。
func TestAppleProfile(t *testing.T) {
	store, err := NewSubStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	account := UserSub{Username: "alice123456", Slug: "alice123456", Token: "tok<&>alice", ExpireAt: time.Now().Add(time.Hour).Unix()}
	h := &SubHandler{Store: store,
		Account: func(slug string) (UserSub, bool) {
			switch slug {
			case account.Slug:
				return account, true
			case "gone000000":
				u := account
				u.ExpireAt = 1
				return u, true
			}
			return UserSub{}, false
		},
		Apple: &AppleRelay{Host: "n1.example.com", Port: 8443, Direct: func() []byte {
			return []byte("# c\ncn\nexample.org\n1.2.3.4\n10.0.0.0/8\n2001:db8::1\ncn\n")
		}},
	}
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = "192.0.2.10:1234"
		w := httptest.NewRecorder()
		if !h.TryServe(w, r) {
			t.Fatalf("%s not handled", path)
		}
		return w
	}

	w := get("/sub/alice123456.mobileconfig")
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-apple-aspen-config" {
		t.Fatalf("code=%d type=%s", w.Code, w.Header().Get("Content-Type"))
	}
	body := w.Body.String()
	dec := xml.NewDecoder(strings.NewReader(body))
	for {
		if _, err := dec.Token(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("profile is not well-formed XML: %v", err)
		}
	}
	for _, want := range []string{
		"com.apple.relay.managed",
		"https://n1.example.com:8443/.well-known/masque/udp/{target_host}/{target_port}/",
		"Bearer tok&lt;&amp;&gt;alice",
		"<string>n1.example.com</string>", "<string>cn</string>", "<string>example.org</string>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("profile misses %q", want)
		}
	}
	for _, deny := range []string{"1.2.3.4", "10.0.0.0", "2001:db8"} {
		if strings.Contains(body, deny) {
			t.Errorf("profile must not carry IP rules: %q", deny)
		}
	}
	if n := strings.Count(body, "<string>cn</string>"); n != 1 {
		t.Errorf("duplicate domain: %d", n)
	}
	if again := get("/sub/alice123456.mobileconfig").Body.String(); again != body {
		t.Error("same account must get the same profile")
	}
	if code := get("/sub/gone000000.mobileconfig").Code; code != http.StatusForbidden {
		t.Errorf("expired account: %d", code)
	}
	if code := get("/sub/nobody000000.mobileconfig").Code; code != http.StatusNotFound {
		t.Errorf("unknown link: %d", code)
	}
	h.Apple.Host = "" // 节点没有域名
	if code := get("/sub/alice123456.mobileconfig").Code; code != http.StatusNotFound {
		t.Errorf("node without domain: %d", code)
	}
}
