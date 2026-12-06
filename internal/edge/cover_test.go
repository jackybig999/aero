// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 伪装页不能带产品标识：主动探测者可按页面特征批量认出节点（默认页与自定义站点名两种情况都要查）。
func TestCoverPageHasNoProductMarkers(t *testing.T) {
	for _, name := range []string{"", defaultCoverName, "My Site"} {
		page := strings.ToLower(string(renderCover(name)))
		for _, bad := range []string{"aero", "ech ready", "ai system"} {
			if strings.Contains(page, bad) {
				t.Errorf("cover(%q) contains %q", name, bad)
			}
		}
	}
	if strings.Contains(strings.ToLower(string(coverCSS)), "aero") {
		t.Error("cover.css contains product marker")
	}
}

func TestRenderCoverCustomNameEscaped(t *testing.T) {
	got := renderCover(`<script>x</script>`)
	if bytes.Contains(got, []byte("<script>x")) || !bytes.Contains(got, []byte("&lt;script&gt;")) {
		t.Fatalf("custom name must be HTML-escaped: %s", got)
	}
	if bytes.Contains(got, []byte(defaultCoverName)) {
		t.Fatal("default name should be fully replaced")
	}
	if !bytes.Equal(renderCover(""), renderCover(defaultCoverName)) {
		t.Fatal("empty and default name must render the same page")
	}
}

// TCP（serveCover）与 HTTP/3（ServeDefault）看到同一个页面，自定义站点名两边都生效。
func TestCoverSameOnTCPAndHTTP3(t *testing.T) {
	for _, name := range []string{"", "Acme CDN"} {
		tcp := httptest.NewRecorder()
		(&Server{cfg: ServerConfig{CoverName: name}}).serveCover(tcp, httptest.NewRequest(http.MethodGet, "/", nil))
		h3 := httptest.NewRecorder()
		(&QUICServer{cfg: &ServerConfig{CoverName: name}}).ServeDefault(h3, httptest.NewRequest(http.MethodGet, "/", nil))
		if tcp.Body.String() != h3.Body.String() {
			t.Fatalf("cover differs between TCP and HTTP/3 (name %q)", name)
		}
		if name != "" && !strings.Contains(h3.Body.String(), name) {
			t.Fatalf("custom name %q not applied on HTTP/3", name)
		}
	}
}
