// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"strings"
	"testing"
)

// ip-api 走明文 HTTP，返回文本要被净化后才能进入页面（防注入）。
func TestSanitizeGeoText(t *testing.T) {
	cases := map[string]string{
		"Hong Kong":                    "Hong Kong",
		"香港 · 中西区":                     "香港 · 中西区",
		"AS4134 CHINANET (backbone)":   "AS4134 CHINANET (backbone)",
		"<img src=x onerror=alert(1)>": "img srcx onerroralert(1)",
		"\"><script>alert(1)</script>": "scriptalert(1)/script",
		"a\nb\tc":                      "abc",
	}
	for in, want := range cases {
		if got := sanitizeGeoText(in); got != want {
			t.Errorf("sanitizeGeoText(%q) = %q, want %q", in, got, want)
		}
	}
	if got := sanitizeGeoText(strings.Repeat("a", 200)); len(got) != 64 {
		t.Errorf("length not capped: %d", len(got))
	}
}
