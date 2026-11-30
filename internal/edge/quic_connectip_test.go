// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
package edge

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestServeConnectIP_ReaderNotReadyReturns503Pre200(t *testing.T) {
	v := NewValidator()
	v.AddToken("tok_connectip_test", "test", time.Hour)
	qs := NewQUICServer(v, NewConnLimiter(16, 4), NewBandwidthLimiter(0), NewDialGuard(8), NewRateLimiter(100))
	defer qs.Close()

	req := httptest.NewRequest(http.MethodConnect, "https://example.com/.well-known/masque/ip/*/*/", nil)
	req.Proto = "connect-ip"
	req.Header.Set("Authorization", "Bearer tok_connectip_test")
	req.Header.Set("Capsule-Protocol", "?1")
	req.RemoteAddr = "203.0.113.10:12345"
	rec := httptest.NewRecorder()

	qs.serveConnectIP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	ps := rec.Header().Get("Proxy-Status")
	if !strings.Contains(ps, "connect_ip_disabled") || !strings.Contains(ps, "EDGE_NOT_READY") {
		t.Fatalf("Proxy-Status = %q, want connect_ip_disabled & EDGE_NOT_READY", ps)
	}
}
