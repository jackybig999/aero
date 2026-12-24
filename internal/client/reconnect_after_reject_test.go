// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

// 间隔按拒绝原因定；非认证类应答解除拒绝，账户受限与 429 不解除。
func TestRejectionIntervalsAndClearing(t *testing.T) {
	if probeInterval(&EdgeRejectError{Details: "EDGE_AUTH_TOKEN_REVOKED"}) != blockedProbeInterval ||
		probeInterval(&EdgeRejectError{}) != unknownProbeInterval {
		t.Fatal("probe interval")
	}
	for _, c := range []struct {
		r     EdgeRejectError
		clear bool
	}{
		{EdgeRejectError{Status: http.StatusBadGateway}, true},
		{EdgeRejectError{Status: http.StatusTooManyRequests}, false},
		{EdgeRejectError{Status: http.StatusForbidden, Details: "EDGE_QUOTA_EXCEEDED"}, false},
	} {
		s := &Session{}
		_ = s.noteRejection(&EdgeRejectError{Status: http.StatusUnauthorized})
		_ = s.noteRejection(&c.r)
		if got := s.authRejected.Load() == nil; got != c.clear {
			t.Errorf("%d %q: cleared=%v", c.r.Status, c.r.Details, got)
		}
	}
}

// 被 401 拒绝后：间隔内一律本地拒绝；到点只放一个请求；节点接受后解除。
func TestRejectedSessionProbesOncePerInterval(t *testing.T) {
	hooks := 0
	s := &Session{onAuthFailure: func() { hooks++ }}
	rej := &EdgeRejectError{Status: http.StatusUnauthorized}
	_ = s.noteRejection(rej)
	if s.checkRejected() == nil {
		t.Fatal("must reject locally right after a 401")
	}
	s.probeAt.Store(time.Now().Add(-time.Second).UnixNano()) // 间隔已到
	if s.checkRejected() != nil {
		t.Fatal("one probe must pass")
	}
	if s.checkRejected() == nil {
		t.Fatal("only one probe per interval")
	}
	_ = s.noteRejection(rej) // 探测仍被拒
	if s.checkRejected() == nil || hooks != 1 {
		t.Fatalf("still rejected, hook once: hooks=%d", hooks)
	}
	s.noteAccepted()
	if s.checkRejected() != nil {
		t.Fatal("accepted must clear the rejection")
	}
}

func TestHedgeSubFetch(t *testing.T) {
	good := subAttempt{sub: &Subscription{Servers: make([]ServerConfig, 1)}, port: 443}
	alt := good
	alt.port = 8443
	bad := subAttempt{err: errors.New("timeout")}
	after := func(d time.Duration, r subAttempt) func(context.Context) subAttempt {
		return func(ctx context.Context) subAttempt {
			select {
			case <-time.After(d):
				return r
			case <-ctx.Done():
				return subAttempt{err: ctx.Err()}
			}
		}
	}
	never := func(context.Context) subAttempt { t.Error("fallback must not start"); return bad }
	for _, c := range []struct {
		name              string
		primary, fallback func(context.Context) subAttempt
		want              int
	}{
		{"fast primary", after(0, good), never, 443},
		{"slow primary still wins after the hedge", after(60*time.Millisecond, good), after(time.Second, bad), 443},
		{"blocked primary", after(time.Minute, bad), after(10*time.Millisecond, alt), 8443},
		{"failed primary", after(0, bad), after(0, alt), 8443},
		{"ladder fails first, primary answers later", after(80*time.Millisecond, good), after(0, bad), 443},
		{"both fail", after(0, bad), after(0, bad), 0},
		{"403 stops", after(0, subAttempt{err: errors.New("HTTP 403")}), never, 0},
	} {
		win, _, _ := hedgeSubFetch(context.Background(), 20*time.Millisecond, c.primary, c.fallback)
		got := 0
		if win != nil {
			got = win.port
		}
		if got != c.want {
			t.Errorf("%s: port %d, want %d", c.name, got, c.want)
		}
	}
}
