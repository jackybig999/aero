// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// limiterKeys 是单个限速表的容量上限。
const limiterKeys = 10000

type counter struct {
	n     int
	start time.Time
}

// limiter 是固定窗口计数限速：每个键在窗口内最多 limit 次，内存有界。
type limiter struct {
	limit  int
	window time.Duration

	mu sync.Mutex
	m  map[string]counter
}

func newLimiter(limit int, window time.Duration) *limiter {
	return &limiter{limit: limit, window: window, m: map[string]counter{}}
}

// add 记一次，返回是否仍在限额内。
func (l *limiter) add(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	c, ok := l.m[key]
	if !ok || now.Sub(c.start) >= l.window {
		if !ok && len(l.m) >= limiterKeys {
			l.evictLocked(now)
		}
		c = counter{start: now}
	}
	c.n++
	l.m[key] = c
	return c.n <= l.limit
}

func (l *limiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, key)
}

// evictLocked 先清过期项；仍满则淘汰窗口起点最早的一项。
func (l *limiter) evictLocked(now time.Time) {
	var oldest string
	var at time.Time
	for k, c := range l.m {
		if now.Sub(c.start) >= l.window {
			delete(l.m, k)
		} else if oldest == "" || c.start.Before(at) {
			oldest, at = k, c.start
		}
	}
	if len(l.m) >= limiterKeys {
		delete(l.m, oldest)
	}
}

// clientKey 是限速用的来源键；IPv6 按 /64 归并，否则换地址即可绕过。
// 只看直连地址，不信任转发头：中台放在反向代理后面时所有来源会共用一个键。
func clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() && !a.Is4In6() {
		if p, err := a.Prefix(64); err == nil {
			return p.Addr().String()
		}
	}
	return host
}
