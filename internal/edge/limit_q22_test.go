// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"fmt"
	"testing"
	"time"
)

func TestRateLimiterBucketsBounded(t *testing.T) {
	rl := NewRateLimiter(10)
	if rl.maxBuckets != defaultMaxRateBuckets {
		t.Fatalf("default maxBuckets = %d, want %d", rl.maxBuckets, defaultMaxRateBuckets)
	}
	// 先建立一个已有正常客户端桶，再注入大量不同 IPv4/IPv6(/64) 源
	if !rl.Allow("198.51.100.1") {
		t.Fatal("initial existing IP should be allowed")
	}
	rejected := 0
	for i := 0; i < 70000; i++ {
		var ip string
		if i%2 == 0 {
			ip = fmt.Sprintf("203.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		} else {
			ip = fmt.Sprintf("2001:db8:%x:%x::1", (i>>16)&0xffff, i&0xffff)
		}
		if !rl.Allow(ip) {
			rejected++
		}
	}
	rl.mu.Lock()
	n := len(rl.buckets)
	_, hasExisting := rl.buckets["198.51.100.1"]
	var oneOther string
	for k := range rl.buckets {
		if k != "198.51.100.1" {
			oneOther = k
			break
		}
	}
	rl.mu.Unlock()
	if n > 65536 {
		t.Fatalf("RateLimiter.buckets grew unbounded: len=%d > 65536 (rejected=%d)", n, rejected)
	}
	if !hasExisting || rejected == 0 {
		t.Fatalf("expected existing bucket preserved (%v) and excess rejected (%d)", hasExisting, rejected)
	}
	// 满容量后若有旧桶过期（>5m）且过清扫冷却期，新键触发清理并放行，且已有的活跃桶不被挤出
	rl.mu.Lock()
	rl.buckets[oneOther].lastTime = time.Now().Add(-6 * time.Minute)
	rl.mu.Unlock()
	rl.lastSweepUnix.Store(0)
	if !rl.Allow("203.0.113.99") || !rl.Allow("198.51.100.1") {
		t.Fatal("expected sweep to free space for new IP while keeping active existing IP")
	}
}
