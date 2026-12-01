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
	rl.mu.Unlock()
	if n > defaultMaxRateBuckets {
		t.Fatalf("RateLimiter.buckets grew unbounded: len=%d > %d", n, defaultMaxRateBuckets)
	}
	// 表满也**不能**拒绝新的合法客户端：Allow 在鉴权前被调用，源地址可伪造，拒新键等于拒绝服务。
	if rejected != 0 {
		t.Fatalf("表满后新键被拒绝 %d 次；应淘汰旧桶而不是拒绝", rejected)
	}
	if !rl.Allow("198.51.100.77") {
		t.Fatal("满表后全新的合法 IP 必须仍被放行")
	}
	// 空闲超过 1 秒的桶令牌已回满，满表时优先被清掉；仍活跃的桶保留限速状态。
	rl.Allow("198.51.100.1") // 填表过程中它可能已被淘汰；确保它在表里
	rl.mu.Lock()
	for _, b := range rl.buckets {
		b.lastTime = time.Now().Add(-2 * time.Second)
	}
	rl.buckets["198.51.100.1"].lastTime = time.Now()
	rl.buckets["198.51.100.1"].tokens = 0
	rl.lastFullSweep = time.Time{}
	rl.mu.Unlock()
	if !rl.Allow("203.0.113.99") {
		t.Fatal("满表后新键应放行")
	}
	rl.mu.Lock()
	b, kept := rl.buckets["198.51.100.1"]
	size := len(rl.buckets)
	rl.mu.Unlock()
	if !kept || b.tokens >= 1 {
		t.Fatalf("活跃的被限速桶不应被淘汰或重置: kept=%v", kept)
	}
	if size > defaultMaxRateBuckets {
		t.Fatalf("清理后仍超上限: %d", size)
	}
}
