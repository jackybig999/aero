// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

// 回归（E1 建议 2）：空闲的带宽桶要被清扫，表不能随 token 轮换无限增长。
func TestBandwidthLimiterSweepsIdleBuckets(t *testing.T) {
	l := NewBandwidthLimiter(1000)
	stale := time.Now().Add(-time.Hour)
	l.mu.Lock()
	for i := 0; i < 500; i++ {
		l.buckets["old-"+strconv.Itoa(i)] = &bandwidthBucket{tokens: 0, last: stale}
	}
	l.mu.Unlock()
	if d := l.tryTake("fresh", 10); d != 0 {
		t.Fatalf("fresh token should not wait, got %v", d)
	}
	l.mu.Lock()
	n := len(l.buckets)
	l.mu.Unlock()
	if n != 1 {
		t.Fatalf("buckets after sweep = %d, want 1 (stale ones removed)", n)
	}
}

// 回归（E1 建议 2）：全部活跃时也有容量上限。
func TestBandwidthLimiterBucketCap(t *testing.T) {
	l := NewBandwidthLimiter(1000)
	l.maxBuckets = 16
	for i := 0; i < 200; i++ {
		l.tryTake("tok-"+strconv.Itoa(i), 1)
	}
	l.mu.Lock()
	n := len(l.buckets)
	l.mu.Unlock()
	if n > 16 {
		t.Fatalf("buckets = %d, exceeds cap 16", n)
	}
	// 表满时新 token 照样拿到突发额度：保护性上限只淘汰旧桶，不得拒绝或卡住合法 token
	if wait := l.tryTake("tok-new-at-cap", 1000); wait != 0 {
		t.Fatalf("new token at capacity waited %v, want immediate", wait)
	}
}

// 回归（E1 建议 3）：WARP 拨号同样受全局信号量约束（原先绕过上限）。
func TestDialGuardWarpDialHonorsGlobalSemaphore(t *testing.T) {
	dg := NewDialGuard(1)
	defer dg.Close()
	dg.AllowLocal = true
	dg.SetWarpProxy("127.0.0.1:59996", true)
	dg.sem <- struct{}{} // 占满唯一的拨号名额
	defer func() { <-dg.sem }()
	_, err := dg.DialTimeout("tcp", "chatgpt.com:443", 100*time.Millisecond)
	if !errors.Is(err, errDialQueueFull) {
		t.Fatalf("WARP dial with full semaphore = %v, want errDialQueueFull", err)
	}
}
