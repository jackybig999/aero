// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"testing/synctest"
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

// 回归（E1 建议 3）：经代理出站的拨号同样受全局信号量约束（原先绕过上限）。
func TestDialGuardProxyDialHonorsGlobalSemaphore(t *testing.T) {
	dg := NewDialGuard(1)
	defer dg.Close()
	dg.AllowLocal = true
	dg.SetWarpProxy("127.0.0.1:59996", true)
	dg.sem <- struct{}{} // 占满唯一的拨号名额
	defer func() { <-dg.sem }()
	_, err := dg.DialTimeout("tcp", "chatgpt.com:443", 100*time.Millisecond)
	if !errors.Is(err, errDialQueueFull) {
		t.Fatalf("proxy dial with full semaphore = %v, want errDialQueueFull", err)
	}
}

// 回归：令牌不足时按欠账排队，长期速率等于 rate（以前清零后整额重试，速率只剩一小部分）。
// 用 synctest 的虚拟时钟，结果确定。
func TestBandwidthLimiterSustainedRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rate = 200_000 // 200KB/s，突发 400KB
		l := NewBandwidthLimiter(rate)
		start := time.Now()
		const chunk, total = 16 * 1024, 3_000_000
		// 虚拟超时：算法退化时以 DeadlineExceeded 快速失败，而不是卡到 go test 超时
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for sent := 0; sent < total; sent += chunk {
			if err := l.TakeContext(ctx, "u", chunk); err != nil {
				t.Fatalf("已发送 %d 字节后失败：%v", sent, err)
			}
		}
		// 突发 400KB 之后按 rate 放行：理想耗时 (total-burst)/rate ≈ 13s
		elapsed := time.Since(start).Seconds()
		want := float64(total-2*rate) / rate
		if elapsed < want*0.9 || elapsed > want*1.15 {
			t.Fatalf("发送 %d 字节耗时 %.1fs，期望约 %.1fs（rate=%d）", total, elapsed, want, rate)
		}
	})
}

// 回归：仍有欠账的桶不能被清扫删除（否则后来者拿到满额突发），取消的调用退还额度。
func TestBandwidthLimiterDebtSurvivesSweepAndCancelRefunds(t *testing.T) {
	l := NewBandwidthLimiter(1000)  // 突发 2000
	l.tryTake("debtor", 2000+30000) // 欠账 30000 字节 = 30 秒
	l.mu.Lock()
	l.buckets["debtor"].last = time.Now().Add(-10 * time.Second) // 空闲 10 秒仍欠账
	l.lastSweep = time.Time{}
	l.mu.Unlock()
	l.tryTake("newcomer", 1) // 新建桶触发清扫
	l.mu.Lock()
	_, kept := l.buckets["debtor"]
	l.mu.Unlock()
	if !kept {
		t.Fatal("仍有欠账的桶被清扫删除")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	l.mu.Lock()
	before := l.buckets["newcomer"].tokens
	l.mu.Unlock()
	if err := l.TakeContext(ctx, "newcomer", 5000); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	l.mu.Lock()
	after := l.buckets["newcomer"].tokens
	l.mu.Unlock()
	if after < before-1 { // 允许一次微小的补充误差
		t.Fatalf("取消后额度未退还：before=%.0f after=%.0f", before, after)
	}
}
