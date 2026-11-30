// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"fmt"
	"testing"
	"time"
)

func TestIPBucketKey(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"203.0.113.7", "203.0.113.7"},
		{"::ffff:203.0.113.7", "203.0.113.7"}, // v4-mapped 与 IPv4 是同一主机
		{"2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:2::/64"},
		{"2001:db8:1:2::1", "2001:db8:1:2::/64"},
		{"2001:db8:1:3::1", "2001:db8:1:3::/64"},
		{"fe80::1%eth0", "fe80::/64"}, // 去掉 zone
		{"not-an-ip", "not-an-ip"},    // 解析失败原样返回
		{"", ""},
	} {
		if got := ipBucketKey(c.in); got != c.want {
			t.Errorf("ipBucketKey(%q)=%q, want %q", c.in, got, c.want)
		}
	}
}

// 同一 /64 内换地址不能绕过封禁：失败次数合并计算，封禁对整个 /64 生效；其他 /64 不受影响。
func TestAuthJailAggregatesIPv6Prefix(t *testing.T) {
	j := NewAuthFailureJail()
	t.Cleanup(j.Close)
	for i := 0; i < 5; i++ {
		j.RecordFailure(fmt.Sprintf("2001:db8:1:2::%x", i+1)) // 每次换一个地址
	}
	if !j.IsBanned("2001:db8:1:2::ffff") {
		t.Fatal("同一 /64 内换地址的 5 次失败应触发封禁（对整个 /64）")
	}
	if j.IsBanned("2001:db8:1:3::1") {
		t.Fatal("其他 /64 不应受影响")
	}
	// IPv4 仍按单个地址计数。
	for i := 0; i < 4; i++ {
		j.RecordFailure("198.51.100.1")
	}
	if j.IsBanned("198.51.100.1") || j.IsBanned("198.51.100.2") {
		t.Fatal("IPv4 4 次失败不应封禁，也不应影响相邻地址")
	}
}

// 填表攻击：一个 /64 内的海量地址只占一条记录，不会把 1 万条的表填满而使其他来源的封禁失效。
func TestAuthJailIPv6FloodDoesNotFillTable(t *testing.T) {
	j := NewAuthFailureJail()
	t.Cleanup(j.Close)
	for i := 0; i < maxJailEntries+500; i++ {
		j.RecordFailure(fmt.Sprintf("2001:db8:ffff:ffff::%x:%x", i>>16, i&0xffff))
	}
	j.mu.RLock()
	n := len(j.records)
	j.mu.RUnlock()
	if n != 1 {
		t.Fatalf("同一 /64 的 %d 个地址应只占 1 条记录，实际 %d", maxJailEntries+500, n)
	}
	// 表里还有空间：其他来源的失败仍被记录并能被封禁。
	for i := 0; i < 5; i++ {
		j.RecordFailure("203.0.113.9")
	}
	if !j.IsBanned("203.0.113.9") {
		t.Fatal("洪泛之后其他来源仍应能被封禁")
	}
}

// 连接限速同样按 /64 共用一个桶。
func TestRateLimiterSharesIPv6Prefix(t *testing.T) {
	rl := NewRateLimiter(3) // 每秒 3 个
	allowed := 0
	for i := 0; i < 10; i++ {
		if rl.Allow(fmt.Sprintf("2001:db8:5:5::%x", i+1)) { // 同一 /64 内换地址
			allowed++
		}
	}
	if allowed != 3 {
		t.Fatalf("同一 /64 共用一个桶，应放行 3 个，实际 %d", allowed)
	}
	if !rl.Allow("2001:db8:5:6::1") {
		t.Fatal("其他 /64 有自己的桶")
	}
}

// 失败表被活跃条目填满时：新来源的失败仍要被记录并能被封禁（淘汰最久没活动的未封禁条目），
// 既不能“满了就不记录”（调用方只看 IsBanned，新来源永远不会被封 = 放行），也不能一律拒绝新来源。
func TestAuthJailFullTableStillBansNewSource(t *testing.T) {
	j := NewAuthFailureJail()
	t.Cleanup(j.Close)
	now := time.Now()
	j.mu.Lock()
	for i := 0; i < maxJailEntries; i++ {
		// lastActive 依次递增：10.0.0.0 最旧。
		j.records[fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff)] = &jailEntry{failures: 1, firstFail: now, lastActive: now.Add(time.Duration(i) * time.Millisecond)}
	}
	j.mu.Unlock()
	for i := 0; i < 5; i++ {
		j.RecordFailure("203.0.113.77")
	}
	if !j.IsBanned("203.0.113.77") {
		t.Fatal("表满后新来源连续失败 5 次仍必须被封禁")
	}
	j.mu.RLock()
	n := len(j.records)
	_, oldestStillThere := j.records["10.0.0.0"]
	j.mu.RUnlock()
	if n > maxJailEntries {
		t.Fatalf("表不能超过上限: %d", n)
	}
	if oldestStillThere {
		t.Fatal("应淘汰最久没活动的未封禁条目")
	}
}

// 全表都在封禁中：淘汰封禁最早到期的，新来源照样能被记录。
func TestAuthJailFullTableAllBannedEvictsEarliestExpiry(t *testing.T) {
	j := NewAuthFailureJail()
	t.Cleanup(j.Close)
	now := time.Now()
	j.mu.Lock()
	for i := 0; i < maxJailEntries; i++ {
		j.records[fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff)] = &jailEntry{failures: 5, firstFail: now, lastActive: now, banUntil: now.Add(time.Hour + time.Duration(i)*time.Second)}
	}
	j.mu.Unlock()
	for i := 0; i < 5; i++ {
		j.RecordFailure("203.0.113.78")
	}
	if !j.IsBanned("203.0.113.78") {
		t.Fatal("全表封禁时新来源仍应被记录并封禁")
	}
	if j.IsBanned("10.0.0.0") {
		t.Fatal("应淘汰封禁最早到期的条目")
	}
}
