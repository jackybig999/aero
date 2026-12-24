// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"crypto/sha256"
	"slices"
	"strings"
	"sync"
	"time"
)

type jailEntry struct {
	failures   int
	firstFail  time.Time
	banUntil   time.Time
	lastActive time.Time
	seen       [][32]byte // 本窗口内已计过的错误凭据摘要（到 5 个即封禁，不会更多）
}

func (e *jailEntry) remember(cred *[32]byte) {
	if cred != nil {
		e.seen = append(e.seen, *cred)
	}
}

// AuthFailureJail tracks failed authentications and bans abusing IPs.
type AuthFailureJail struct {
	mu      sync.RWMutex
	records map[string]*jailEntry
	stopCh  chan struct{}
}

// NewAuthFailureJail creates and starts a new AuthFailureJail.
func NewAuthFailureJail() *AuthFailureJail {
	j := &AuthFailureJail{
		records: make(map[string]*jailEntry),
		stopCh:  make(chan struct{}),
	}
	go j.cleanupLoop()
	return j
}

const maxJailEntries = 10000

// RecordFailure records an authentication failure for ip.
// If an IP fails 5 times within 1 minute, it is banned for 15 minutes.
// Returns true if the IP is currently banned.
func (j *AuthFailureJail) RecordFailure(ip string) bool { return j.record(ip, nil) }

// RecordBearer 记录一次错误的管理面 Bearer。控制台会话 token（v1.载荷.签名）在窗口内同一个值只计一次：
// 重装节点后浏览器里留着的旧登录态会被页面的几个请求同时重发，逐次计数会把管理员整个 IP 封掉。
// 其余凭据（管理密钥等）照旧每次都计；换着值猜同样封禁。
func (j *AuthFailureJail) RecordBearer(ip, token string) bool {
	if !strings.HasPrefix(token, "v1.") || strings.Count(token, ".") != 2 {
		return j.record(ip, nil)
	}
	sum := sha256.Sum256([]byte(token))
	return j.record(ip, &sum)
}

func (j *AuthFailureJail) record(ip string, cred *[32]byte) bool {
	if ip == "" {
		return false
	}
	ip = ipBucketKey(ip)
	j.mu.Lock()
	defer j.mu.Unlock()

	now := time.Now()

	entry, ok := j.records[ip]
	if !ok {
		// 只有新增来源才需要腾位置（已有记录的来源继续累加失败次数，不能触发淘汰，更不能淘汰自己）。
		// 内存硬顶限制：满了先清理过期条目 (SEC-09)。
		if len(j.records) >= maxJailEntries {
			for k, v := range j.records {
				if now.After(v.banUntil) && now.Sub(v.lastActive) > time.Minute {
					delete(j.records, k)
				}
				if len(j.records) < maxJailEntries*3/4 {
					break
				}
			}
		}
		if len(j.records) >= maxJailEntries {
			// 表仍满（没有过期条目）：淘汰最久没有活动、且当前未被封禁的条目，腾出位置记录新来源。
			// 不能“满了就不记录”：调用方只靠 IsBanned 判断封禁，新来源不进表就永远不会被封（等于放行，§7.5）；
			// 也不能一律拒绝新来源（拒绝服务）。
			j.evictOldestLocked(now)
		}
		j.records[ip] = &jailEntry{
			failures:   1,
			firstFail:  now,
			lastActive: now,
		}
		j.records[ip].remember(cred)
		return false
	}

	entry.lastActive = now

	// If already banned and ban has not expired
	if now.Before(entry.banUntil) {
		return true
	}

	// If previous failure window expired (> 1 minute), reset window
	if now.Sub(entry.firstFail) > time.Minute {
		entry.failures = 1
		entry.firstFail = now
		entry.seen = nil
		entry.remember(cred)
		return false
	}

	if cred != nil && slices.Contains(entry.seen, *cred) {
		return false
	}
	entry.remember(cred)
	entry.failures++
	if entry.failures >= 5 {
		entry.banUntil = now.Add(15 * time.Minute)
		return true
	}

	return false
}

// evictOldestLocked 淘汰一条记录：优先淘汰最久没有活动且未被封禁的；全表都在封禁中时淘汰封禁最早到期的。调用者须持有 j.mu。
func (j *AuthFailureJail) evictOldestLocked(now time.Time) {
	var victim string
	var victimActive time.Time
	for k, v := range j.records {
		if now.Before(v.banUntil) {
			continue
		}
		if victim == "" || v.lastActive.Before(victimActive) {
			victim, victimActive = k, v.lastActive
		}
	}
	if victim == "" {
		var earliest time.Time
		for k, v := range j.records {
			if victim == "" || v.banUntil.Before(earliest) {
				victim, earliest = k, v.banUntil
			}
		}
	}
	if victim != "" {
		delete(j.records, victim)
	}
}

// IsBanned returns true if the IP is currently banned.
func (j *AuthFailureJail) IsBanned(ip string) bool {
	if ip == "" {
		return false
	}
	ip = ipBucketKey(ip)
	j.mu.RLock()
	defer j.mu.RUnlock()

	entry, ok := j.records[ip]
	if !ok {
		return false
	}
	return time.Now().Before(entry.banUntil)
}

// cleanupLoop periodically sweeps stale and expired entries every 3 minutes.
func (j *AuthFailureJail) cleanupLoop() {
	ticker := time.NewTicker(3 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-j.stopCh:
			return
		case <-ticker.C:
			j.mu.Lock()
			now := time.Now()
			for ip, entry := range j.records {
				if now.After(entry.banUntil) && now.Sub(entry.lastActive) > 10*time.Minute {
					delete(j.records, ip)
				}
			}
			j.mu.Unlock()
		}
	}
}

// Close gracefully stops the cleanup loop.
func (j *AuthFailureJail) Close() {
	j.mu.Lock()
	defer j.mu.Unlock()
	select {
	case <-j.stopCh:
	default:
		close(j.stopCh)
	}
}
