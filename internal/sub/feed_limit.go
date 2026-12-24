// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"sync"
	"time"
)

// 拉取密钥错误的限速（按来源 IP，内存有界）。
const (
	feedMaxFails   = 8                // 窗口内允许的失败次数
	feedFailWindow = 15 * time.Minute // 失败计数窗口，也是锁定时长
	feedMaxEntries = 10000            // 记录表容量上限，满了先清过期再淘汰最旧
)

type feedAttempt struct {
	fails int
	first time.Time
}

type failLimiter struct {
	mu sync.Mutex
	m  map[string]*feedAttempt
}

var feedLimiter = &failLimiter{m: make(map[string]*feedAttempt)}

// blocked 返回仍需等待的时间；0 表示放行。
func (l *failLimiter) blocked(key string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	a, ok := l.m[key]
	if !ok {
		return 0
	}
	if now.Sub(a.first) >= feedFailWindow {
		delete(l.m, key)
		return 0
	}
	if a.fails >= feedMaxFails {
		return a.first.Add(feedFailWindow).Sub(now)
	}
	return 0
}

func (l *failLimiter) fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a, ok := l.m[key]
	if ok && now.Sub(a.first) >= feedFailWindow {
		ok = false
	}
	if !ok {
		if len(l.m) >= feedMaxEntries {
			l.evictLocked(now)
		}
		l.m[key] = &feedAttempt{fails: 1, first: now}
		return
	}
	a.fails++
}

// evictLocked 先清过期项；仍满则淘汰窗口起点最早的一项，保证表有界。
func (l *failLimiter) evictLocked(now time.Time) {
	var oldestKey string
	var oldest time.Time
	for k, a := range l.m {
		if now.Sub(a.first) >= feedFailWindow {
			delete(l.m, k)
			continue
		}
		if oldestKey == "" || a.first.Before(oldest) {
			oldestKey, oldest = k, a.first
		}
	}
	if len(l.m) >= feedMaxEntries && oldestKey != "" {
		delete(l.m, oldestKey)
	}
}
