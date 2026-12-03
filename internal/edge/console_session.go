// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	consoleSessionKeyFile = "console_session.key"
	consoleSessionTTL     = 30 * 24 * time.Hour
	loginRateMax          = 10
	loginRateWindow       = time.Minute
	loginRateCap          = 4096
	// consoleSessionSkew 是 iat 落在未来、exp 超过 TTL 时允许的时钟误差；超出视为异常 token。
	consoleSessionSkew = 5 * time.Minute
)

type consoleSessionPayload struct {
	U   string `json:"u"`
	E   int64  `json:"e"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
}

// ConsoleSessions 管理控制台无状态 HMAC-SHA256 会话 token。
type ConsoleSessions struct {
	key      []byte
	accounts AdminAccountStore
	now      func() time.Time
}

// NewConsoleSessions 读取或排他创建 <dataDir>/console_session.key（32 字节，0600）。
func NewConsoleSessions(dataDir string, accounts AdminAccountStore) (*ConsoleSessions, error) {
	if dataDir == "" {
		return nil, errors.New("empty data dir")
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir session dir: %w", err)
	}
	keyPath := filepath.Join(dataDir, consoleSessionKeyFile)
	key, err := loadOrCreateSessionKey(keyPath)
	if err != nil {
		return nil, err
	}
	return &ConsoleSessions{key: key, accounts: accounts, now: time.Now}, nil
}

func loadOrCreateSessionKey(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil {
		if len(b) != 32 {
			return nil, fmt.Errorf("invalid session key length %d", len(b))
		}
		return b, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read session key: %w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("rand session key: %w", err)
	}
	if err := writeFileExclusive(path, key, 0o600); err != nil {
		if errors.Is(err, os.ErrExist) {
			b, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil, fmt.Errorf("read session key: %w", rerr)
			}
			if len(b) != 32 {
				return nil, fmt.Errorf("invalid session key length %d", len(b))
			}
			return b, nil
		}
		return nil, fmt.Errorf("create session key: %w", err)
	}
	return key, nil
}

// Issue 为指定管理员账号签发有效期 30 天的会话 token。
func (s *ConsoleSessions) Issue(account AdminAccount) (string, time.Time, error) {
	if s == nil || len(s.key) != 32 {
		return "", time.Time{}, errors.New("session signer not initialized")
	}
	now := s.now().UTC()
	exp := now.Add(consoleSessionTTL)
	raw, err := json.Marshal(consoleSessionPayload{
		U: account.Username, E: account.Epoch, Iat: now.Unix(), Exp: exp.Unix(),
	})
	if err != nil {
		return "", time.Time{}, fmt.Errorf("marshal session: %w", err)
	}
	body := "v1." + base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write([]byte(body))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return body + "." + sig, exp, nil
}

// sessionState 区分“没通过校验”的两种情形：无效（伪造、格式错）与过期/失效（签名是我们签的，但已过期、改过密码或账号不在）。
type sessionState int

const (
	sessionInvalid sessionState = iota
	sessionStale
	sessionValid
)

// Verify 校验会话 token（HMAC、有效期、用户名与 epoch）；剩余不足一半时返回续期 token。
func (s *ConsoleSessions) Verify(token string) (AdminAccount, string, bool) {
	acct, renewed, st := s.check(token)
	return acct, renewed, st == sessionValid
}

// check 同 Verify，但区分 sessionStale：只有持有本节点签名密钥签出的 token 才可能得到 stale，
// 调用方据此向“曾经登录过的人”返回可识别的 401，而其余未鉴权请求仍只看到伪装站（BASELINE #9）。
func (s *ConsoleSessions) check(token string) (AdminAccount, string, sessionState) {
	if s == nil || len(s.key) != 32 || s.accounts == nil {
		return AdminAccount{}, "", sessionInvalid
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "v1" {
		return AdminAccount{}, "", sessionInvalid
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return AdminAccount{}, "", sessionInvalid
	}
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return AdminAccount{}, "", sessionInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return AdminAccount{}, "", sessionInvalid
	}
	var p consoleSessionPayload
	if err := json.Unmarshal(raw, &p); err != nil || p.U == "" || p.E < 1 {
		return AdminAccount{}, "", sessionInvalid
	}
	now := s.now().UTC()
	if now.Unix() >= p.Exp {
		return AdminAccount{}, "", sessionStale
	}
	// 本节点签名但时间字段异常（时钟回拨、签发逻辑缺陷）：iat 在未来或 exp 远超 TTL 都不接受，要求重新登录
	if p.Iat > now.Add(consoleSessionSkew).Unix() || p.Exp > now.Add(consoleSessionTTL+consoleSessionSkew).Unix() {
		return AdminAccount{}, "", sessionStale
	}
	acct, err := s.accounts.Load()
	if err != nil || subtle.ConstantTimeCompare([]byte(acct.Username), []byte(p.U)) != 1 || acct.Epoch != p.E {
		return AdminAccount{}, "", sessionStale
	}
	var renewed string
	if time.Unix(p.Exp, 0).Sub(now) < consoleSessionTTL/2 {
		if tok, _, ierr := s.Issue(acct); ierr == nil {
			renewed = tok
		}
	}
	return acct, renewed, sessionValid
}

type loginRateEntry struct {
	count       int
	windowStart time.Time
	lastSeen    time.Time
}

type loginRateLimiter struct {
	mu      sync.Mutex
	entries map[string]*loginRateEntry
}

func newLoginRateLimiter() *loginRateLimiter {
	return &loginRateLimiter{entries: make(map[string]*loginRateEntry)}
}

func (l *loginRateLimiter) allow(ip string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.entries[ip]; ok {
		if now.Sub(e.windowStart) >= loginRateWindow {
			e.windowStart, e.count, e.lastSeen = now, 1, now
			return true, 0
		}
		e.lastSeen = now
		if e.count >= loginRateMax {
			rem := int(math.Ceil((loginRateWindow - now.Sub(e.windowStart)).Seconds()))
			if rem < 1 {
				rem = 1
			}
			return false, rem
		}
		e.count++
		return true, 0
	}
	if len(l.entries) >= loginRateCap {
		for k, v := range l.entries {
			if now.Sub(v.lastSeen) >= loginRateWindow {
				delete(l.entries, k)
			}
		}
		if len(l.entries) >= loginRateCap {
			var oldKey string
			var oldTime time.Time
			for k, v := range l.entries {
				if oldKey == "" || v.lastSeen.Before(oldTime) {
					oldKey, oldTime = k, v.lastSeen
				}
			}
			if oldKey != "" {
				delete(l.entries, oldKey)
			}
		}
	}
	l.entries[ip] = &loginRateEntry{count: 1, windowStart: now, lastSeen: now}
	return true, 0
}
