// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2025 Aero AI System

package edge

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ==========================================
// 1. Token Validator
// ==========================================

// TokenInfo holds in-memory metadata for a token
type TokenInfo struct {
	Token     string    `json:"token"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Label     string    `json:"label"`
}

// Validator 保存有效 token 及其到期时间。防重放由 TLS 提供；不再维护 nonce 表
// （C3 §5，审查 P0-8：全局 nonce 表可被单个用户耗尽）。
type Validator struct {
	mu     sync.RWMutex
	tokens map[string]*TokenInfo
}

// NewValidator 创建空的 Validator。
func NewValidator() *Validator {
	return &Validator{tokens: make(map[string]*TokenInfo)}
}

// AddToken registers a token in memory
func (v *Validator) AddToken(token string, label string, ttl time.Duration) {
	v.mu.Lock()
	defer v.mu.Unlock()

	now := time.Now()
	v.tokens[token] = &TokenInfo{
		Token:     token,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
		Label:     label,
	}
}

// Validate checks whether token exists and has not expired
func (v *Validator) Validate(token string) bool {
	v.mu.RLock()
	info, ok := v.tokens[token]
	v.mu.RUnlock()

	if !ok {
		return false
	}

	return time.Now().Before(info.ExpiresAt)
}

// IsOwnerToken 报告 token 是否是未过期的“节点主人”token（管理员订阅/引导 token）：在校验器里，且标签不是用户订阅的
// "user:" 前缀（控制台与远程管理接口为用户创建的 token 都带这个前缀）。用于带宽公平分配里的管理员豁免（ADR-0024）；
// 这是兜底：用户 token 正常情况下有本地 uid，不会走到这里，但同步异常留下的孤儿用户 token 也不能因此永久不限速。
func (v *Validator) IsOwnerToken(token string) bool {
	v.mu.RLock()
	info, ok := v.tokens[token]
	v.mu.RUnlock()
	return ok && time.Now().Before(info.ExpiresAt) && !strings.HasPrefix(info.Label, "user:")
}

// Lookup 区分“不存在”与“已过期”：过期的已知 token 返回 known=true、valid=false（不计入失败封禁，C1 §7）。
func (v *Validator) Lookup(token string) (known, valid bool) {
	v.mu.RLock()
	info, ok := v.tokens[token]
	v.mu.RUnlock()
	if !ok {
		return false, false
	}
	return true, time.Now().Before(info.ExpiresAt)
}

// RemoveToken removes token from in-memory validator
func (v *Validator) RemoveToken(token string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.tokens, token)
}

// snapshotToken 返回某个 token 当前登记的副本（不存在返回 nil），供落盘失败时回滚。
func (v *Validator) snapshotToken(token string) *TokenInfo {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if info, ok := v.tokens[token]; ok {
		cp := *info
		return &cp
	}
	return nil
}

// restoreToken 把 token 恢复为 prev；prev 为 nil 表示原来不存在，需删除。
func (v *Validator) restoreToken(token string, prev *TokenInfo) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if prev == nil {
		delete(v.tokens, token)
		return
	}
	v.tokens[token] = prev
}

// replaceTokens 原子替换全部 token（Reload 使用）。
func (v *Validator) replaceTokens(tokens map[string]*TokenInfo) {
	v.mu.Lock()
	v.tokens = tokens
	v.mu.Unlock()
}

// mergeTokens 把 tokens 并入现有集合，同名覆盖。
func (v *Validator) mergeTokens(tokens map[string]*TokenInfo) {
	v.mu.Lock()
	for k, info := range tokens {
		v.tokens[k] = info
	}
	v.mu.Unlock()
}

// Count returns number of active tokens
func (v *Validator) Count() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.tokens)
}

// ListTokens returns snapshot of in-memory tokens
func (v *Validator) ListTokens() []TokenInfo {
	v.mu.RLock()
	defer v.mu.RUnlock()

	list := make([]TokenInfo, 0, len(v.tokens))
	for _, info := range v.tokens {
		list = append(list, *info)
	}
	return list
}

// GenerateToken generates random 32-byte (256-bit entropy) hex token prefixed with aero_
func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("read crypto random bytes: %w", err)
	}
	return fmt.Sprintf("aero_%x", b), nil
}

// ==========================================
// 2. Token Persistence Store (tokens.json)
// ==========================================

// TokenRecord represents a persisted token entry
type TokenRecord struct {
	Token     string    `json:"token"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type tokenFileDoc struct {
	Version int           `json:"version"` // schema version = 1
	Tokens  []TokenRecord `json:"tokens"`
}

// TokenStore manages tokens.json disk persistence and syncs with Validator
type TokenStore struct {
	mu   sync.Mutex
	path string
	v    *Validator
}

// OpenTokenStore initializes or loads token store from data directory
func OpenTokenStore(dir string, v *Validator) (*TokenStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &TokenStore{
		path: filepath.Join(dir, "tokens.json"),
		v:    v,
	}
	if err := s.loadInto(); err != nil {
		return nil, err
	}
	return s, nil
}

// Reload 从磁盘重载 token：完整解析成功后原子替换 Validator 中的集合。
// 解析失败时返回错误并保留原有 token；替换过程中不存在“全部失效”的窗口。
func (s *TokenStore) Reload() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tokens, err := s.readTokenFileLocked()
	if err != nil {
		return 0, err
	}
	s.v.replaceTokens(tokens)
	return s.v.Count(), nil
}

// loadInto 启动时把磁盘上的 token 并入 Validator（不清除已有 token）。
func (s *TokenStore) loadInto() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tokens, err := s.readTokenFileLocked()
	if err != nil {
		return err
	}
	s.v.mergeTokens(tokens)
	return nil
}

// readTokenFileLocked 解析 tokens.json 为新的集合；文件不存在时返回空集合。
// 已过期的 token 跳过；未设置过期时间的 token 视为一年有效（与旧行为一致）。
func (s *TokenStore) readTokenFileLocked() (map[string]*TokenInfo, error) {
	tokens := make(map[string]*TokenInfo)
	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return tokens, nil
		}
		return nil, err
	}
	var doc tokenFileDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", s.path, err)
	}
	now := time.Now()
	for _, r := range doc.Tokens {
		if r.Token == "" {
			continue
		}
		expires := r.ExpiresAt
		if expires.IsZero() {
			expires = now.Add(365 * 24 * time.Hour)
		} else if !now.Before(expires) {
			continue
		}
		created := r.CreatedAt
		if created.IsZero() {
			created = now
		}
		tokens[r.Token] = &TokenInfo{Token: r.Token, CreatedAt: created, ExpiresAt: expires, Label: r.Label}
	}
	return tokens, nil
}

func (s *TokenStore) saveLocked() error {
	list := s.v.ListTokens()
	doc := tokenFileDoc{
		Version: 1,
		Tokens:  make([]TokenRecord, 0, len(list)),
	}
	for _, t := range list {
		doc.Tokens = append(doc.Tokens, TokenRecord{
			Token:     t.Token,
			Label:     t.Label,
			CreatedAt: t.CreatedAt,
			ExpiresAt: t.ExpiresAt,
		})
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, data, 0o600)
}

// Ensure makes sure a token exists and persists it to disk
func (s *TokenStore) Ensure(token, label string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.v.snapshotToken(token)
	if !s.v.Validate(token) {
		s.v.AddToken(token, label, ttl)
	}
	if err := s.saveLocked(); err != nil {
		s.v.restoreToken(token, prev) // 落盘失败回滚内存，避免内存与磁盘分叉
		return err
	}
	return nil
}

// Add adds a new token and persists it to disk
func (s *TokenStore) Add(token, label string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if token == "" {
		var err error
		token, err = GenerateToken()
		if err != nil {
			return err
		}
	}
	if ttl <= 0 {
		ttl = 365 * 24 * time.Hour
	}
	if label == "" {
		label = "user"
	}
	prev := s.v.snapshotToken(token)
	s.v.AddToken(token, label, ttl)
	if err := s.saveLocked(); err != nil {
		s.v.restoreToken(token, prev) // 落盘失败回滚内存，避免内存与磁盘分叉
		return err
	}
	return nil
}

// AddReturn adds a new token and returns the token string
func (s *TokenStore) AddReturn(token, label string, ttl time.Duration) (string, error) {
	if token == "" {
		var err error
		token, err = GenerateToken()
		if err != nil {
			return "", err
		}
	}
	if err := s.Add(token, label, ttl); err != nil {
		return "", err
	}
	return token, nil
}

// Remove removes a token and persists to disk
func (s *TokenStore) Remove(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.v.snapshotToken(token)
	s.v.RemoveToken(token)
	if err := s.saveLocked(); err != nil {
		s.v.restoreToken(token, prev) // 落盘失败回滚：token 仍然有效且与磁盘一致，调用方据错误决定是否继续
		return err
	}
	return nil
}

// List returns all persisted tokens
func (s *TokenStore) List() []TokenRecord {
	list := s.v.ListTokens()
	out := make([]TokenRecord, 0, len(list))
	for _, t := range list {
		out = append(out, TokenRecord{
			Token:     t.Token,
			Label:     t.Label,
			CreatedAt: t.CreatedAt,
			ExpiresAt: t.ExpiresAt,
		})
	}
	return out
}

// Path returns tokens.json file path
func (s *TokenStore) Path() string { return s.path }
