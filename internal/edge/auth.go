// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2025 Aero AI System

package edge

import (
	"crypto/rand"
	"errors"
	"fmt"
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
// 2. Token Persistence Store（节点库 users.db 的 tokens 表；原 tokens.json）
// ==========================================

// TokenRecord 是旧 tokens.json 里的一条记录（只用于一次性迁移与 List 的返回值）。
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

// errTokenClassConflict 表示 token 已以另一类（用户/非用户）登记：同一个 token 字符串不能既是用户 token 又是引导 token。
var errTokenClassConflict = errors.New("token already registered as a different kind (user vs owner)")

// TokenStore 把非用户 token 持久化到 users.db 的 tokens 表，并与 Validator 同步。
//
// 归属规则（2a-2）：标签以 "user:" 开头的是用户 token——它们**只在内存里**，由 users.token 推导（启动时
// syncUserTokensFromSubs、运行时控制台与管理接口登记），**不写入 tokens 表**，所以不会与用户库里的 token 出现两份。
// 其余（"default" 引导 token 等）持久化。同一个 token 字符串不允许在两类之间切换（errTokenClassConflict），
// 冲突时以非用户（节点主人）token 为准、用户那一侧被拒绝并记日志。
type TokenStore struct {
	mu     sync.Mutex
	ndb    *nodeDB
	ownsDB bool // true 表示 Close 时关闭 ndb（自己打开的）；共享的由创建者关闭
	v      *Validator
}

// OpenTokenStore 打开 dir/users.db 自己的一个连接（并迁移旧 tokens.json）。生产路径用 openTokenStoreOn 共享同一个库连接。
func OpenTokenStore(dir string, v *Validator) (*TokenStore, error) {
	ndb, err := openNodeDB(dir)
	if err != nil {
		return nil, err
	}
	s, err := openTokenStoreOn(ndb, dir, v)
	if err != nil {
		_ = ndb.Close()
		return nil, err
	}
	s.ownsDB = true
	return s, nil
}

func openTokenStoreOn(ndb *nodeDB, dir string, v *Validator) (*TokenStore, error) {
	if _, _, err := ndb.importLegacyTokens(dir, filepath.Join(dir, "tokens.json")); err != nil {
		return nil, fmt.Errorf("migrate tokens: %w", err)
	}
	s := &TokenStore{ndb: ndb, v: v}
	if err := s.loadInto(); err != nil {
		return nil, err
	}
	return s, nil
}

// Close 关闭自己打开的库连接。
func (s *TokenStore) Close() error {
	if s == nil || !s.ownsDB {
		return nil
	}
	return s.ndb.Close()
}

// Reload 重新读取库里的非用户 token，原子替换 Validator 中的非用户部分；内存里的用户 token 原样保留
// （它们由用户库推导，不在 tokens 表里）。读取失败时返回错误并保留原有 token；不存在“全部失效”的窗口。
func (s *TokenStore) Reload() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tokens, err := s.ndb.loadTokens(time.Now())
	if err != nil {
		return 0, err
	}
	for _, t := range s.v.ListTokens() {
		if _, dup := tokens[t.Token]; !dup && isUserLabel(t.Label) {
			info := t
			tokens[t.Token] = &info
		}
	}
	s.v.replaceTokens(tokens)
	return s.v.Count(), nil
}

// loadInto 启动时把库里的非用户 token 并入 Validator（不清除已有 token）。
func (s *TokenStore) loadInto() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tokens, err := s.ndb.loadTokens(time.Now())
	if err != nil {
		return err
	}
	s.v.mergeTokens(tokens)
	return nil
}

// persistLocked 把 token 当前在校验器里的登记写库（仅非用户 token；用户 token 不落盘）。
func (s *TokenStore) persistLocked(token string) error {
	info := s.v.snapshotToken(token)
	if info == nil || isUserLabel(info.Label) {
		return nil
	}
	return s.ndb.putToken(*info)
}

// checkClassLocked 拒绝把已登记的 token 改成另一类。
func (s *TokenStore) checkClassLocked(token, label string) error {
	if prev := s.v.snapshotToken(token); prev != nil && isUserLabel(prev.Label) != isUserLabel(label) {
		return errTokenClassConflict
	}
	return nil
}

// HasOwnerToken 报告 token 是否已作为非用户（节点主人）token 登记；管理接口据此在写入用户前拒绝与其相同的 token。
func (s *TokenStore) HasOwnerToken(token string) bool {
	info := s.v.snapshotToken(token)
	return info != nil && !isUserLabel(info.Label)
}

// Ensure makes sure a token exists and persists it (non-user tokens only)
func (s *TokenStore) Ensure(token, label string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkClassLocked(token, label); err != nil {
		return err
	}
	prev := s.v.snapshotToken(token)
	if !s.v.Validate(token) {
		s.v.AddToken(token, label, ttl)
	}
	if err := s.persistLocked(token); err != nil {
		s.v.restoreToken(token, prev) // 落库失败回滚内存，避免内存与库分叉
		return err
	}
	return nil
}

// Add adds a new token and persists it (non-user tokens only)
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
	if err := s.checkClassLocked(token, label); err != nil {
		return err
	}
	prev := s.v.snapshotToken(token)
	s.v.AddToken(token, label, ttl)
	if err := s.persistLocked(token); err != nil {
		s.v.restoreToken(token, prev) // 落库失败回滚内存，避免内存与库分叉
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

// MountUserToken 按订阅到期时间挂载或移除用户 token：expireAt<=0 不限期（100 年有效期，与创建时一致）；已到期则移除（在线会话由执行器断开）。
// 重复调用即更新有效期与标签（用户 token 不落库，只改内存）。
func (s *TokenStore) MountUserToken(token, label string, expireAt int64) error {
	now := time.Now()
	if expireAt > 0 && expireAt <= now.Unix() {
		s.RemoveUser(token)
		return nil
	}
	ttl := 100 * 365 * 24 * time.Hour
	if expireAt > 0 {
		ttl = time.Unix(expireAt, 0).Sub(now)
	}
	_, err := s.AddReturn(token, label, ttl)
	return err
}

// Remove removes a token (and its row if it is a non-user token)
func (s *TokenStore) Remove(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.v.snapshotToken(token)
	s.v.RemoveToken(token)
	if prev != nil && isUserLabel(prev.Label) {
		return nil // 用户 token 不在 tokens 表里
	}
	if err := s.ndb.deleteToken(token); err != nil {
		s.v.restoreToken(token, prev) // 落库失败回滚：token 仍然有效且与库一致，调用方据错误决定是否继续
		return err
	}
	return nil
}

// RemoveUser 撤销一个**用户** token（只在内存里，用户 token 不落库，所以不会失败）。token 若是以非用户类别登记的
// （例如与引导 token 重名的字符串），不动它——删除用户不能连带撤销节点主人的 token。
func (s *TokenStore) RemoveUser(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev := s.v.snapshotToken(token); prev != nil && isUserLabel(prev.Label) {
		s.v.RemoveToken(token)
	}
}

// List returns the tokens currently registered in the validator (user and non-user)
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

// Path returns the node db file path (tokens used to live in tokens.json)
func (s *TokenStore) Path() string { return s.ndb.path }
