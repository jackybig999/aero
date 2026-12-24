// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// AERO User Center Subsystem (Models, Crypto, Store, Service & Handler)
package sub

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var ErrInvalidCredentials = errors.New("invalid credentials")

// ErrUserNotFound：用户不存在（与数据库错误区分）。
var ErrUserNotFound = errors.New("user not found")

// ----------------------------------------------------------------------
// User Center Domain Models
// ----------------------------------------------------------------------

type User struct {
	ID            uint64          `json:"id"`
	UUID          string          `json:"uuid,omitempty"` // 专属短标识 (如 u_3fa8c1)
	Username      string          `json:"username"`
	PasswordHash  string          `json:"password_hash,omitempty"`
	Phone         string          `json:"phone,omitempty"`
	Email         string          `json:"email,omitempty"`
	Role          string          `json:"role,omitempty"`
	Status        bool            `json:"status"`
	IsStaff       bool            `json:"is_staff"`
	PlanName      string          `json:"plan_name,omitempty"`
	PlanMonths    int32           `json:"plan_months,omitempty"`
	PriceCents    int64           `json:"price_cents,omitempty"`
	SubSlug       string          `json:"sub_slug,omitempty"`
	SubToken      string          `json:"sub_token,omitempty"`
	SubTicketSeed string          `json:"sub_ticket_seed,omitempty"`
	AssignedNodes []string        `json:"assigned_nodes,omitempty"` // 旧名单（节点名或域名）；只有 AssignMode=legacy 时生效
	AssignMode    string          `json:"assign_mode,omitempty"`    // 节点分配方式，见 assign.go
	NodeID        uint64          `json:"node_id,omitempty"`        // auto/manual 时分到的节点（VPS ID）
	Subscriptions []*Subscription `json:"subscriptions,omitempty"`
	ExpireAt      time.Time       `json:"expire_at,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

func (u *User) Sanitize() *User {
	if u == nil {
		return nil
	}
	cp := *u
	cp.PasswordHash = ""
	return &cp
}

type Order struct {
	OrderNo       string     `json:"order_no"`
	UserID        uint64     `json:"user_id"`
	PlanID        uint64     `json:"plan_id"`
	PlanName      string     `json:"plan_name"`
	AssignedNodes []string   `json:"assigned_nodes"`
	AmountCents   int64      `json:"amount_cents"`
	PayChannel    string     `json:"pay_channel"`
	Status        string     `json:"status"` // pending | completed | closed | refunded | manual_review
	CreatedAt     time.Time  `json:"created_at"`
	PaidAt        *time.Time `json:"paid_at,omitempty"`
	// 下单时的套餐快照：履约、续费与退款扣回按它执行，不依赖套餐之后是否被修改或删除（PlanMonths=0 表示没有快照）
	PlanTrafficBytes int64 `json:"plan_traffic_bytes"`
	PlanMonths       int32 `json:"plan_months"`
}

type Subscription struct {
	SubID         string    `json:"sub_id"`          // e.g. sub_123lywo9x
	UserID        uint64    `json:"user_id"`         // 所属用户ID
	UserUUID      string    `json:"user_uuid"`       // 归属用户UUID
	SubSlug       string    `json:"sub_slug"`        // 订阅路径Slug: {username}{6位随机码}
	SubToken      string    `json:"sub_token"`       // 鉴权Token
	SubTicketSeed string    `json:"sub_ticket_seed"` // AES-GCM加密保护的认证种子
	PlanName      string    `json:"plan_name"`       // 关联套餐名
	AssignedNodes []string  `json:"assigned_nodes"`  // 绑定的专属节点列表
	LimitBytes    int64     `json:"limit_bytes"`     // 配额总流量 (字节)
	UsedBytes     int64     `json:"used_bytes"`      // 已使用流量 (字节)
	ExpireAt      time.Time `json:"expire_at"`       // 独立到期时间
	SwitchStatus  string    `json:"switch_status"`   // "on" / "off"
	Status        bool      `json:"status"`          // 启用状态 (true: 正常)
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type CreateUserParams struct {
	Username   string
	Password   string
	Phone      string
	Email      string
	PlanName   string
	PlanMonths int32
	PriceCents int64
	IsStaff    bool
}

type UpdateUserParams struct {
	Username      *string
	Password      *string
	Phone         *string
	Email         *string
	Status        *bool
	IsStaff       *bool
	PlanName      *string
	PlanMonths    *int32
	PriceCents    *int64
	AssignedNodes *[]string
	ExpireAt      *time.Time
}

var (
	rxUsername = regexp.MustCompile(`^[a-zA-Z0-9_]{3,32}$`)
	rxEmail    = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
)

func ValidateUsername(u string) error {
	u = strings.TrimSpace(u)
	if len(u) < 3 || len(u) > 32 {
		return errors.New("用户名长度须在3至32位之间")
	}
	if !rxUsername.MatchString(u) {
		return errors.New("用户名仅支持英文字母、数字和下划线组合")
	}
	return nil
}

func ValidateEmail(email string) error {
	email = strings.TrimSpace(email)
	if email == "" {
		return errors.New("电子邮箱为必填项")
	}
	if !rxEmail.MatchString(email) {
		return errors.New("请输入合法的电子邮箱格式")
	}
	return nil
}

const adminUsername = "admin"

func ValidatePassword(p string) error {
	p = strings.TrimSpace(p)
	if len(p) < 8 {
		return errors.New("密码长度至少为8位")
	}
	hasLetter := false
	hasDigit := false
	for _, c := range p {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasLetter = true
		} else if c >= '0' && c <= '9' {
			hasDigit = true
		}
	}
	if !hasLetter || !hasDigit {
		return errors.New("密码必须包含字母和数字的组合")
	}
	return nil
}

func GenerateUserSlug(username string) (string, error) {
	clean := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, strings.ToLower(username))
	if clean == "" {
		clean = "user"
	}
	b, err := randomBytes(3)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s%06x", clean, b), nil
}

// randReader 是订阅 slug/token/种子的熵源；测试可替换它来注入读取失败。
var randReader io.Reader = rand.Reader

// randomBytes 读取 n 个随机字节；读取失败时返回错误，绝不返回全零或部分填充的值。
func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(randReader, b); err != nil {
		return nil, fmt.Errorf("read random bytes: %w", err)
	}
	return b, nil
}

func GenerateUserToken() (string, error) {
	b, err := randomBytes(16)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func GenerateTicketSeed() (string, error) {
	b, err := randomBytes(24)
	if err != nil {
		return "", err
	}
	return "sec_" + hex.EncodeToString(b), nil
}

func DeriveNodeToken(seed, domain string) string {
	if seed == "" {
		return ""
	}
	h := sha256.New()
	h.Write([]byte(seed + ":" + strings.ToLower(strings.TrimSpace(domain))))
	return "tok_" + hex.EncodeToString(h.Sum(nil))[:24]
}

func GenerateShortUUID() (string, error) {
	b, err := randomBytes(3)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("u_%06x", b), nil
}

// ----------------------------------------------------------------------
// UserStore Interface
// ----------------------------------------------------------------------

type UserStore interface {
	CreateUser(u *User) (uint64, error)
	GetUser(id uint64) (*User, error)
	GetUserByUsername(username string) (*User, error)
	GetUserByEmail(email string) (*User, error)
	GetUserBySlug(slug string) (*User, error)
	ListUsers(page, pageSize int) ([]User, int, error)
	UpdateUser(id uint64, params UpdateUserParams) error
	DeleteUser(id uint64) error
	SetStaff(id uint64, isStaff bool) error
	SetPassword(id uint64, hash string) error
	UpdateSubSlug(id uint64, slug string) error
	// SetAssignment 条件更新节点分配：当前值仍是 from 才写入 to（并发下不覆盖别人刚写的值）。
	SetAssignment(id uint64, from, to Assignment) (bool, error)
	// ExtendExpiry 把账户到期推到 until；只延不缩，读和写不可被并发插入。
	ExtendExpiry(id uint64, until time.Time) error
	// SetCredentials 更换账户的订阅链接与凭据（旧链接、旧 token 随之失效）。
	SetCredentials(id uint64, slug, token, seed string) error
	Renew(id uint64, planName string, months int32, priceCents int64) (*User, error)
	CreateOrder(order *Order) error
	GetOrderByOrderNo(orderNo string) (*Order, error)
	ListOrders(userID uint64) ([]Order, error)
	UpdateOrderStatus(orderNo string, status string) error
	CreateSubscription(sub *Subscription) error
	GetSubscription(subID string) (*Subscription, error)
	GetSubscriptionBySlug(slug string) (*Subscription, error)
	ListSubscriptions(userID uint64) ([]*Subscription, error)
	RenewSubscription(subID string, months int32, priceCents int64, planName string) (*Subscription, error)
	UpdateSubscription(subID string, status bool, assignedNodes []string) error
	UpdateSubscriptionSwitch(subID string, switchStatus string) error
	UpdateSubscriptionSlug(subID, slug string) error
	// RevokeSubscriptionForOrder 因订单退款把该订阅到期回退 months 个月（回退到 now 之前则停用），
	// 并在同一事务记下“该订单已扣”：同一订单重复调用返回 applied=false 且不再扣减。不重写整行。
	RevokeSubscriptionForOrder(orderNo, subID string, months int32, now time.Time) (applied bool, err error)
	// RenewSubscriptionForOrder 因订单 orderNo 续期订阅（同 RenewSubscription，但起算点不早于 notBefore——账户现有的到期），并在同一事务记下 renew 标记：
	// 同一订单再次调用不再续期，返回当初续期或开通的订阅、标记种类与 Applied=false。
	RenewSubscriptionForOrder(orderNo, subID string, months int32, priceCents int64, planName string, notBefore time.Time) (OrderFulfillment, error)
	// CreateSubscriptionForOrder 为订单 orderNo 新开订阅并在同一事务记下 create 标记；订单已有标记时不新开，
	// 返回当初续期或开通的订阅、标记种类与 Applied=false。
	CreateSubscriptionForOrder(orderNo string, sub *Subscription) (OrderFulfillment, error)
	DeleteSubscription(subID string) error
}

// ----------------------------------------------------------------------
// MemoryUserStore (In-Memory for Testing)
// ----------------------------------------------------------------------

type MemoryUserStore struct {
	mu            sync.RWMutex
	users         map[uint64]*User
	orders        map[string]*Order
	subscriptions map[string]*Subscription
	revokedOrders map[string]bool        // 已因退款扣过到期的订单号
	fulfilled     map[string]fulfillMark // 已开通/续期的订单号 → 标记
	nextID        uint64
}

func NewMemoryUserStore() *MemoryUserStore {
	return &MemoryUserStore{
		users:         make(map[uint64]*User),
		orders:        make(map[string]*Order),
		subscriptions: make(map[string]*Subscription),
		revokedOrders: make(map[string]bool),
		fulfilled:     make(map[string]fulfillMark),
		nextID:        1,
	}
}

func (m *MemoryUserStore) CreateUser(u *User) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := m.nextID
	m.nextID++
	u.ID = id
	u.CreatedAt = time.Now()
	u.UpdatedAt = time.Now()
	m.users[id] = u
	return id, nil
}

func (m *MemoryUserStore) GetUser(id uint64) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[id]
	if !ok {
		return nil, ErrUserNotFound
	}
	cp := *u
	return &cp, nil
}

func (m *MemoryUserStore) GetUserByUsername(username string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	target := strings.ToLower(strings.TrimSpace(username))
	for _, u := range m.users {
		if strings.ToLower(u.Username) == target {
			cp := *u
			return &cp, nil
		}
	}
	return nil, errors.New("user not found")
}

func (m *MemoryUserStore) GetUserByEmail(email string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	target := strings.ToLower(strings.TrimSpace(email))
	for _, u := range m.users {
		if strings.ToLower(u.Email) == target {
			cp := *u
			return &cp, nil
		}
	}
	return nil, errors.New("user not found")
}

func (m *MemoryUserStore) GetUserBySlug(slug string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, u := range m.users {
		if u.SubSlug == slug {
			cp := *u
			return &cp, nil
		}
	}
	return nil, errors.New("user not found")
}

func (m *MemoryUserStore) ListUsers(page, pageSize int) ([]User, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var all []User
	for _, u := range m.users {
		all = append(all, *u)
	}
	// 与 SQLite 实现一致按 id 倒序：map 遍历无序时分页会重复或漏掉用户
	sort.Slice(all, func(i, j int) bool { return all[i].ID > all[j].ID })
	total := len(all)
	offset := (page - 1) * pageSize
	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return []User{}, total, nil
	}
	end := offset + pageSize
	if end > total {
		end = total
	}
	return all[offset:end], total, nil
}

func (m *MemoryUserStore) UpdateUser(id uint64, params UpdateUserParams) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return errors.New("user not found")
	}
	if params.Username != nil {
		u.Username = *params.Username
	}
	if params.Password != nil {
		u.PasswordHash = HashPassword(*params.Password)
	}
	if params.Phone != nil {
		u.Phone = *params.Phone
	}
	if params.Email != nil {
		u.Email = *params.Email
	}
	if params.Status != nil {
		u.Status = *params.Status
	}
	if params.IsStaff != nil {
		u.IsStaff = *params.IsStaff
	}
	if params.PlanName != nil {
		u.PlanName = *params.PlanName
	}
	if params.PlanMonths != nil {
		u.PlanMonths = *params.PlanMonths
	}
	if params.PriceCents != nil {
		u.PriceCents = *params.PriceCents
	}
	if params.AssignedNodes != nil { // 管理接口显式给名单：按名单执行（空 = 全部节点）
		u.AssignedNodes = *params.AssignedNodes
		u.AssignMode, u.NodeID = listMode(*params.AssignedNodes), 0
	}
	if params.ExpireAt != nil {
		u.ExpireAt = *params.ExpireAt
	}
	u.UpdatedAt = time.Now()
	return nil
}

func (m *MemoryUserStore) DeleteUser(id uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.users, id)
	return nil
}

func (m *MemoryUserStore) SetStaff(id uint64, isStaff bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[id]; ok {
		u.IsStaff = isStaff
		u.UpdatedAt = time.Now()
	}
	return nil
}

func (m *MemoryUserStore) SetPassword(id uint64, hash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[id]; ok {
		u.PasswordHash = hash
		u.UpdatedAt = time.Now()
	}
	return nil
}

func (m *MemoryUserStore) UpdateSubSlug(id uint64, slug string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[id]; ok {
		u.SubSlug = slug
		u.UpdatedAt = time.Now()
	}
	return nil
}

func (m *MemoryUserStore) SetAssignment(id uint64, from, to Assignment) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return false, ErrUserNotFound
	}
	if u.AssignMode != from.Mode || u.NodeID != from.NodeID {
		return false, nil
	}
	u.AssignMode, u.NodeID, u.UpdatedAt = to.Mode, to.NodeID, time.Now()
	return true, nil
}

func (m *MemoryUserStore) ExtendExpiry(id uint64, until time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return ErrUserNotFound
	}
	if until.After(u.ExpireAt) {
		u.ExpireAt, u.UpdatedAt = until, time.Now()
	}
	return nil
}

func (m *MemoryUserStore) SetCredentials(id uint64, slug, token, seed string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return ErrUserNotFound
	}
	u.SubSlug, u.SubToken, u.SubTicketSeed, u.UpdatedAt = slug, token, seed, time.Now()
	return nil
}

func (m *MemoryUserStore) Renew(id uint64, planName string, months int32, priceCents int64) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, errors.New("user not found")
	}
	now := time.Now()
	base := now
	if u.ExpireAt.After(now) {
		base = u.ExpireAt
	}
	u.ExpireAt = base.AddDate(0, int(months), 0)
	if planName != "" {
		u.PlanName = planName
	}
	if priceCents > 0 {
		u.PriceCents = priceCents
	}
	u.PlanMonths = months
	u.Status = true
	u.UpdatedAt = now
	cp := *u
	return &cp, nil
}

func (m *MemoryUserStore) CreateOrder(order *Order) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.orders[order.OrderNo] = order
	return nil
}

func (m *MemoryUserStore) GetOrderByOrderNo(orderNo string) (*Order, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	o, ok := m.orders[orderNo]
	if !ok {
		return nil, fmt.Errorf("order not found: %w", sql.ErrNoRows) // 与 AeroDB 一致，调用方可区分“不存在”
	}
	cp := *o
	return &cp, nil
}

func (m *MemoryUserStore) ListOrders(userID uint64) ([]Order, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []Order
	for _, o := range m.orders {
		if userID == 0 || o.UserID == userID {
			list = append(list, *o)
		}
	}
	return list, nil
}

func (m *MemoryUserStore) UpdateOrderStatus(orderNo string, status string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if o, ok := m.orders[orderNo]; ok {
		o.Status = status
		now := time.Now()
		if status == "completed" {
			o.PaidAt = &now
		}
	}
	return nil
}

func (m *MemoryUserStore) CreateSubscription(sub *Subscription) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, other := range m.subscriptions {
		if id == sub.SubID || other.SubSlug == sub.SubSlug {
			return errors.New("subscription id or slug already in use")
		}
	}
	m.subscriptions[sub.SubID] = sub
	return nil
}

func (m *MemoryUserStore) GetSubscription(subID string) (*Subscription, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sub, ok := m.subscriptions[subID]
	if !ok {
		return nil, errors.New("subscription not found")
	}
	cp := *sub
	return &cp, nil
}

func (m *MemoryUserStore) GetSubscriptionBySlug(slug string) (*Subscription, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, sub := range m.subscriptions {
		if sub.SubSlug == slug {
			cp := *sub
			return &cp, nil
		}
	}
	return nil, errors.New("subscription not found")
}

func (m *MemoryUserStore) ListSubscriptions(userID uint64) ([]*Subscription, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*Subscription
	for _, sub := range m.subscriptions {
		if userID == 0 || sub.UserID == userID {
			cp := *sub
			list = append(list, &cp)
		}
	}
	return list, nil
}

func (m *MemoryUserStore) RenewSubscription(subID string, months int32, priceCents int64, planName string) (*Subscription, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sub, ok := m.subscriptions[subID]
	if !ok {
		return nil, errors.New("subscription not found")
	}
	now := time.Now()
	base := now
	if sub.ExpireAt.After(now) {
		base = sub.ExpireAt
	}
	sub.ExpireAt = base.AddDate(0, int(months), 0)
	if planName != "" {
		sub.PlanName = planName
	}
	sub.Status = true
	sub.SwitchStatus = "on"
	sub.UpdatedAt = now
	cp := *sub
	return &cp, nil
}

func (m *MemoryUserStore) UpdateSubscription(subID string, status bool, assignedNodes []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sub, ok := m.subscriptions[subID]
	if !ok {
		return errors.New("subscription not found")
	}
	sub.Status = status
	sub.AssignedNodes = assignedNodes
	sub.UpdatedAt = time.Now()
	return nil
}

func (m *MemoryUserStore) UpdateSubscriptionSlug(subID, slug string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sub, ok := m.subscriptions[subID]
	if !ok {
		return errors.New("subscription not found")
	}
	for id, other := range m.subscriptions {
		if id != subID && other.SubSlug == slug {
			return errors.New("subscription slug already in use")
		}
	}
	sub.SubSlug = slug
	sub.UpdatedAt = time.Now()
	return nil
}

func (m *MemoryUserStore) UpdateSubscriptionSwitch(subID string, switchStatus string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sub, ok := m.subscriptions[subID]
	if !ok {
		return errors.New("subscription not found")
	}
	sub.SwitchStatus = switchStatus
	sub.UpdatedAt = time.Now()
	return nil
}

func (m *MemoryUserStore) RevokeSubscriptionForOrder(orderNo, subID string, months int32, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.revokedOrders[orderNo] {
		return false, nil
	}
	sub, ok := m.subscriptions[subID]
	if !ok {
		return false, errors.New("subscription not found")
	}
	sub.Status, sub.ExpireAt = revokedExpiry(sub.ExpireAt, months, now)
	sub.UpdatedAt = now
	m.revokedOrders[orderNo] = true
	return true, nil
}

// 订单开通/续期标记的种类（subscription_fulfillment.kind）。
const (
	FulfillCreate = "create" // 本订单新开的订阅
	FulfillRenew  = "renew"  // 本订单续期了已有订阅
)

// OrderFulfillment 是按订单开通/续期的结果。
type OrderFulfillment struct {
	Sub     *Subscription
	Applied bool   // 本次调用真正新开或续期；false 表示订单早已有标记，本次未改动
	Kind    string // 该订单标记的种类：FulfillCreate 或 FulfillRenew
}

// fulfillMark 是 MemoryUserStore 里的订单标记。
type fulfillMark struct{ subID, kind string }

func (m *MemoryUserStore) RenewSubscriptionForOrder(orderNo, subID string, months int32, priceCents int64, planName string, notBefore time.Time) (OrderFulfillment, error) {
	m.mu.Lock()
	if mark, ok := m.fulfilled[orderNo]; ok {
		m.mu.Unlock()
		sub, err := m.GetSubscription(mark.subID)
		if err != nil {
			return OrderFulfillment{}, err
		}
		return OrderFulfillment{Sub: sub, Kind: mark.kind}, nil
	}
	target, ok := m.subscriptions[subID]
	if !ok {
		m.mu.Unlock()
		return OrderFulfillment{}, errors.New("subscription not found")
	}
	if notBefore.After(target.ExpireAt) {
		target.ExpireAt = notBefore
	}
	m.fulfilled[orderNo] = fulfillMark{subID: subID, kind: FulfillRenew}
	m.mu.Unlock()
	// 标记与续期之间没有别的写入者能插入同一订单（标记已占），续期失败时撤销标记。
	sub, err := m.RenewSubscription(subID, months, priceCents, planName)
	if err != nil {
		m.mu.Lock()
		delete(m.fulfilled, orderNo)
		m.mu.Unlock()
		return OrderFulfillment{}, err
	}
	return OrderFulfillment{Sub: sub, Applied: true, Kind: FulfillRenew}, nil
}

func (m *MemoryUserStore) CreateSubscriptionForOrder(orderNo string, sub *Subscription) (OrderFulfillment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if mark, ok := m.fulfilled[orderNo]; ok {
		existing, ok := m.subscriptions[mark.subID]
		if !ok {
			return OrderFulfillment{}, errors.New("subscription not found")
		}
		cp := *existing
		return OrderFulfillment{Sub: &cp, Kind: mark.kind}, nil
	}
	for id, other := range m.subscriptions {
		if id == sub.SubID || other.SubSlug == sub.SubSlug {
			return OrderFulfillment{}, errors.New("subscription id or slug already in use")
		}
	}
	m.subscriptions[sub.SubID] = sub
	m.fulfilled[orderNo] = fulfillMark{subID: sub.SubID, kind: FulfillCreate}
	return OrderFulfillment{Sub: sub, Applied: true, Kind: FulfillCreate}, nil
}

// revokedExpiry 计算退款回退后的到期：回退 months 个月，若已不晚于 now 则停用并到期于 now。
func revokedExpiry(exp time.Time, months int32, now time.Time) (bool, time.Time) {
	newExp := exp.AddDate(0, -int(months), 0)
	if !newExp.After(now) {
		return false, now
	}
	return true, newExp
}

func (m *MemoryUserStore) DeleteSubscription(subID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.subscriptions, subID)
	return nil
}

// ----------------------------------------------------------------------
// UserService
// ----------------------------------------------------------------------

type UserService struct {
	store   UserStore
	hmacKey []byte
	traffic *UsageCollector // 账户计量周期（ADR-0022）；nil 时流量接口返回 503
}

// SetTrafficLedger 接入账户计量周期（usage.db）。须在处理请求之前调用。
func (s *UserService) SetTrafficLedger(c *UsageCollector) { s.traffic = c }

func NewUserService(store UserStore, hmacSecret string) *UserService {
	return &UserService{
		store:   store,
		hmacKey: []byte(hmacSecret),
	}
}

func (s *UserService) Register(params CreateUserParams) (*User, error) {
	if err := ValidateUsername(params.Username); err != nil {
		return nil, err
	}
	if !params.IsStaff {
		if err := ValidateEmail(params.Email); err != nil {
			return nil, err
		}
	} else if params.Email != "" {
		if err := ValidateEmail(params.Email); err != nil {
			return nil, err
		}
	}
	if err := ValidatePassword(params.Password); err != nil {
		return nil, err
	}

	if existing, err := s.store.GetUserByUsername(params.Username); err == nil && existing != nil {
		return nil, errors.New("该用户名已被注册")
	}
	if params.Email != "" {
		if existingEmail, err := s.store.GetUserByEmail(params.Email); err == nil && existingEmail != nil {
			return nil, errors.New("该电子邮箱已被绑定")
		}
	}

	slug, err := GenerateUserSlug(params.Username)
	if err != nil {
		return nil, err
	}
	token, err := GenerateUserToken()
	if err != nil {
		return nil, err
	}
	uuid, err := GenerateShortUUID()
	if err != nil {
		return nil, err
	}
	seed, err := GenerateTicketSeed()
	if err != nil {
		return nil, err
	}

	var expire time.Time
	planName := strings.TrimSpace(params.PlanName)
	months := params.PlanMonths
	priceCents := params.PriceCents

	if params.IsStaff {
		planName = "系统管理"
		months = 120
		expire = time.Now().AddDate(10, 0, 0)
	} else if planName != "" && months > 0 {
		expire = time.Now().AddDate(0, int(months), 0)
	}

	u := &User{
		UUID:          uuid,
		Username:      params.Username,
		PasswordHash:  HashPassword(params.Password),
		Phone:         params.Phone,
		Email:         params.Email,
		Status:        true,
		IsStaff:       params.IsStaff,
		PlanName:      planName,
		PlanMonths:    months,
		PriceCents:    priceCents,
		SubSlug:       slug,
		SubToken:      token,
		SubTicketSeed: seed,
		AssignedNodes: []string{},
		ExpireAt:      expire,
	}
	createdID, err := s.store.CreateUser(u)
	if err != nil {
		return nil, err
	}
	u.ID = createdID
	// 带套餐的普通用户同时开通首个订阅；staff 不建订阅（管理员订阅由 EnsureAdmin 管理）。
	if !u.IsStaff && u.PlanName != "" && !u.ExpireAt.IsZero() {
		now := time.Now()
		if err := s.store.CreateSubscription(&Subscription{
			SubID:         "sub_" + u.SubSlug,
			UserID:        u.ID,
			UserUUID:      u.UUID,
			SubSlug:       u.SubSlug,
			SubToken:      u.SubToken,
			SubTicketSeed: u.SubTicketSeed,
			PlanName:      u.PlanName,
			AssignedNodes: u.AssignedNodes,
			LimitBytes:    defaultPlanLimitBytes,
			ExpireAt:      u.ExpireAt,
			SwitchStatus:  "on",
			Status:        u.Status,
			CreatedAt:     now,
			UpdatedAt:     now,
		}); err != nil {
			return nil, fmt.Errorf("create initial subscription: %w", err)
		}
	}
	return u, nil
}

// defaultPlanLimitBytes 是注册时首个订阅的流量额度（100 GiB），与旧实现一致。
const defaultPlanLimitBytes = 100 << 30

func (s *UserService) Login(username, password string) (string, *User, error) {
	u, err := s.store.GetUserByUsername(username)
	if err != nil || u == nil {
		CheckPassword(password, dummyPasswordHash) // 与密码错误时开销一致，不泄露用户名是否存在
		return "", nil, ErrInvalidCredentials
	}
	if !CheckPassword(password, u.PasswordHash) || !u.Status {
		return "", nil, ErrInvalidCredentials
	}
	// 旧格式或旧参数：用已验证的明文重新哈希（迁移失败不影响本次登录）
	if passwordNeedsRehash(u.PasswordHash) {
		if err := s.store.SetPassword(u.ID, HashPassword(password)); err != nil {
			log.Printf("[USER] rehash password for user %d: %v", u.ID, err)
		}
	}
	token := s.GenerateSessionToken(u)
	return token, u.Sanitize(), nil
}

func (s *UserService) GenerateSessionToken(u *User) string {
	expire := time.Now().Add(7 * 24 * time.Hour).Unix()
	payload := fmt.Sprintf("%d:%t:%d", u.ID, u.IsStaff, expire)
	mac := hmac.New(sha256.New, s.hmacKey)
	mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return fmt.Sprintf("%s:%s", payload, sig)
}

func (s *UserService) VerifyToken(token string) (uint64, bool, error) {
	parts := strings.Split(token, ":")
	if len(parts) != 4 {
		return 0, false, errors.New("malformed token")
	}
	payload := strings.Join(parts[:3], ":")
	sig := parts[3]

	mac := hmac.New(sha256.New, s.hmacKey)
	mac.Write([]byte(payload))
	expected := hex.EncodeToString(mac.Sum(nil))

	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return 0, false, errors.New("invalid signature")
	}

	expire, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || time.Now().Unix() > expire {
		return 0, false, errors.New("token expired")
	}

	uid, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil || uid == 0 {
		return 0, false, errors.New("malformed token")
	}
	// 令牌里的 is_staff 只是签发时的快照：权限与账号状态一律以库中当前值为准，
	// 用户被降权、禁用或删除后，已签发的会话立即失去对应权限（不再等 7 天过期）。
	u, err := s.store.GetUser(uid)
	if err != nil || u == nil {
		return 0, false, errors.New("token user not found")
	}
	if !u.Status {
		return 0, false, errors.New("user disabled")
	}
	return uid, u.IsStaff, nil
}

func (s *UserService) RenewUser(id uint64, planName string, months int32, priceCents int64) (*User, error) {
	return s.store.Renew(id, planName, months, priceCents)
}

func (s *UserService) ResetSlug(id uint64) (string, error) {
	u, err := s.store.GetUser(id)
	if err != nil {
		return "", err
	}
	newSlug, err := GenerateUserSlug(u.Username)
	if err != nil {
		return "", err
	}
	subs, err := s.store.ListSubscriptions(id)
	if err != nil {
		return "", err
	}
	// 账户链接同时是某条订阅的链接时一起换，否则旧链接仍然可用
	for _, sub := range subs {
		if u.SubSlug != "" && sub.SubSlug == u.SubSlug {
			if err := s.store.UpdateSubscriptionSlug(sub.SubID, newSlug); err != nil {
				return "", err
			}
		}
	}
	if err := s.store.UpdateSubSlug(id, newSlug); err != nil {
		return "", err
	}
	return newSlug, nil
}

// renewSubscription 是管理员的手工续期：从账户到期与订阅到期里较晚的起算（节点按账户执行到期）。
// 复用按订单续期的事务，订单号用一次性的 admin: 键。
func (s *UserService) renewSubscription(subID string, months int32) (*Subscription, error) {
	sub, err := s.store.GetSubscription(subID)
	if err != nil {
		return nil, err
	}
	u, err := s.store.GetUser(sub.UserID)
	if err != nil {
		return nil, err
	}
	key, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	res, err := s.store.RenewSubscriptionForOrder("admin:"+key, subID, months, 0, "", u.ExpireAt)
	if err != nil {
		return nil, err
	}
	return res.Sub, nil
}

// DeleteSubscription 删除订阅记录。它的凭据同时是账户凭据时（账户链接那条），先给账户换一套：
// 否则旧 token 仍在账户上，节点照常放行。账户的套餐到期不变。先换后删：删失败时重试即可。
func (s *UserService) DeleteSubscription(subID string) error {
	sub, err := s.store.GetSubscription(subID)
	if err == nil && sub != nil {
		u, err := s.store.GetUser(sub.UserID)
		if err != nil && !errors.Is(err, ErrUserNotFound) {
			return err
		}
		if err == nil && u.SubToken != "" && u.SubToken == sub.SubToken {
			slug, err := GenerateUserSlug(u.Username)
			if err != nil {
				return err
			}
			token, err := GenerateUserToken()
			if err != nil {
				return err
			}
			seed, err := GenerateTicketSeed()
			if err != nil {
				return err
			}
			if err := s.store.SetCredentials(u.ID, slug, token, seed); err != nil {
				return fmt.Errorf("rotate account credentials: %w", err)
			}
		}
	}
	return s.store.DeleteSubscription(subID)
}

func (s *UserService) GetUser(id uint64) (*User, error) {
	return s.store.GetUser(id)
}

func (s *UserService) ListUsers(page, pageSize int) ([]User, int, error) {
	return s.store.ListUsers(page, pageSize)
}

func (s *UserService) UpdateUser(id uint64, params UpdateUserParams) error {
	return s.store.UpdateUser(id, params)
}

func (s *UserService) UpdateUserFull(id uint64, params UpdateUserParams) error {
	return s.store.UpdateUser(id, params)
}

func (s *UserService) ListSubscriptions(userID uint64) ([]*Subscription, error) {
	return s.store.ListSubscriptions(userID)
}

func (s *UserService) DeleteUser(id uint64) error {
	u, err := s.store.GetUser(id)
	if err == nil && u != nil {
		if u.Username == adminUsername || id == 1 {
			return fmt.Errorf("内置超级管理员禁止删除")
		}
	}
	return s.store.DeleteUser(id)
}

// errTrafficUnavailable：中台没有接入计量库（只在测试或裁剪部署中出现）。
var errTrafficUnavailable = errors.New("traffic ledger unavailable")

// GetTraffic 返回账户本周期的流量与状态。
func (s *UserService) GetTraffic(id uint64) (*TrafficView, error) {
	if s.traffic == nil {
		return nil, errTrafficUnavailable
	}
	u, err := s.store.GetUser(id)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, ErrUserNotFound
	}
	p, err := s.traffic.TrafficPeriod(u)
	if err != nil {
		return nil, err
	}
	return newTrafficView(u, p, time.Now()), nil
}

// SetTrafficLimit 改账户本周期限额（不重新计量）。
func (s *UserService) SetTrafficLimit(id uint64, limitBytes int64) error {
	if s.traffic == nil {
		return errTrafficUnavailable
	}
	u, err := s.store.GetUser(id)
	if err != nil {
		return err
	}
	if u == nil {
		return ErrUserNotFound
	}
	return s.traffic.SetTrafficLimit(u, limitBytes)
}

// ResetTraffic 是管理员“重置流量”：以当前限额开始新周期（已用清零、起点 = 现在），按 auditID 幂等。
func (s *UserService) ResetTraffic(id uint64, auditID string) (*TrafficView, error) {
	if s.traffic == nil {
		return nil, errTrafficUnavailable
	}
	u, err := s.store.GetUser(id)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, ErrUserNotFound
	}
	cur, err := s.traffic.TrafficPeriod(u)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if _, err := s.traffic.ResetTrafficPeriod(u, "admin:"+auditID, now, cur.LimitBytes); err != nil {
		return nil, err
	}
	p, err := s.traffic.TrafficPeriod(u)
	if err != nil {
		return nil, err
	}
	return newTrafficView(u, p, now), nil
}

// ----------------------------------------------------------------------
// UserHandler
// ----------------------------------------------------------------------

type UserHandler struct {
	svc *UserService
	sb  *SubBuilder
	// revoke 在用户被删除或停用后调用（参数是该用户的订阅码）：让节点删掉经旧 /admin/subs 推送留下的副本。nil 表示不通知（测试、未接节点）。
	revoke func(slugs []string)
}

// SetRevokeHook 设置用户被删除/停用后的节点撤销回调（cmd/sub 接到 VPSService.RemoveUsersFromEdges）。
func (h *UserHandler) SetRevokeHook(fn func(slugs []string)) { h.revoke = fn }

// userSlugs 返回用户的全部订阅码（用户级订阅码 + 各订阅的订阅码），供撤销用；读不到的忽略。
func (h *UserHandler) userSlugs(id uint64) []string {
	var out []string
	seen := map[string]bool{}
	add := func(slug string) {
		if slug != "" && !seen[slug] { // 用户注册时的默认订阅与用户级订阅码是同一个，去重
			seen[slug] = true
			out = append(out, slug)
		}
	}
	if u, err := h.svc.GetUser(id); err == nil && u != nil {
		add(u.SubSlug)
	}
	if subs, err := h.svc.ListSubscriptions(id); err == nil {
		for _, sb := range subs {
			if sb != nil {
				add(sb.SubSlug)
			}
		}
	}
	return out
}

// fireRevoke 通知节点撤销（回调只入队、不阻塞；HTTP 响应不等节点，中台自己的操作已经成功）。
func (h *UserHandler) fireRevoke(slugs []string) {
	if h.revoke != nil && len(slugs) > 0 {
		h.revoke(slugs)
	}
}

// revokeStale 撤销“旧订阅码”：before 是操作前该用户的订阅码，after 是操作后的；在 before 里而不在 after 里的，节点上的副本必须删
// （换订阅码、改用户名会换 slug；中台之后推送的是新 slug，旧的不会被覆盖，会一直有效到订阅到期）。
func (h *UserHandler) revokeStale(before, after []string) {
	keep := map[string]bool{}
	for _, s := range after {
		keep[s] = true
	}
	var stale []string
	for _, s := range before {
		if !keep[s] {
			stale = append(stale, s)
		}
	}
	h.fireRevoke(stale)
}

func NewUserHandler(svc *UserService) *UserHandler {
	return &UserHandler{svc: svc}
}

func (h *UserHandler) SetSubBuilder(sb *SubBuilder) {
	h.sb = sb
}

func (h *UserHandler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/auth/login/", h.Login)
	mux.HandleFunc("GET /api/v1/auth/me/", h.GetMe)
	mux.HandleFunc("GET /api/v1/user/subscription/", h.GetMySubscription)
	mux.HandleFunc("POST /api/v1/user/node/", h.SwitchMyNode)
	mux.HandleFunc("POST /api/v1/users/", h.CreateUser)
	mux.HandleFunc("GET /api/v1/users/", h.ListUsers)
	mux.HandleFunc("GET /api/v1/users/{id}/", h.GetUser)
	mux.HandleFunc("PATCH /api/v1/users/{id}/", h.UpdateUser)
	mux.HandleFunc("PUT /api/v1/users/{id}/", h.UpdateUser)
	mux.HandleFunc("POST /api/v1/users/{id}/renew/", h.RenewUser)
	mux.HandleFunc("POST /api/v1/users/{id}/reset-slug/", h.ResetSlug)
	mux.HandleFunc("DELETE /api/v1/users/{id}/", h.DeleteUser)
	mux.HandleFunc("GET /api/v1/users/{id}/traffic/", h.GetTraffic)
	mux.HandleFunc("POST /api/v1/users/{id}/traffic/reset/", h.ResetTraffic)
	mux.HandleFunc("GET /api/v1/subscriptions/", h.ListSubscriptions)
	mux.HandleFunc("POST /api/v1/users/{id}/subscriptions/", h.CreateUserSubscription)
	mux.HandleFunc("POST /api/v1/subscriptions/{id}/switch/", h.SwitchSubscription)
	mux.HandleFunc("DELETE /api/v1/subscriptions/{id}/", h.DeleteSubscription)
	mux.HandleFunc("POST /api/v1/subscriptions/{id}/renew/", h.RenewSubscription)
}

// ctxUser 取出 Gate 写入请求上下文的用户身份（未登录时 uid=0）。
func ctxUser(r *http.Request) (uid uint64, staff bool) {
	uid, _ = r.Context().Value(CtxUserID).(uint64)
	staff, _ = r.Context().Value(CtxIsStaff).(bool)
	return uid, staff
}

// selfOrStaff 判断调用方是否为目标用户本人或管理员；uid=0（未登录）永远不通过。
func selfOrStaff(r *http.Request, targetID uint64) bool {
	uid, staff := ctxUser(r)
	if uid == 0 {
		return false
	}
	return staff || (targetID != 0 && uid == targetID)
}

// ----------------------------------------------------------------------
// 登录失败限速（按 来源IP+用户名，内存有界）
// ----------------------------------------------------------------------

const (
	loginMaxFails   = 8                // 窗口内允许的失败次数
	loginFailWindow = 15 * time.Minute // 失败计数窗口，也是锁定时长
	loginMaxEntries = 10000            // 记录表容量上限，满了先清过期再淘汰最旧
)

type loginAttempt struct {
	fails int
	first time.Time
}

type loginRateLimiter struct {
	mu sync.Mutex
	m  map[string]*loginAttempt
}

var loginLimiter = &loginRateLimiter{m: make(map[string]*loginAttempt)}

func loginLimitKey(r *http.Request, username string) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return host + "|" + strings.ToLower(strings.TrimSpace(username))
}

// blocked 返回仍需等待的时间；0 表示放行。
func (l *loginRateLimiter) blocked(key string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	a, ok := l.m[key]
	if !ok {
		return 0
	}
	if now.Sub(a.first) >= loginFailWindow {
		delete(l.m, key)
		return 0
	}
	if a.fails >= loginMaxFails {
		return a.first.Add(loginFailWindow).Sub(now)
	}
	return 0
}

func (l *loginRateLimiter) fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a, ok := l.m[key]
	if ok && now.Sub(a.first) >= loginFailWindow {
		ok = false
	}
	if !ok {
		if len(l.m) >= loginMaxEntries {
			l.evictLocked(now)
		}
		l.m[key] = &loginAttempt{fails: 1, first: now}
		return
	}
	a.fails++
}

func (l *loginRateLimiter) reset(key string) {
	l.mu.Lock()
	delete(l.m, key)
	l.mu.Unlock()
}

// evictLocked 先清过期项；仍满则淘汰窗口起点最早的一项，保证表有界。
func (l *loginRateLimiter) evictLocked(now time.Time) {
	var oldestKey string
	var oldest time.Time
	for k, a := range l.m {
		if now.Sub(a.first) >= loginFailWindow {
			delete(l.m, k)
			continue
		}
		if oldestKey == "" || a.first.Before(oldest) {
			oldestKey, oldest = k, a.first
		}
	}
	if len(l.m) >= loginMaxEntries && oldestKey != "" {
		delete(l.m, oldestKey)
	}
}

func (h *UserHandler) CreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		Phone      string `json:"phone"`
		Email      string `json:"email"`
		PlanName   string `json:"plan_name"`
		PlanMonths int32  `json:"plan_months"`
		PriceCents int64  `json:"price_cents"`
		IsStaff    bool   `json:"is_staff"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": 1002, "message": "invalid body"})
		return
	}
	// 公开注册只收用户名/邮箱/密码/手机；is_staff 与套餐字段仅管理员（Gate 软鉴权写入上下文）可用，
	// 匿名或普通用户带这些字段一律忽略，防止自助开通管理员或任意时长的订阅。
	if _, staff := ctxUser(r); !staff {
		req.IsStaff = false
		req.PlanName = ""
		req.PlanMonths = 0
		req.PriceCents = 0
	}
	u, err := h.svc.Register(CreateUserParams{
		Username:   req.Username,
		Password:   req.Password,
		Phone:      req.Phone,
		Email:      req.Email,
		PlanName:   req.PlanName,
		PlanMonths: req.PlanMonths,
		PriceCents: req.PriceCents,
		IsStaff:    req.IsStaff,
	})
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": 1002, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"code": 0, "data": u.Sanitize()})
}

func (h *UserHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Portal   string `json:"portal"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeJSON(w, http.StatusBadRequest, errResp(1002, "invalid json body: "+err.Error()))
			return
		}
	}
	limitKey := loginLimitKey(r, req.Username)
	if retry := loginLimiter.blocked(limitKey, time.Now()); retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"code": 1003, "message": "too many failed logins, try again later"})
		return
	}
	token, user, err := h.svc.Login(req.Username, req.Password)
	if err != nil {
		loginLimiter.fail(limitKey, time.Now())
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 1003, "message": "invalid credentials"})
		return
	}
	loginLimiter.reset(limitKey)
	if req.Portal == "user" && user.IsStaff {
		writeJSON(w, http.StatusForbidden, map[string]any{"code": 1003, "message": "管理员账号禁止在普通用户端登录"})
		return
	}
	if req.Portal == "admin" && !user.IsStaff {
		writeJSON(w, http.StatusForbidden, map[string]any{"code": 1003, "message": "非管理员账号禁止访问管理后台"})
		return
	}
	loginData := map[string]any{
		"token":          token,
		"user":           user,
		"id":             user.ID,
		"uuid":           user.UUID,
		"username":       user.Username,
		"is_staff":       user.IsStaff,
		"role":           user.Role,
		"sub_slug":       user.SubSlug,
		"slug":           user.SubSlug,
		"sub_token":      user.SubToken,
		"token_secret":   user.SubToken,
		"assigned_nodes": user.AssignedNodes,
		"plan_name":      user.PlanName,
		"expire_at":      user.ExpireAt,
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code": 0,
		"data": loginData,
	})
}

func (h *UserHandler) GetMe(w http.ResponseWriter, r *http.Request) {
	uid, ok := r.Context().Value(CtxUserID).(uint64)
	if !ok || uid == 0 {
		writeJSON(w, http.StatusUnauthorized, errResp(1003, "unauthorized"))
		return
	}
	u, err := h.svc.GetUser(uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, errResp(1001, "user not found"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code": 0,
		"data": u.Sanitize(),
	})
}

func (h *UserHandler) GetMySubscription(w http.ResponseWriter, r *http.Request) {
	uid, ok := r.Context().Value(CtxUserID).(uint64)
	if !ok || uid == 0 {
		writeJSON(w, http.StatusUnauthorized, errResp(1003, "unauthorized"))
		return
	}
	if h.sb != nil {
		h.sb.ServePrivateSub(w, r)
		return
	}
	u, err := h.svc.GetUser(uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, errResp(1001, "user not found"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code": 0,
		"data": map[string]any{
			"slug":      u.SubSlug,
			"token":     u.SubToken,
			"plan_name": u.PlanName,
			"expire_at": u.ExpireAt,
		},
	})
}

func (h *UserHandler) ListUsers(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page <= 0 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 20
	}
	list, total, err := h.svc.ListUsers(page, pageSize)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 1002, "message": err.Error()})
		return
	}
	sanitized := make([]*User, len(list))
	for i := range list {
		sanitized[i] = list[i].Sanitize()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code": 0,
		"data": map[string]any{
			"total":     total,
			"page":      page,
			"page_size": pageSize,
			"results":   sanitized,
		},
	})
}

func (h *UserHandler) GetUser(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if !selfOrStaff(r, id) {
		writeJSON(w, http.StatusForbidden, errResp(1003, "forbidden: not your account"))
		return
	}
	u, err := h.svc.GetUser(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"code": 1001, "message": "not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": u.Sanitize()})
}

func (h *UserHandler) UpdateUser(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
	var req struct {
		Username      *string   `json:"username"`
		Password      *string   `json:"password"`
		Phone         *string   `json:"phone"`
		Email         *string   `json:"email"`
		Status        *bool     `json:"status"`
		IsStaff       *bool     `json:"is_staff"`
		PlanName      *string   `json:"plan_name"`
		PlanMonths    *int32    `json:"plan_months"`
		PriceCents    *int64    `json:"price_cents"`
		AssignedNodes *[]string `json:"assigned_nodes"`
		ExpireAt      *string   `json:"expire_at"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": 1002, "message": "invalid body"})
		return
	}

	params := UpdateUserParams{
		Username:      req.Username,
		Password:      req.Password,
		Phone:         req.Phone,
		Email:         req.Email,
		Status:        req.Status,
		IsStaff:       req.IsStaff,
		PlanName:      req.PlanName,
		PlanMonths:    req.PlanMonths,
		PriceCents:    req.PriceCents,
		AssignedNodes: req.AssignedNodes,
	}
	if req.ExpireAt != nil {
		if t, err := time.Parse(time.RFC3339, *req.ExpireAt); err == nil {
			params.ExpireAt = &t
		}
	}

	before := h.userSlugs(id)
	if err := h.svc.UpdateUser(id, params); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": 1002, "message": err.Error()})
		return
	}
	after := h.userSlugs(id)
	if req.Status != nil && !*req.Status { // 停用：节点上经旧推送留下的副本也要撤掉（中台之后不会再推送这个用户）；新旧订阅码都撤
		h.fireRevoke(append(append([]string(nil), before...), after...))
	} else {
		h.revokeStale(before, after) // 改用户名会换订阅码：旧订阅码留在节点上
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "message": "success"})
}

func (h *UserHandler) DeleteUser(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
	slugs := h.userSlugs(id) // 删除后就查不到了，先取
	if err := h.svc.DeleteUser(id); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 1002, "message": err.Error()})
		return
	}
	h.fireRevoke(slugs)
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "message": "success"})
}

func (h *UserHandler) RenewUser(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
	var req struct {
		PlanName   string `json:"plan_name"`
		PlanMonths int32  `json:"plan_months"`
		PriceCents int64  `json:"price_cents"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeJSON(w, http.StatusBadRequest, errResp(1002, "invalid json body: "+err.Error()))
			return
		}
	}
	if req.PlanMonths <= 0 {
		req.PlanMonths = 1
	}
	u, err := h.svc.RenewUser(id, req.PlanName, req.PlanMonths, req.PriceCents)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": 1002, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": u.Sanitize()})
}

func (h *UserHandler) ResetSlug(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
	before := h.userSlugs(id)
	newSlug, err := h.svc.ResetSlug(id)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": 1002, "message": err.Error()})
		return
	}
	h.revokeStale(before, h.userSlugs(id)) // 换订阅码的目的就是让旧链接失效：节点上的旧副本也要删
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": map[string]string{"sub_slug": newSlug}})
}

func (h *UserHandler) GetTraffic(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if !selfOrStaff(r, id) {
		writeJSON(w, http.StatusForbidden, errResp(1003, "forbidden: not your account"))
		return
	}
	tv, err := h.svc.GetTraffic(id)
	if err != nil {
		writeTrafficErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": tv})
}

// ResetTraffic：管理员“重置流量”（仅 staff；Gate 已拦非 staff，这里再核一次）。写审计日志。
func (h *UserHandler) ResetTraffic(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
	actor, staff := ctxUser(r)
	if actor == 0 || !staff {
		writeJSON(w, http.StatusForbidden, errResp(1003, "admin privilege required"))
		return
	}
	auditID, err := randomHex(8)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, "internal error"))
		return
	}
	tv, err := h.svc.ResetTraffic(id, auditID)
	if err != nil {
		writeTrafficErr(w, err)
		return
	}
	log.Printf("[AUDIT] traffic reset user=%d by staff=%d audit=%s limit=%d", id, actor, auditID, tv.LimitBytes)
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": tv})
}

func writeTrafficErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUserNotFound):
		writeJSON(w, http.StatusNotFound, errResp(1001, "user not found"))
	case errors.Is(err, errTrafficUnavailable):
		writeJSON(w, http.StatusServiceUnavailable, errResp(1006, "traffic ledger unavailable"))
	default:
		log.Printf("[TRAFFIC] %v", err)
		writeJSON(w, http.StatusInternalServerError, errResp(1006, "internal error"))
	}
}

func (h *UserHandler) ListSubscriptions(w http.ResponseWriter, r *http.Request) {
	uidStr := r.URL.Query().Get("user_id")
	var uid uint64
	if uidStr != "" {
		uid, _ = strconv.ParseUint(uidStr, 10, 64)
	}
	subs, err := h.svc.store.ListSubscriptions(uid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	if subs == nil {
		subs = []*Subscription{}
	}
	// 流量是账户级（ADR-0022）：limit_bytes/used_bytes 一律取账户本周期的真实值，不读 subscription 表里的旧字段
	views := map[uint64]*TrafficView{}
	out := make([]Subscription, 0, len(subs))
	for _, sub := range subs {
		cp := *sub
		cp.LimitBytes, cp.UsedBytes = 0, 0
		tv, ok := views[sub.UserID]
		if !ok {
			var err error
			if tv, err = h.svc.GetTraffic(sub.UserID); err != nil && !errors.Is(err, errTrafficUnavailable) && !errors.Is(err, ErrUserNotFound) {
				writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
				return
			}
			views[sub.UserID] = tv
		}
		if tv != nil {
			cp.LimitBytes, cp.UsedBytes = tv.LimitBytes, tv.UsedBytes
		}
		out = append(out, cp)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code": 0,
		"data": map[string]any{"results": out},
	})
}

func (h *UserHandler) CreateUserSubscription(w http.ResponseWriter, r *http.Request) {
	userID, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
	u, err := h.svc.GetUser(userID)
	if err != nil || u == nil {
		writeJSON(w, http.StatusNotFound, errResp(1001, "user not found"))
		return
	}
	var req struct {
		PlanName      string   `json:"plan_name"`
		DurationMonth int32    `json:"duration_months"`
		LimitBytes    int64    `json:"limit_bytes"`
		AssignedNodes []string `json:"assigned_nodes"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeJSON(w, http.StatusBadRequest, errResp(1002, "invalid json body: "+err.Error()))
			return
		}
	}
	if len(req.AssignedNodes) > 0 { // 节点按账户分配（ADR-0034），订阅上的名单不再生效，不能静默忽略
		writeJSON(w, http.StatusBadRequest, errResp(1002, "assigned_nodes is not supported: nodes are assigned per account (PATCH the user)"))
		return
	}
	if req.PlanName == "" {
		req.PlanName = "独立自定义订阅"
	}
	if req.DurationMonth <= 0 {
		req.DurationMonth = 1
	}
	// 流量限额是账户级：给出 limit_bytes（-1 不限或正数）时改账户本周期限额（不重新计量，与管理员改套餐一致）；
	// 不给（0）时不改。subscription 表里的 limit_bytes 不再生效（ADR-0022）。
	if req.LimitBytes == 0 || req.LimitBytes < -1 {
		if req.LimitBytes != 0 {
			writeJSON(w, http.StatusBadRequest, errResp(1002, "limit_bytes must be -1 (unlimited) or positive"))
			return
		}
	} else if err := h.svc.SetTrafficLimit(u.ID, req.LimitBytes); err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}

	now := time.Now()
	exp := laterOf(now, u.ExpireAt).AddDate(0, int(req.DurationMonth), 0) // 账户还没用完的时间不能丢
	slug, err := GenerateUserSlug(u.Username)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	subToken, err := GenerateUserToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	seed, err := GenerateTicketSeed()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	subID := fmt.Sprintf("sub_%s", slug)

	sub := &Subscription{
		SubID:         subID,
		UserID:        u.ID,
		UserUUID:      u.UUID,
		SubSlug:       slug,
		SubToken:      subToken,
		SubTicketSeed: seed,
		PlanName:      req.PlanName,
		LimitBytes:    req.LimitBytes,
		UsedBytes:     0,
		ExpireAt:      exp,
		SwitchStatus:  "on",
		Status:        true,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	if err := h.svc.store.CreateSubscription(sub); err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	if err := h.svc.store.ExtendExpiry(u.ID, sub.ExpireAt); err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"code": 0, "data": sub})
}

func (h *UserHandler) SwitchSubscription(w http.ResponseWriter, r *http.Request) {
	subID := r.PathValue("id")
	var req struct {
		SwitchStatus string `json:"switch_status"` // "on" or "off"
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeJSON(w, http.StatusBadRequest, errResp(1002, "invalid json body: "+err.Error()))
			return
		}
	}
	if req.SwitchStatus != "on" && req.SwitchStatus != "off" {
		req.SwitchStatus = "off"
	}
	if err := h.svc.store.UpdateSubscriptionSwitch(subID, req.SwitchStatus); err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "message": "switch updated", "switch_status": req.SwitchStatus})
}

func (h *UserHandler) DeleteSubscription(w http.ResponseWriter, r *http.Request) {
	subID := r.PathValue("id")
	var subSlug string
	var ownerID uint64
	if sb, err := h.svc.store.GetSubscription(subID); err == nil && sb != nil {
		subSlug, ownerID = sb.SubSlug, sb.UserID
	}
	if err := h.svc.DeleteSubscription(subID); err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	if subSlug != "" {
		h.revokeStale([]string{subSlug}, h.userSlugs(ownerID)) // 用户级订阅码仍在用则不撤
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "message": "subscription deleted"})
}

func (h *UserHandler) RenewSubscription(w http.ResponseWriter, r *http.Request) {
	subID := r.PathValue("id")
	var req struct {
		PlanMonths int32 `json:"duration_months"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeJSON(w, http.StatusBadRequest, errResp(1002, "invalid json body: "+err.Error()))
			return
		}
	}
	if req.PlanMonths <= 0 {
		req.PlanMonths = 1
	}
	sub, err := h.svc.renewSubscription(subID, req.PlanMonths)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	if err := h.svc.store.ExtendExpiry(sub.UserID, sub.ExpireAt); err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": sub})
}
