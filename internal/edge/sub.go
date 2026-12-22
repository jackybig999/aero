// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2025 Aero AI System

package edge

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

type subIPLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rate.Limiter
}

var globalSubIPLimiter = &subIPLimiter{
	buckets: make(map[string]*rate.Limiter),
}

func (l *subIPLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	lim, ok := l.buckets[ip]
	if !ok {
		if len(l.buckets) >= 1024 {
			for k := range l.buckets {
				delete(l.buckets, k)
				break
			}
		}
		lim = rate.NewLimiter(rate.Every(100*time.Millisecond), 60)
		l.buckets[ip] = lim
	}
	return lim.Allow()
}

// ==========================================
// 1. Subscription Types & Data Models
// ==========================================

// SubDocument represents the native aero/3.0 subscription document
type SubDocument struct {
	Version           string      `json:"version"`
	UserID            string      `json:"userId,omitempty"`
	ExpireAt          int64       `json:"expireAt,omitempty"`
	TrafficLimitBytes int64       `json:"trafficLimitBytes,omitempty"`
	TrafficUsedBytes  int64       `json:"trafficUsedBytes,omitempty"`
	Servers           []SubServer `json:"servers"`
	CreatedAt         int64       `json:"createdAt,omitempty"`
}

func (s *SubDocument) UnmarshalJSON(data []byte) error {
	type Alias SubDocument
	aux := struct {
		*Alias
		SnakeTrafficLimit int64  `json:"traffic_limit_bytes"`
		CamelTrafficLimit int64  `json:"trafficLimitBytes"`
		SnakeTrafficUsed  int64  `json:"traffic_used_bytes"`
		CamelTrafficUsed  int64  `json:"trafficUsedBytes"`
		SnakeExpireAt     int64  `json:"expire_at"`
		SnakeUserID       string `json:"user_id"`
		SnakeCreatedAt    int64  `json:"created_at"`
	}{
		Alias: (*Alias)(s),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if s.TrafficLimitBytes == 0 {
		if aux.SnakeTrafficLimit != 0 {
			s.TrafficLimitBytes = aux.SnakeTrafficLimit
		} else if aux.CamelTrafficLimit != 0 {
			s.TrafficLimitBytes = aux.CamelTrafficLimit
		}
	}
	if s.TrafficUsedBytes == 0 {
		if aux.SnakeTrafficUsed != 0 {
			s.TrafficUsedBytes = aux.SnakeTrafficUsed
		} else if aux.CamelTrafficUsed != 0 {
			s.TrafficUsedBytes = aux.CamelTrafficUsed
		}
	}
	if s.ExpireAt == 0 && aux.SnakeExpireAt != 0 {
		s.ExpireAt = aux.SnakeExpireAt
	}
	if s.UserID == "" && aux.SnakeUserID != "" {
		s.UserID = aux.SnakeUserID
	}
	if s.CreatedAt == 0 && aux.SnakeCreatedAt != 0 {
		s.CreatedAt = aux.SnakeCreatedAt
	}
	return nil
}

// SubServer represents a single edge node entry in subscription
type SubServer struct {
	Name        string   `json:"name"`
	Host        string   `json:"host"`
	Address     string   `json:"address,omitempty"`
	IP          string   `json:"ip,omitempty"`
	Token       string   `json:"token"`
	SNI         string   `json:"sni"`
	Protocol    string   `json:"protocol"`
	PinSPKI     []string `json:"pin_spki,omitempty"`
	LineType    string   `json:"line_type,omitempty"`
	ISPAffinity string   `json:"isp_affinity,omitempty"`
	AltPorts    []int    `json:"alt_ports,omitempty"`
	ECH         string   `json:"ech,omitempty" yaml:"ech"`
	// Transports 是本节点支持的 CONNECT-IP 传输方式（C5 §3、C1 §4.1）。它由运行中的程序决定，
	// 不写入 sub_meta.json，只在输出订阅时填入，升级后无需迁移。
	Transports []string `json:"transports,omitempty"`
	// RSessions 是本节点允许的 ai 类 capsule 会话数（ADR-0023，1..maxRSessions）。同 Transports：由运行中的程序决定，
	// 不写入 sub_meta.json，只在输出订阅时填入。客户端取 min(自己的上限, RSessions)。
	RSessions int `json:"r_sessions,omitempty"`
	// TCPProxy 是本节点支持的 TCP 代理方式（C5，ADR-0030）：connect、connect-tcp。同 Transports：由运行中的程序决定，只在输出订阅时填入。
	TCPProxy []string `json:"tcp_proxy,omitempty"`
}

func (s *SubServer) UnmarshalJSON(data []byte) error {
	type Alias SubServer
	aux := struct {
		*Alias
		LegacyECHConfig string `json:"echConfig"`
		SnakeECHConfig  string `json:"ech_config"` // 旧版写入 sub_meta.json 的同义字段（只读兼容，C5 §4）
	}{
		Alias: (*Alias)(s),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if s.ECH == "" {
		s.ECH = aux.SnakeECHConfig
	}
	if s.ECH == "" {
		s.ECH = aux.LegacyECHConfig
	}
	return nil
}

// UserSub represents a user-specific subscription (e.g. /sub/username{6-char-code})
type UserSub struct {
	Username          string      `json:"username"`
	Slug              string      `json:"slug"`                        // e.g. jacky123456
	Token             string      `json:"token"`                       // user token
	ExpireAt          int64       `json:"expireAt"`                    // unix epoch seconds
	TrafficLimitBytes int64       `json:"trafficLimitBytes,omitempty"` // 本周期（自 CreatedAt 起）本节点流量上限，≤0 不限；用量来自计量（ADR-0022）
	Servers           []SubServer `json:"servers"`                     // nodes allocated to user
	Signature         string      `json:"signature,omitempty"`         // 已废弃（C5 §5）：只为读取旧版 sub_meta.json，不再写入或输出
	CreatedAt         int64       `json:"createdAt"`                   // creation timestamp

	// 以下字段随 users.db 引入（ADR-0031 D4）；零值保持旧行为：uid 为空时按 slug 派生，Disabled=false 即启用，
	// MaxDevices/BwBps 为 0 取节点默认。本部分只负责存取，启用/设备数等的执行在后续部分接线。
	UID         string   `json:"uid,omitempty"`          // 不可变；edge_ 前缀保留给本节点用户（C3 §2）
	Disabled    bool     `json:"disabled,omitempty"`     // 停用
	MaxDevices  int      `json:"max_devices,omitempty"`  // 0 = 节点默认
	BwBps       int64    `json:"bw_bps,omitempty"`       // 0 = 不限
	Tier        string   `json:"tier,omitempty"`         // 与签名 token 的 tier 同一语义（admin 不受带宽公平分配约束）
	Classes     []string `json:"classes,omitempty"`      // 与签名 token 的 classes 同一语义；空 = 不限制（旧版本行为）
	PeriodStart int64    `json:"period_start,omitempty"` // 计量周期起点；0 = 创建时刻
	Rev         int64    `json:"rev,omitempty"`          // 资源版本，每次修改 +1（C13 的 ETag）；由库维护，调用方传入的值被忽略
	UpdatedAt   int64    `json:"updated_at,omitempty"`   // 由库维护
	// PushedAt 是最近一次被中台经旧 /admin/subs 推送的 Unix 秒（0 = 从未）。非 0 即“中台管理”：username/到期/限额/token 以中台为准，
	// 节点改了会被下次推送还原，换订阅码会让推送被拒。只由推送写入，库里其它写入不改；不进 JSON（请求体不得自称被中台管理）。
	PushedAt int64 `json:"-"`
}

// errInvalidUserField 表示用户字段越界（信任边界上拒绝，调用方应返回 400）。
var errInvalidUserField = errors.New("invalid user field")

// validateUserSub 检查来自管理接口的用户字段范围（L0 §11.6 信任边界一次拒绝）。UID/Rev/UpdatedAt 不校验：
// 它们由库维护，调用方传入的值一律被忽略。
func validateUserSub(u UserSub, now time.Time) error {
	switch {
	case u.MaxDevices < 0 || u.MaxDevices > 64:
		return fmt.Errorf("%w: max_devices %d out of range 0..64", errInvalidUserField, u.MaxDevices)
	case u.BwBps < 0:
		return fmt.Errorf("%w: bw_bps must be >= 0", errInvalidUserField)
	case u.PeriodStart < 0 || u.PeriodStart > now.Add(24*time.Hour).Unix():
		return fmt.Errorf("%w: period_start out of range", errInvalidUserField)
	case u.Tier != "" && !tierPattern.MatchString(u.Tier):
		return fmt.Errorf("%w: tier format", errInvalidUserField)
	case len(u.Classes) > 4:
		return fmt.Errorf("%w: too many classes", errInvalidUserField)
	}
	// 与签名 token 的 claimsWellFormed 同一规则：值已知、不重复；另外至少含一个已实现的类别，
	// 否则（例如只填了保留值 browser/game）该用户的所有连接都会被 EDGE_CLASS_NOT_ALLOWED 拒绝。空 = 不限制。
	seen := make(map[string]bool, len(u.Classes))
	implemented := false
	for _, c := range u.Classes {
		switch {
		case !knownClass[c]:
			return fmt.Errorf("%w: unknown class %q", errInvalidUserField, c)
		case seen[c]:
			return fmt.Errorf("%w: duplicate class %q", errInvalidUserField, c)
		}
		seen[c] = true
		if _, ok := connectIPClasses[c]; ok {
			implemented = true
		}
	}
	if len(u.Classes) > 0 && !implemented {
		return fmt.Errorf("%w: classes must include at least one implemented class (default or ai)", errInvalidUserField)
	}
	return nil
}

// uid 返回本地用户的计量 uid：优先用库里不可变的 UID；没有（旧数据、测试里直接构造的值）时按 slug 派生。
func (u UserSub) uid() string {
	if u.UID != "" {
		return u.UID
	}
	return localUID(u.Slug)
}

// periodStart 返回计量周期起点：显式设置过（重置流量）用它，否则是创建时刻。
func (u UserSub) periodStart() int64 {
	if u.PeriodStart > 0 {
		return u.PeriodStart
	}
	return u.CreatedAt
}

func (u *UserSub) UnmarshalJSON(data []byte) error {
	type Alias UserSub
	aux := struct {
		*Alias
		SnakeTrafficLimit int64 `json:"traffic_limit_bytes"`
		CamelTrafficLimit int64 `json:"trafficLimitBytes"`
		SnakeExpireAt     int64 `json:"expire_at"`
		SnakeCreatedAt    int64 `json:"created_at"`
	}{
		Alias: (*Alias)(u),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if u.TrafficLimitBytes == 0 {
		if aux.SnakeTrafficLimit != 0 {
			u.TrafficLimitBytes = aux.SnakeTrafficLimit
		} else if aux.CamelTrafficLimit != 0 {
			u.TrafficLimitBytes = aux.CamelTrafficLimit
		}
	}
	if u.ExpireAt == 0 && aux.SnakeExpireAt != 0 {
		u.ExpireAt = aux.SnakeExpireAt
	}
	if u.CreatedAt == 0 && aux.SnakeCreatedAt != 0 {
		u.CreatedAt = aux.SnakeCreatedAt
	}
	return nil
}

// IsExpired returns true if the user subscription has expired
func (u *UserSub) IsExpired() bool {
	if u.ExpireAt <= 0 {
		return false
	}
	return time.Now().Unix() > u.ExpireAt
}

// SubMeta holds on-disk subscription metadata
type SubMeta struct {
	AdminSlug string             `json:"admin_slug,omitempty"`
	Document  SubDocument        `json:"document"`
	UserSubs  map[string]UserSub `json:"user_subs,omitempty"`
}

// EnsureSubParams contains parameters for bootstrapping subscription
type EnsureSubParams struct {
	Name        string
	Host        string
	Address     string
	IP          string
	Token       string
	SNI         string
	PinSPKI     []string
	LineType    string
	ISPAffinity string
	AltPorts    []int
	ECH         string
	ECHConfig   string
}

// ==========================================
// 2. Subscription Store (sub_meta.json & client-sub.json)
// ==========================================

// SubStore manages sub_meta.json and client-sub.json on disk
type SubStore struct {
	userOpMu      sync.Mutex // 用户写操作互斥（见 lockUserOps）；锁序：userOpMu 先于 mu
	mu            sync.RWMutex
	dir           string
	meta          SubMeta // meta.UserSubs 只是 users.db 的内存副本（写入时先写库、成功后才改内存）
	ndb           *nodeDB
	ownsDB        bool // true 表示 Close 时关闭 ndb；共享的由创建者关闭
	adminAccounts AdminAccountStore
	onUsersChange func() // 用户订阅增删改落盘后调用（不持锁）；本地用户配额据此刷新

	// 本节点条目的 ECH：只有服务端手里有 ECH 私钥时才下发，值只来自私钥对应的配置（SetOwnECH 设置）。
	// ownECHSet=false（没人调用过 SetOwnECH，如单元测试直接用 SubStore）时保持旧行为。
	ownECHSet   bool
	ownECH      string
	ownECHHosts map[string]bool // 本节点的主机名（小写、不含端口）

	rSessions int // 订阅里声明的 ai 类会话数（connect_ip_r_sessions）；0 取 defaultRSessions，须与 QUICServer.connectIPRSessions 一致
}

// SetRSessions 设置订阅里声明的 ai 类会话数（ADR-0023）；构造期调用，须早于首次写 client-sub.json。
func (s *SubStore) SetRSessions(n int) {
	s.mu.Lock()
	s.rSessions = n
	s.mu.Unlock()
}

// rSessionsLocked 返回订阅里声明的会话数；调用方须持有 s.mu。
func (s *SubStore) rSessionsLocked() int {
	if s.rSessions > 0 {
		return s.rSessions
	}
	return defaultRSessions
}

// SetOnUsersChange 设置用户订阅变化回调（构造期调用）。
func (s *SubStore) SetOnUsersChange(fn func()) {
	s.mu.Lock()
	s.onUsersChange = fn
	s.mu.Unlock()
}

func (s *SubStore) usersChanged() {
	s.mu.RLock()
	fn := s.onUsersChange
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

// SetAdminAccountSource 绑定管理员账号源，用于按当前管理员用户名派生 3 位随机后缀订阅 slug。
func (s *SubStore) SetAdminAccountSource(src AdminAccountStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.adminAccounts = src
}

// NewSubStore initializes or loads subscription store from dir
func NewSubStore(dir string) (*SubStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("empty data dir")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	ndb, err := openNodeDB(dir)
	if err != nil {
		return nil, err
	}
	s, err := newSubStoreOn(dir, ndb)
	if err != nil {
		_ = ndb.Close()
		return nil, err
	}
	s.ownsDB = true
	return s, nil
}

// newSubStoreOn 在已打开的节点库上创建 SubStore（生产路径与 TokenStore 共享同一个库连接，保持单写连接）。
func newSubStoreOn(dir string, ndb *nodeDB) (*SubStore, error) {
	s := &SubStore{dir: dir, ndb: ndb}
	fail := func(err error) (*SubStore, error) { return nil, err }
	path := s.metaPath()
	var legacy map[string]UserSub
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(data, &s.meta); err != nil {
			return fail(fmt.Errorf("parse sub meta: %w", err))
		}
		legacy = s.meta.UserSubs
	case !os.IsNotExist(err):
		return fail(err)
	}
	// 旧版本把用户放在 sub_meta.json：首次打开新库时一次性导入（先归档、单事务、可重试）；之后用户只在 users.db。
	imported, err := ndb.importLegacyUsers(dir, path, legacy)
	if err != nil {
		return fail(fmt.Errorf("migrate users: %w", err))
	}
	users, err := ndb.loadUsers()
	if err != nil {
		return fail(fmt.Errorf("load users: %w", err))
	}
	s.meta.UserSubs = users
	if imported { // 用户已进库：把它们从 sub_meta.json 里去掉（归档副本留在 archive/）
		s.mu.Lock()
		err = s.saveLocked()
		s.mu.Unlock()
		if err != nil {
			log.Printf("[EDGE] [WARN] rewrite sub_meta.json after user migration: %v", err)
		}
	}
	return s, nil
}

// Close 关闭自己打开的节点库连接（共享的连接由创建者关闭）。
func (s *SubStore) Close() error {
	if s == nil || !s.ownsDB {
		return nil
	}
	return s.ndb.Close()
}

func (s *SubStore) metaPath() string { return filepath.Join(s.dir, "sub_meta.json") }

// hostOnly 取 host[:port] 的主机部分，小写。
func hostOnly(v string) string {
	v = strings.TrimSpace(v)
	if h, _, err := net.SplitHostPort(v); err == nil {
		v = h
	}
	return strings.ToLower(strings.Trim(v, "[]"))
}

// SetOwnECH 设置本节点条目应下发的 ECH 配置（Base64 的 ECHConfigList；没有私钥传 ""）以及本节点的主机名，
// 并立刻纠正已落盘的本节点条目（默认条目与所有用户订阅里指向本节点的条目）。必须在 Ensure 之前调用。
//
// 背景：订阅里的 ech 若没有对应私钥，客户端握手必然失败且不回退明文。旧版本的配置字符串（edge.json 的 ech）、
// sub_meta.json 里的旧文档与旧用户订阅都可能带着失效的 ech，只清一处会被另一处写回，所以统一以“私钥是否存在”为准。
// 别的节点的条目（中台推送的多节点订阅）不是本节点的私钥能担保的，不碰。
func (s *SubStore) SetOwnECH(hosts []string, ech string) error {
	s.mu.Lock()
	s.ownECHSet = true
	s.ownECH = strings.TrimSpace(ech)
	s.ownECHHosts = make(map[string]bool)
	for _, h := range hosts {
		if h = hostOnly(h); h != "" {
			s.ownECHHosts[h] = true
		}
	}
	changed := false
	for i := range s.meta.Document.Servers {
		if s.meta.Document.Servers[i].ECH != s.ownECH { // 默认条目都是本节点的
			s.meta.Document.Servers[i].ECH = s.ownECH
			changed = true
		}
	}
	var fixedUsers []UserSub
	for _, u := range s.meta.UserSubs {
		fixed, c := s.applyOwnECHLocked(u.Servers)
		if c {
			u.Servers = fixed
			fixedUsers = append(fixedUsers, u)
		}
	}
	var err error
	if len(fixedUsers) > 0 { // 先写库（一个事务），成功后才改内存副本
		var stored []UserSub
		if stored, err = s.ndb.putUsers(fixedUsers); err == nil {
			for _, u := range stored {
				s.meta.UserSubs[u.Slug] = u
			}
			changed = true
		}
	}
	if err == nil && changed {
		if err = s.saveLocked(); err == nil {
			err = s.writeClientSubLocked()
		}
	}
	s.mu.Unlock()
	return err
}

func (s *SubStore) isOwnServerLocked(sv SubServer) bool {
	return s.ownECHHosts[hostOnly(sv.Host)] || s.ownECHHosts[hostOnly(sv.Address)]
}

// applyOwnECHLocked 返回 servers 的副本，其中本节点的条目 ech 被纠正为 s.ownECH；changed 表示有改动。
// 未调用过 SetOwnECH 时原样返回。调用者须持有 s.mu。
func (s *SubStore) applyOwnECHLocked(servers []SubServer) ([]SubServer, bool) {
	if !s.ownECHSet {
		return servers, false
	}
	var out []SubServer
	for i, sv := range servers {
		if sv.ECH != s.ownECH && s.isOwnServerLocked(sv) {
			if out == nil {
				out = make([]SubServer, len(servers))
				copy(out, servers)
			}
			out[i].ECH = s.ownECH
		}
	}
	if out == nil {
		return servers, false
	}
	return out, true
}

// Ensure updates default server, and persists both sub_meta.json and client-sub.json
func (s *SubStore) Ensure(p EnsureSubParams) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if p.Name == "" {
		p.Name = "default"
	}
	if p.SNI == "" {
		p.SNI = "localhost"
	}

	host := p.Host
	if host == "" {
		host = p.Address
	}
	var primaryPort int
	if h, portStr, err := net.SplitHostPort(host); err == nil {
		if pNum, err := strconv.Atoi(portStr); err == nil && pNum > 0 {
			primaryPort = pNum
		}
		if portStr == "443" || portStr == "" {
			host = h
		}
	}
	if primaryPort <= 0 && p.Address != "" {
		if _, portStr, err := net.SplitHostPort(p.Address); err == nil {
			if pNum, err := strconv.Atoi(portStr); err == nil && pNum > 0 {
				primaryPort = pNum
			}
		}
	}
	if primaryPort <= 0 {
		primaryPort = 443
	}

	altPorts := p.AltPorts
	if len(altPorts) == 0 {
		candidates := StandardCandidatePorts
		if primaryPort == 443 {
			altPorts = append([]int(nil), candidates...)
		} else {
			altPorts = []int{443}
			for _, cp := range candidates {
				if cp != primaryPort {
					altPorts = append(altPorts, cp)
				}
			}
		}
	} else {
		filtered := make([]int, 0, len(altPorts))
		seen := make(map[int]bool)
		for _, cp := range altPorts {
			if cp > 0 && cp != primaryPort && !seen[cp] {
				seen[cp] = true
				filtered = append(filtered, cp)
			}
		}
		altPorts = filtered
	}

	ip := p.IP
	if ip == "" {
		if parsed := net.ParseIP(host); parsed != nil && parsed.To4() != nil {
			ip = parsed.String()
		}
	}

	echVal := strings.TrimSpace(p.ECHConfig)
	if echVal == "" {
		echVal = strings.TrimSpace(p.ECH)
	}
	if echVal == "" && len(s.meta.Document.Servers) > 0 {
		echVal = s.meta.Document.Servers[0].ECH
	}
	if s.ownECHSet { // 以私钥为准：没有私钥时一律为空，不再沿用配置字符串或旧文档里的值
		echVal = s.ownECH
	}

	srvAddr := p.Address
	if primaryPort == 443 {
		if h, _, err := net.SplitHostPort(srvAddr); err == nil {
			srvAddr = h
		} else if strings.HasSuffix(srvAddr, ":443") {
			srvAddr = strings.TrimSuffix(srvAddr, ":443")
		}
	}

	srv := SubServer{
		Name:        p.Name,
		Host:        host,
		Address:     srvAddr,
		IP:          ip,
		Token:       p.Token,
		SNI:         p.SNI,
		Protocol:    "connect-ip",
		PinSPKI:     p.PinSPKI,
		LineType:    p.LineType,
		ISPAffinity: p.ISPAffinity,
		AltPorts:    altPorts,
		ECH:         echVal,
	}

	doc := SubDocument{
		Version:   "aero/3.0",
		CreatedAt: time.Now().Unix(),
		Servers:   []SubServer{srv},
	}
	s.meta.Document = doc

	if err := s.saveLocked(); err != nil {
		return err
	}
	return s.writeClientSubLocked()
}

func (s *SubStore) saveLocked() error {
	m := s.meta
	m.UserSubs = nil // 用户在 users.db，不再写进 sub_meta.json
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.metaPath(), data, 0o600)
}

// withCapabilities 返回订阅文档的副本，每个节点都带上本程序支持的传输方式与 ai 类会话数；不修改原文档。
func (d SubDocument) withCapabilities(rSessions int) SubDocument {
	servers := make([]SubServer, len(d.Servers))
	copy(servers, d.Servers)
	for i := range servers {
		servers[i].Transports = supportedTransports()
		servers[i].TCPProxy = supportedTCPProxy()
		servers[i].RSessions = rSessions
	}
	d.Servers = servers
	return d
}

func (s *SubStore) writeClientSubLocked() error {
	doc := s.meta.Document
	doc.Servers, _ = s.applyOwnECHLocked(doc.Servers)
	data, err := json.MarshalIndent(doc.withCapabilities(s.rSessionsLocked()), "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.dir, "client-sub.json"), data, 0o600)
}

func isValidAdminSlugFor(slug, username string) bool {
	if !ValidAdminUsername(username) || len(slug) != len(username)+3 || !strings.HasPrefix(slug, username) {
		return false
	}
	for i := len(username); i < len(slug); i++ {
		if c := slug[i]; !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

// AdminSlug 返回管理员订阅 slug（{管理员用户名}{3位随机码}）；未绑定或账号未初始化时返回 ""。
func (s *SubStore) AdminSlug() string {
	s.mu.RLock()
	src, cur := s.adminAccounts, s.meta.AdminSlug
	s.mu.RUnlock()
	if src == nil {
		return ""
	}
	acct, err := src.Load()
	if err != nil || !ValidAdminUsername(acct.Username) {
		return ""
	}
	if isValidAdminSlugFor(cur, acct.Username) {
		return cur
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if isValidAdminSlugFor(s.meta.AdminSlug, acct.Username) {
		return s.meta.AdminSlug
	}
	next := ""
	for i := 0; i < 8 && next == ""; i++ { // 避开已存在的用户 slug；3 位随机码撞车概率极低，8 次仍撞则放弃
		suf, err := randomFromAlphabet(adminUsernameAlphabet, 3)
		if err != nil {
			return ""
		}
		if _, exists := s.meta.UserSubs[acct.Username+suf]; !exists {
			next = acct.Username + suf
		}
	}
	if next == "" {
		return ""
	}
	prev := s.meta.AdminSlug
	s.meta.AdminSlug = next
	if err := s.saveLocked(); err != nil {
		s.meta.AdminSlug = prev // 没落盘的 slug 不能留在内存里，否则下次直接用它、重启后又变
		return ""
	}
	return next
}

// Dir returns the data directory
func (s *SubStore) Dir() string { return s.dir }

// Document returns copy of default subscription document
func (s *SubStore) Document() SubDocument {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.meta.Document
}

// tokenUsedByOther 报告 token 是否已属于 slug 以外的另一个用户。
func (s *SubStore) tokenUsedByOther(token, slug string) bool {
	if token == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for k, u := range s.meta.UserSubs {
		if k != slug && u.Token == token {
			return true
		}
	}
	return false
}

// UpsertUserSub adds or updates a user-specific subscription（整条写入：调用方负责给出完整的用户，节点自己的入口——控制台、CLI——用它）。
func (s *SubStore) UpsertUserSub(sub UserSub) error {
	if _, err := s.upsertUserSub(sub, upsertWhole); err != nil {
		return err
	}
	s.usersChanged()
	return nil
}

// PushUserSub 是旧 /admin/subs 全量推送（中台）的写入口，合并语义（ADR-0031 第 3 部分）：
// 用户已存在时只覆盖**中台拥有**的字段（username、token、expireAt、trafficLimitBytes、servers，以及推送里明确给出的 createdAt），
// **节点拥有**的字段（Disabled、MaxDevices、BwBps、Tier、Classes、PeriodStart）保持原值，只有节点自己的入口（PATCH、控制台）能改；
// 用户不存在时按推送里的值创建（含这些初值）。否则每次推送都会把节点上的停用、设备数、重置过的周期起点清零。
func (s *SubStore) PushUserSub(sub UserSub) error {
	if _, err := s.upsertUserSub(sub, upsertPush); err != nil {
		return err
	}
	s.usersChanged()
	return nil
}

// nodeOwnedFields 把 prev 里节点拥有的字段带到 sub 上（推送合并用）。
func nodeOwnedFields(sub *UserSub, prev UserSub) {
	sub.Disabled, sub.MaxDevices, sub.BwBps = prev.Disabled, prev.MaxDevices, prev.BwBps
	sub.Tier, sub.Classes, sub.PeriodStart = prev.Tier, append([]string(nil), prev.Classes...), prev.PeriodStart
}

// upsertMode 区分写入口：整条写入、中台推送（合并）、创建（拒绝已存在的订阅码与同名用户）。
type upsertMode int

const (
	upsertWhole upsertMode = iota
	upsertPush
	upsertCreate
)

func (s *SubStore) upsertUserSub(sub UserSub, mode upsertMode) (UserSub, error) {
	adminSlug := s.AdminSlug()
	s.mu.Lock()
	defer s.mu.Unlock()
	if mode == upsertPush {
		sub.PushedAt = time.Now().Unix()
	} else {
		sub.PushedAt = 0 // 非推送写入不带标记（SQL 里 0 = 保持原值）
	}
	if prev, ok := s.meta.UserSubs[sub.Slug]; ok && mode == upsertPush {
		nodeOwnedFields(&sub, prev)
		if sub.CreatedAt == 0 { // 推送没带 createdAt：保持原值（否则没有显式周期起点的用户每次推送都会重置本周期流量）
			sub.CreatedAt = prev.CreatedAt
		}
	}
	if s.meta.UserSubs == nil {
		s.meta.UserSubs = make(map[string]UserSub)
	}
	if sub.Slug == "" {
		return UserSub{}, fmt.Errorf("empty slug")
	}
	if (adminSlug != "" && sub.Slug == adminSlug) || (s.meta.AdminSlug != "" && sub.Slug == s.meta.AdminSlug) {
		return UserSub{}, fmt.Errorf("%w: slug conflicts with admin subscription", errUserExists) // 不回显 slug（含订阅码）
	}
	if err := validateUserSub(sub, time.Now()); err != nil {
		return UserSub{}, err
	}
	if s.ndb.isRetiredToken(sub.Token) { // 换订阅码时被换掉的旧 token：不能经任何入口重新登记（中台仍用旧 token 推送时尤其）
		return UserSub{}, fmt.Errorf("%w: token has been retired by a link rotation", errInvalidUserField)
	}
	if sub.Token != "" {
		for slug, other := range s.meta.UserSubs { // 同一个 token 不能属于两个用户：校验器按 token 索引，撤销一个会连带另一个
			if slug != sub.Slug && other.Token == sub.Token {
				return UserSub{}, fmt.Errorf("%w: token already belongs to another user", errInvalidUserField)
			}
		}
	}
	if mode == upsertCreate {
		if err := s.checkNewUserLocked(sub); err != nil {
			return UserSub{}, err
		}
	}
	if sub.CreatedAt == 0 {
		sub.CreatedAt = time.Now().Unix()
	}
	// If no specific servers assigned, inherit default server and replace token
	if len(sub.Servers) == 0 && len(s.meta.Document.Servers) > 0 {
		defaultSrv := s.meta.Document.Servers[0]
		defaultSrv.Token = sub.Token
		sub.Servers = []SubServer{defaultSrv}
	}

	sub.Signature = "" // 已废弃（C5 §5）
	// 先写库：失败则内存副本不变（不会出现“内存里有、重启后消失”或相反）。库沿用已有用户的 uid，新用户在此生成。
	stored, err := s.ndb.putUser(sub)
	if err != nil {
		return UserSub{}, err
	}
	s.meta.UserSubs[stored.Slug] = stored
	return stored, nil
}

// AdminDocument returns the dedicated admin subscription document with permanent validity and unlimited quota
func (s *SubStore) AdminDocument() SubDocument {
	s.mu.RLock()
	defer s.mu.RUnlock()
	doc := s.meta.Document
	doc.Servers, _ = s.applyOwnECHLocked(doc.Servers) // 与用户订阅一样，输出层再纠正一次本节点条目的 ech
	doc.UserID = "admin"
	doc.ExpireAt = 0          // permanent validity
	doc.TrafficLimitBytes = 0 // unlimited traffic
	doc.TrafficUsedBytes = 0
	return doc.withCapabilities(s.rSessionsLocked())
}

// AdminDocumentJSON formats the admin subscription document into JSON
func (s *SubStore) AdminDocumentJSON() ([]byte, error) {
	doc := s.AdminDocument()
	return json.Marshal(doc)
}

// GetUserSub retrieves a user subscription by slug。
// 返回的是落盘的原值（机器接口与控制台用，客户端不会拿去连接）；面向客户端的输出（UserDocumentJSON、AdminDocument、
// client-sub.json）里本节点条目的 ech 已按私钥纠正。
func (s *SubStore) GetUserSub(slug string) (UserSub, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.meta.UserSubs == nil {
		return UserSub{}, false
	}
	sub, ok := s.meta.UserSubs[slug]
	return sub, ok
}

// ListUserSubs lists all user subscriptions
func (s *SubStore) ListUserSubs() []UserSub {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]UserSub, 0, len(s.meta.UserSubs))
	for _, sub := range s.meta.UserSubs {
		out = append(out, sub)
	}
	return out
}

// DeleteUserSub deletes a user subscription by slug
func (s *SubStore) DeleteUserSub(slug string) error {
	if err := s.deleteUserSub(slug); err != nil {
		return err
	}
	s.usersChanged()
	return nil
}

func (s *SubStore) deleteUserSub(slug string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.meta.UserSubs == nil {
		return nil
	}
	if _, ok := s.meta.UserSubs[slug]; !ok {
		return nil
	}
	if err := s.ndb.deleteUser(slug); err != nil { // 先写库，失败则内存副本不变
		return err
	}
	delete(s.meta.UserSubs, slug)
	return nil
}

// UserDocumentJSON formats a UserSub into subscription JSON；usedBytes 为本周期真实用量（未计量时 0，仅展示）。
func (s *SubStore) UserDocumentJSON(sub UserSub, usedBytes int64) ([]byte, error) {
	servers := sub.Servers
	s.mu.RLock()
	if len(servers) == 0 {
		servers = s.meta.Document.Servers
	}
	servers, _ = s.applyOwnECHLocked(servers) // 本节点条目的 ech 以私钥为准（别的节点的不碰）
	rSessions := s.rSessionsLocked()
	s.mu.RUnlock()
	if sub.Token != "" && len(servers) > 0 {
		userServers := make([]SubServer, len(servers))
		copy(userServers, servers)
		for i := range userServers {
			userServers[i].Token = sub.Token
		}
		servers = userServers
	}
	doc := SubDocument{
		Version:           "aero/3.0",
		UserID:            sub.Username,
		ExpireAt:          sub.ExpireAt,
		TrafficLimitBytes: sub.TrafficLimitBytes,
		TrafficUsedBytes:  usedBytes,
		Servers:           servers,
		CreatedAt:         sub.CreatedAt,
	}
	return json.Marshal(doc.withCapabilities(rSessions))
}

// ExtractSPKIPin extracts SPKI SHA-256 base64 pin from TLS certificate
func ExtractSPKIPin(cert *tls.Certificate) (string, error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return "", fmt.Errorf("empty certificate")
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

// ==========================================
// 4. HTTP Subscription Handler (/sub/*)
// ==========================================

// SubHandler serves subscription endpoints
type SubHandler struct {
	Store *SubStore
	// Quota 返回本地用户本周期真实用量（metered=false 表示未计量）与是否已超额；nil 视为未计量
	Quota func(UserSub) (used int64, metered, over bool)
	// CoverName 是伪装页站点名（与 ServerConfig.CoverName 一致）；未命中的 /sub/ 请求用伪装页作正文。
	CoverName string
	// Cover 非空时是运维自定义的伪装页（ServerConfig.CoverFile），优先于内置页面。
	Cover []byte
}

// notFound 对未命中的 /sub/ 路径返回 404 + 伪装页正文，而不是 Go 默认的纯文本 “404 page not found”
// （/sub/ 是本系统独有的路径，扫描器一碰到就能凭那 19 个字节认出）。状态码不变，订阅客户端只看状态码。
func (h *SubHandler) notFound(w http.ResponseWriter) {
	h.coverStatus(w, http.StatusNotFound, "")
}

// coverStatus 以指定状态码返回伪装页正文。扫描器可触发的拒绝（未命中、方法不允许、限速）都走这里，
// 不用 http.Error 的纯文本：别的路径返回的是 HTML 伪装页，纯文本会让 /sub/ 显得与众不同。
// allow 非空时写入 Allow 头（405 要求）。
func (h *SubHandler) coverStatus(w http.ResponseWriter, code int, allow string) {
	if allow != "" {
		w.Header().Set("Allow", allow)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	page := h.Cover
	if len(page) == 0 {
		page = renderCover(h.CoverName)
	}
	_, _ = w.Write(page)
}

// TryServe handles GET /sub/{slug}：用户 {用户名}{6位随机码} 或管理员 {管理员用户名}{3位随机码}
func (h *SubHandler) TryServe(w http.ResponseWriter, r *http.Request) bool {
	if h == nil || h.Store == nil {
		return false
	}
	path := r.URL.Path
	if !strings.HasPrefix(path, "/sub/") {
		return false
	}

	clientIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	if clientIP == "" {
		clientIP = r.RemoteAddr
	}
	// IPv6 按 /64 归并（与 AuthFailureJail 一致）：否则同一 /64 内换地址即可绕过限速。
	if !globalSubIPLimiter.allow(ipBucketKey(clientIP)) {
		h.coverStatus(w, http.StatusTooManyRequests, "")
		return true
	}

	secret := strings.TrimPrefix(path, "/sub/")
	secret = strings.Trim(secret, "/")
	if secret == "" || strings.Contains(secret, "/") || strings.Contains(secret, "..") || strings.Contains(secret, "\\") {
		h.notFound(w)
		return true
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.coverStatus(w, http.StatusMethodNotAllowed, "GET, HEAD")
		return true
	}

	// 1. Check user slug (/sub/{username}{6random})
	if userSub, found := h.Store.GetUserSub(secret); found {
		if userSub.IsExpired() {
			http.Error(w, "subscription expired", http.StatusForbidden)
			return true
		}
		var used int64
		if h.Quota != nil {
			u, metered, over := h.Quota(userSub)
			if over {
				http.Error(w, "traffic limit exceeded", http.StatusForbidden)
				return true
			}
			if metered {
				used = u
			}
		}
		body, err := h.Store.UserDocumentJSON(userSub, used)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return true
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(body)
		}
		return true
	}

	// 2. 管理员订阅（永久、不限量）只经 /sub/{admin}{3random} 提供，恒定时间比较；未初始化时不匹配。
	adminSlug := h.Store.AdminSlug()
	if adminSlug == "" || subtle.ConstantTimeCompare([]byte(secret), []byte(adminSlug)) != 1 {
		h.notFound(w)
		return true
	}
	body, err := h.Store.AdminDocumentJSON()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return true
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
	return true
}

// BootstrapSubscription ensures data directory, updates sub_meta.json, writes client-sub.json, and returns SubStore
func BootstrapSubscription(cfg ServerConfig, cert *tls.Certificate) (*SubStore, string, error) {
	return bootstrapSubscription(cfg, cert, nil)
}

// bootstrapSubscription 同 BootstrapSubscription；ndb 非 nil 时共享该库连接（调用方负责关闭），否则自己打开。
func bootstrapSubscription(cfg ServerConfig, cert *tls.Certificate, ndb *nodeDB) (*SubStore, string, error) {
	dir := cfg.DataDir
	if dir == "" {
		dir = "./data"
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		absDir = dir
	}
	var store *SubStore
	if ndb != nil {
		store, err = newSubStoreOn(absDir, ndb)
	} else {
		store, err = NewSubStore(absDir)
	}
	if err != nil {
		return nil, "", err
	}
	store.SetRSessions(cfg.ConnectIPRSessions) // 须早于 Ensure：它会写 client-sub.json

	host := strings.TrimSpace(cfg.AdvertiseHost)
	if host == "" {
		host = cfg.Domain
	}
	if host == "" || host == "cdn-aero.com" || host == "localhost" {
		host = "127.0.0.1"
	}
	tlsPort := 443
	if cfg.Listen != "" {
		if _, portStr, err := net.SplitHostPort(cfg.Listen); err == nil {
			if p, err := strconv.Atoi(portStr); err == nil && p > 0 {
				tlsPort = p
			}
		}
	}
	var addr string
	if tlsPort == 443 || tlsPort <= 0 {
		addr = host
	} else {
		addr = fmt.Sprintf("%s:%d", host, tlsPort)
	}

	sni := cfg.Domain
	if sni == "" {
		sni = "localhost"
	}

	var pins []string
	if cert != nil {
		if pin, err := ExtractSPKIPin(cert); err == nil && pin != "" {
			pins = []string{pin}
		}
	}

	altPorts := cfg.AltPorts
	if len(altPorts) == 0 && len(cfg.AltListenPorts) > 0 {
		altPorts = append([]int(nil), cfg.AltListenPorts...)
	}
	if len(altPorts) == 0 {
		altPorts = append([]int(nil), StandardCandidatePorts...)
	}

	// 本节点条目的 ech 只取自私钥（没有私钥为空）；配置里的 ech 字符串不再下发
	if cfg.ECH != "" && cfg.echConfigList == "" {
		log.Printf("[EDGE] [WARN] config key \"ech\" is set but this node has no ECH private key (ech_enabled=false); it is ignored and not published")
	}
	if err := store.SetOwnECH([]string{cfg.Domain, cfg.AdvertiseHost, host, cfg.IP}, cfg.echConfigList); err != nil {
		_ = store.Close()
		return nil, "", fmt.Errorf("apply ECH to subscription: %w", err)
	}
	if err := store.Ensure(EnsureSubParams{
		Name:        "default",
		Address:     addr,
		IP:          cfg.IP,
		Token:       cfg.Token,
		SNI:         sni,
		PinSPKI:     pins,
		LineType:    cfg.LineType,
		ISPAffinity: cfg.ISPAffinity,
		AltPorts:    altPorts,
		ECH:         cfg.ECH,
	}); err != nil {
		_ = store.Close()
		return nil, "", err
	}

	return store, absDir, nil
}

// FormatZeroPortSubURL formats clean zero-port URL: https://{host}/sub/{slug}
func FormatZeroPortSubURL(domainOrHost, slug string) string {
	raw := strings.TrimSpace(domainOrHost)
	raw = strings.TrimPrefix(raw, "http://")
	raw = strings.TrimPrefix(raw, "https://")
	if idx := strings.Index(raw, "/"); idx != -1 {
		raw = raw[:idx]
	}
	host, _, err := net.SplitHostPort(raw)
	if err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	if raw == "" {
		raw = "127.0.0.1"
	}
	if ip := net.ParseIP(raw); ip != nil && ip.To4() == nil {
		raw = "[" + raw + "]"
	}
	cleanSlug := strings.TrimPrefix(slug, "/")
	return fmt.Sprintf("https://%s/sub/%s", raw, cleanSlug)
}
