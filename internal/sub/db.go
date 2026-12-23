// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// AERO Platform Master Database (aero.db) - 100% Pure Go SQLite (Zero CGO)
package sub

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type Plan struct {
	ID             int64     `json:"id"`
	Name           string    `json:"name"`
	PeriodType     string    `json:"period_type"`
	PeriodValue    int32     `json:"period_value"`
	DurationMonths int32     `json:"duration_months"`
	PriceCents     int64     `json:"price_cents"`
	TrafficBytes   int64     `json:"traffic_bytes"`
	AssignedNodes  []string  `json:"assigned_nodes"`
	Status         bool      `json:"status"`
	SortOrder      int       `json:"sort_order"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type AeroDB struct {
	mu         sync.RWMutex
	db         *sql.DB
	payDB      *AeroPayDB
	nodesCache []*Node
}

func NewAeroDB(dbPath string, payDB *AeroPayDB) (*AeroDB, error) {
	if dbPath == "" {
		dbPath = filepath.Join("data", "aero.db")
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, fmt.Errorf("aero db dir: %w", err)
	}

	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, fmt.Errorf("open aero db: %w", err)
	}
	db.SetMaxOpenConns(1)

	schema := `
	CREATE TABLE IF NOT EXISTS user (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		uuid TEXT UNIQUE NOT NULL,
		username TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		email TEXT DEFAULT '',
		phone TEXT DEFAULT '',
		email_verified INTEGER DEFAULT 0,
		phone_verified INTEGER DEFAULT 0,
		role TEXT DEFAULT 'user',
		status INTEGER DEFAULT 1,
		is_staff INTEGER DEFAULT 0,
		plan_name TEXT DEFAULT '',
		plan_months INTEGER DEFAULT 0,
		price_cents INTEGER DEFAULT 0,
		sub_slug TEXT DEFAULT '',
		sub_token TEXT DEFAULT '',
		sub_ticket_seed TEXT DEFAULT '',
		assigned_nodes_json TEXT DEFAULT '[]',
		expire_at TEXT,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_user_username ON user(username);
	CREATE INDEX IF NOT EXISTS idx_user_slug ON user(sub_slug);

	CREATE TABLE IF NOT EXISTS plan (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		period_type TEXT NOT NULL,
		period_value INTEGER NOT NULL,
		price_cents INTEGER NOT NULL,
		traffic_bytes INTEGER NOT NULL,
		assigned_nodes_json TEXT DEFAULT '[]',
		status INTEGER DEFAULT 1,
		sort_order INTEGER DEFAULT 0,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS subscription (
		sub_id TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		user_uuid TEXT NOT NULL,
		sub_slug TEXT UNIQUE NOT NULL,
		sub_token TEXT NOT NULL,
		sub_ticket_seed TEXT NOT NULL,
		plan_id INTEGER DEFAULT 0,
		plan_name TEXT NOT NULL,
		assigned_nodes_json TEXT DEFAULT '[]',
		limit_bytes INTEGER NOT NULL,
		used_bytes INTEGER DEFAULT 0,
		expire_at TEXT NOT NULL,
		switch_status TEXT DEFAULT 'on',
		status INTEGER DEFAULT 1,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_sub_slug ON subscription(sub_slug);

	CREATE TABLE IF NOT EXISTS subscription_revocation (
		order_no TEXT PRIMARY KEY,
		sub_id TEXT NOT NULL,
		created_at TEXT NOT NULL
	);

	-- 订单已开通/续期的标记：与续期或新开订阅同一事务写入，同一订单（首单或续费入账记录）只续期/开通一次。
	-- kind 为 create（本订单新开的订阅）或 renew（续期已有订阅）：重试时据此决定是否重做新开后的用户侧赋值。
	CREATE TABLE IF NOT EXISTS subscription_fulfillment (
		order_no TEXT PRIMARY KEY,
		sub_id TEXT NOT NULL,
		kind TEXT NOT NULL DEFAULT 'renew',
		created_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_sub_user ON subscription(user_id);

	CREATE TABLE IF NOT EXISTS order_record (
		order_no TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		sub_id TEXT DEFAULT '',
		plan_id INTEGER NOT NULL,
		plan_name TEXT NOT NULL,
		assigned_nodes_json TEXT DEFAULT '[]',
		amount_cents INTEGER NOT NULL,
		pay_channel TEXT NOT NULL,
		status TEXT NOT NULL,
		created_at TEXT NOT NULL,
		paid_at TEXT,
		plan_traffic_bytes INTEGER NOT NULL DEFAULT 0,
		plan_months INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS idx_order_user ON order_record(user_id);

	CREATE TABLE IF NOT EXISTS node (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		vps_id INTEGER DEFAULT 0,
		name TEXT UNIQUE NOT NULL,
		region TEXT DEFAULT 'global',
		address TEXT NOT NULL,
		protocol TEXT DEFAULT 'quic',
		port INTEGER DEFAULT 443,
		purity_score INTEGER DEFAULT 100,
		latency_ms INTEGER DEFAULT 35,
		bandwidth_mbps INTEGER DEFAULT 1000,
		weight INTEGER DEFAULT 10,
		status INTEGER DEFAULT 1,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS vps (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT UNIQUE NOT NULL,
		ip TEXT NOT NULL,
		ssh_port INTEGER DEFAULT 22,
		ssh_username TEXT DEFAULT 'root',
		ssh_password_enc BLOB,
		domain TEXT DEFAULT '',
		remark TEXT DEFAULT '',
		status TEXT DEFAULT 'registered',
		health_score INTEGER DEFAULT 100,
		tier INTEGER DEFAULT 2,
		capacity_state TEXT DEFAULT 'ready',
		installed INTEGER DEFAULT 0,
		metrics_json TEXT DEFAULT '',
		purity_score INTEGER DEFAULT 100,
		ai_blocked INTEGER DEFAULT 0,
		google_clean INTEGER DEFAULT 1,
		cf_clean INTEGER DEFAULT 1,
		is_warp_egress INTEGER DEFAULT 0,
		last_probe_at TEXT,
		last_purity_probe_at TEXT,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);
	`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init aero schema: %w", err)
	}
	if err := migrateFulfillmentKind(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate subscription_fulfillment: %w", err)
	}
	if err := migrateOrderPlanSnapshot(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate order_record: %w", err)
	}
	if err := migrateUserAssignment(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate user assignment: %w", err)
	}

	a := &AeroDB{
		db:    db,
		payDB: payDB,
	}

	a.autoSeedDefaults(dbPath)
	a.refreshCaches()
	return a, nil
}

func (a *AeroDB) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db != nil {
		return a.db.Close()
	}
	return nil
}

func (a *AeroDB) autoSeedDefaults(dbPath string) {
	// 1. Check if user table is empty, auto-migrate from users.json
	var userCount int
	_ = a.db.QueryRow(`SELECT count(*) FROM user`).Scan(&userCount)
	if userCount == 0 {
		candidates := []string{
			filepath.Join(filepath.Dir(dbPath), "users.json"),
			filepath.Join("vpn", "data", "users.json"),
			filepath.Join("data", "users.json"),
		}
		for _, c := range candidates {
			if b, err := os.ReadFile(c); err == nil && len(b) > 0 {
				a.migrateUsersJSON(b)
				break
			}
		}
	}

	// 2. Ensure default plans exist
	var planCount int
	_ = a.db.QueryRow(`SELECT count(*) FROM plan`).Scan(&planCount)
	if planCount == 0 {
		now := time.Now().Format(time.RFC3339)
		_, _ = a.db.Exec(`INSERT INTO plan (name, period_type, period_value, price_cents, traffic_bytes, assigned_nodes_json, status, sort_order, created_at, updated_at) VALUES 
			('月度套餐', 'month', 1, 999, 107374182400, '[]', 1, 1, ?, ?),
			('季度套餐', 'month', 3, 2499, 322122547200, '[]', 1, 2, ?, ?),
			('年度套餐', 'year', 1, 7999, 1073741824000, '[]', 1, 3, ?, ?),
			('全年不限流量', 'year', 1, 12999, -1, '[]', 1, 4, ?, ?)`,
			now, now, now, now, now, now, now, now)
	}
}

func (a *AeroDB) migrateUsersJSON(data []byte) {
	var pf struct {
		Users         map[string]*User         `json:"users"`
		Orders        []*Order                 `json:"orders"`
		Subscriptions map[string]*Subscription `json:"subscriptions"`
	}
	if err := json.Unmarshal(data, &pf); err != nil {
		return
	}

	tx, err := a.db.Begin()
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().Format(time.RFC3339)

	// Migrate users
	for _, u := range pf.Users {
		if u == nil {
			continue
		}
		isStaffInt := 0
		if u.IsStaff {
			isStaffInt = 1
		}
		statusInt := 0
		if u.Status {
			statusInt = 1
		}
		nodesJSON, _ := json.Marshal(u.AssignedNodes)
		expStr := u.ExpireAt.Format(time.RFC3339)
		createdStr := u.CreatedAt.Format(time.RFC3339)
		if u.CreatedAt.IsZero() {
			createdStr = now
		}
		updatedStr := u.UpdatedAt.Format(time.RFC3339)
		if u.UpdatedAt.IsZero() {
			updatedStr = now
		}
		role := "user"
		if u.IsStaff {
			role = "superadmin"
		}

		_, _ = tx.Exec(`INSERT OR REPLACE INTO user 
			(id, uuid, username, password_hash, email, phone, role, status, is_staff, plan_name, plan_months, price_cents, sub_slug, sub_token, sub_ticket_seed, assigned_nodes_json, expire_at, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			u.ID, u.UUID, u.Username, u.PasswordHash, u.Email, u.Phone, role, statusInt, isStaffInt,
			u.PlanName, u.PlanMonths, u.PriceCents, u.SubSlug, u.SubToken, u.SubTicketSeed, string(nodesJSON), expStr, createdStr, updatedStr)
	}

	// Migrate subscriptions
	for _, s := range pf.Subscriptions {
		if s == nil {
			continue
		}
		statusInt := 0
		if s.Status {
			statusInt = 1
		}
		nodesJSON, _ := json.Marshal(s.AssignedNodes)
		expStr := s.ExpireAt.Format(time.RFC3339)
		createdStr := s.CreatedAt.Format(time.RFC3339)
		if s.CreatedAt.IsZero() {
			createdStr = now
		}
		updatedStr := s.UpdatedAt.Format(time.RFC3339)
		if s.UpdatedAt.IsZero() {
			updatedStr = now
		}
		sw := s.SwitchStatus
		if sw == "" {
			sw = "on"
			if !s.ExpireAt.IsZero() && time.Now().After(s.ExpireAt) {
				sw = "off"
			}
		}

		_, _ = tx.Exec(`INSERT OR REPLACE INTO subscription 
			(sub_id, user_id, user_uuid, sub_slug, sub_token, sub_ticket_seed, plan_id, plan_name, assigned_nodes_json, limit_bytes, used_bytes, expire_at, switch_status, status, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			s.SubID, s.UserID, s.UserUUID, s.SubSlug, s.SubToken, s.SubTicketSeed,
			s.PlanName, string(nodesJSON), s.LimitBytes, s.UsedBytes, expStr, sw, statusInt, createdStr, updatedStr)
	}

	// Migrate orders
	for _, o := range pf.Orders {
		if o == nil {
			continue
		}
		nodesJSON, _ := json.Marshal(o.AssignedNodes)
		createdStr := o.CreatedAt.Format(time.RFC3339)
		if o.CreatedAt.IsZero() {
			createdStr = now
		}
		var paidStr *string
		if o.PaidAt != nil {
			p := o.PaidAt.Format(time.RFC3339)
			paidStr = &p
		}

		_, _ = tx.Exec(`INSERT OR REPLACE INTO order_record 
			(order_no, user_id, sub_id, plan_id, plan_name, assigned_nodes_json, amount_cents, pay_channel, status, created_at, paid_at)
			VALUES (?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?)`,
			o.OrderNo, o.UserID, o.PlanID, o.PlanName, string(nodesJSON), o.AmountCents, o.PayChannel, o.Status, createdStr, paidStr)

		if a.payDB != nil {
			_ = a.payDB.RecordIncome(o)
		}
	}

	// 旧 users.json 的 traffic（按自然月的已用量）不迁移：计量周期以 usage.db 为准（ADR-0022）

	_ = tx.Commit()
}

func (a *AeroDB) refreshCaches() {
	a.mu.Lock()
	defer a.mu.Unlock()

	// 1. Refresh nodes cache
	rows, err := a.db.Query(`SELECT id, vps_id, name, region, address, protocol, port, purity_score, latency_ms, bandwidth_mbps, weight, status, created_at, updated_at FROM node WHERE status = 1 ORDER BY weight DESC`)
	if err == nil {
		var list []*Node
		for rows.Next() {
			var n Node
			var statusInt int
			var createdStr, updatedStr string
			if scanErr := rows.Scan(&n.ID, &n.VPSID, &n.Name, &n.Region, &n.Address, &n.Protocol, &n.Port,
				&n.PurityScore, &n.LatencyMS, &n.BandwidthMB, &n.Weight, &statusInt, &createdStr, &updatedStr); scanErr == nil {
				n.Status = statusInt == 1
				list = append(list, &n)
			}
		}
		rows.Close()
		a.nodesCache = list
	}
}

// GetCachedNodes returns high-speed read-only slice of active nodes (zero SQLite lock contention).
func (a *AeroDB) GetCachedNodes() []*Node {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]*Node, len(a.nodesCache))
	copy(out, a.nodesCache)
	return out
}

// ----------------------------------------------------------------------
// UserStore Interface Implementations
// ----------------------------------------------------------------------

func (a *AeroDB) CreateUser(u *User) (uint64, error) {
	now := time.Now()
	nowStr := now.Format(time.RFC3339)
	expStr := u.ExpireAt.Format(time.RFC3339)
	nodesJSON, _ := json.Marshal(u.AssignedNodes)
	statusInt := 0
	if u.Status {
		statusInt = 1
	}
	isStaffInt := 0
	if u.IsStaff {
		isStaffInt = 1
	}

	res, err := a.db.Exec(`INSERT INTO user 
		(uuid, username, password_hash, email, phone, role, status, is_staff, plan_name, plan_months, price_cents, sub_slug, sub_token, sub_ticket_seed, assigned_nodes_json, expire_at, created_at, updated_at, assign_mode, node_id)
		VALUES (?, ?, ?, ?, ?, 'user', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.UUID, u.Username, u.PasswordHash, u.Email, u.Phone, statusInt, isStaffInt,
		u.PlanName, u.PlanMonths, u.PriceCents, u.SubSlug, u.SubToken, u.SubTicketSeed, string(nodesJSON), expStr, nowStr, nowStr, u.AssignMode, u.NodeID)
	if err != nil {
		return 0, fmt.Errorf("create user: %w", err)
	}

	id, _ := res.LastInsertId()
	u.ID = uint64(id)

	return u.ID, nil
}

func (a *AeroDB) GetUser(id uint64) (*User, error) {
	row := a.db.QueryRow(`SELECT id, uuid, username, password_hash, email, phone, role, status, is_staff, plan_name, plan_months, price_cents, sub_slug, sub_token, sub_ticket_seed, assigned_nodes_json, expire_at, created_at, updated_at, assign_mode, node_id 
		FROM user WHERE id = ?`, id)
	return a.scanUser(row)
}

func (a *AeroDB) GetUserByUsername(username string) (*User, error) {
	row := a.db.QueryRow(`SELECT id, uuid, username, password_hash, email, phone, role, status, is_staff, plan_name, plan_months, price_cents, sub_slug, sub_token, sub_ticket_seed, assigned_nodes_json, expire_at, created_at, updated_at, assign_mode, node_id 
		FROM user WHERE LOWER(username) = LOWER(?)`, username)
	return a.scanUser(row)
}

func (a *AeroDB) GetUserBySlug(slug string) (*User, error) {
	row := a.db.QueryRow(`SELECT id, uuid, username, password_hash, email, phone, role, status, is_staff, plan_name, plan_months, price_cents, sub_slug, sub_token, sub_ticket_seed, assigned_nodes_json, expire_at, created_at, updated_at, assign_mode, node_id 
		FROM user WHERE sub_slug = ?`, slug)
	return a.scanUser(row)
}

func (a *AeroDB) GetUserByEmail(email string) (*User, error) {
	row := a.db.QueryRow(`SELECT id, uuid, username, password_hash, email, phone, role, status, is_staff, plan_name, plan_months, price_cents, sub_slug, sub_token, sub_ticket_seed, assigned_nodes_json, expire_at, created_at, updated_at, assign_mode, node_id 
		FROM user WHERE LOWER(email) = LOWER(?)`, strings.TrimSpace(email))
	return a.scanUser(row)
}

func (a *AeroDB) scanUser(row *sql.Row) (*User, error) {
	var u User
	var statusInt, isStaffInt int
	var nodesJSON string
	var expStr, createdStr, updatedStr string
	err := row.Scan(&u.ID, &u.UUID, &u.Username, &u.PasswordHash, &u.Email, &u.Phone, &u.Role,
		&statusInt, &isStaffInt, &u.PlanName, &u.PlanMonths, &u.PriceCents, &u.SubSlug, &u.SubToken,
		&u.SubTicketSeed, &nodesJSON, &expStr, &createdStr, &updatedStr, &u.AssignMode, &u.NodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("load user: %w", err) // 真实数据库错误不能当作“用户不存在”（C4 会据此下发删除）
	}
	u.Status = statusInt == 1
	u.IsStaff = isStaffInt == 1
	_ = json.Unmarshal([]byte(nodesJSON), &u.AssignedNodes)
	if u.AssignedNodes == nil {
		u.AssignedNodes = []string{}
	}
	if t, perr := time.Parse(time.RFC3339, expStr); perr == nil {
		u.ExpireAt = t
	}
	if t, perr := time.Parse(time.RFC3339, createdStr); perr == nil {
		u.CreatedAt = t
	}
	if t, perr := time.Parse(time.RFC3339, updatedStr); perr == nil {
		u.UpdatedAt = t
	}
	return &u, nil
}

func (a *AeroDB) ListUsers(page, pageSize int) ([]User, int, error) {
	var total int
	_ = a.db.QueryRow(`SELECT count(*) FROM user`).Scan(&total)

	offset := (page - 1) * pageSize
	if offset < 0 {
		offset = 0
	}
	rows, err := a.db.Query(`SELECT id, uuid, username, password_hash, email, phone, role, status, is_staff, plan_name, plan_months, price_cents, sub_slug, sub_token, sub_ticket_seed, assigned_nodes_json, expire_at, created_at, updated_at, assign_mode, node_id 
		FROM user ORDER BY id DESC LIMIT ? OFFSET ?`, pageSize, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var list []User
	for rows.Next() {
		var u User
		var statusInt, isStaffInt int
		var nodesJSON string
		var expStr, createdStr, updatedStr string
		if scanErr := rows.Scan(&u.ID, &u.UUID, &u.Username, &u.PasswordHash, &u.Email, &u.Phone, &u.Role,
			&statusInt, &isStaffInt, &u.PlanName, &u.PlanMonths, &u.PriceCents, &u.SubSlug, &u.SubToken,
			&u.SubTicketSeed, &nodesJSON, &expStr, &createdStr, &updatedStr, &u.AssignMode, &u.NodeID); scanErr == nil {
			u.Status = statusInt == 1
			u.IsStaff = isStaffInt == 1
			_ = json.Unmarshal([]byte(nodesJSON), &u.AssignedNodes)
			if u.AssignedNodes == nil {
				u.AssignedNodes = []string{}
			}
			if t, perr := time.Parse(time.RFC3339, expStr); perr == nil {
				u.ExpireAt = t
			}
			if t, perr := time.Parse(time.RFC3339, createdStr); perr == nil {
				u.CreatedAt = t
			}
			if t, perr := time.Parse(time.RFC3339, updatedStr); perr == nil {
				u.UpdatedAt = t
			}
			list = append(list, u)
		}
	}
	return list, total, nil
}

func (a *AeroDB) UpdateUser(id uint64, params UpdateUserParams) error {
	u, err := a.GetUser(id)
	if err != nil {
		return err
	}

	if params.Username != nil {
		newUsername := strings.TrimSpace(*params.Username)
		if newUsername != "" && newUsername != u.Username {
			if err := ValidateUsername(newUsername); err != nil {
				return err
			}
			var count int
			_ = a.db.QueryRow(`SELECT COUNT(*) FROM user WHERE LOWER(username) = LOWER(?) AND id != ?`, newUsername, id).Scan(&count)
			if count > 0 {
				return errors.New("用户名已被占用")
			}
			oldSlug := u.SubSlug
			u.Username = newUsername
			newSlug, err := GenerateUserSlug(newUsername)
			if err != nil {
				return err
			}
			u.SubSlug = newSlug
			if oldSlug != "" {
				_, _ = a.db.Exec(`UPDATE subscription SET sub_slug = ? WHERE sub_slug = ?`, u.SubSlug, oldSlug)
			}
		}
	}
	if params.Password != nil {
		newPwd := strings.TrimSpace(*params.Password)
		if newPwd != "" {
			if err := ValidatePassword(newPwd); err != nil {
				return err
			}
			u.PasswordHash = HashPassword(newPwd)
		}
	}
	if params.Phone != nil {
		u.Phone = *params.Phone
	}
	if params.Email != nil {
		u.Email = *params.Email
	}
	if params.Status != nil {
		u.Status = *params.Status
		statusInt := 0
		if u.Status {
			statusInt = 1
		}
		_, _ = a.db.Exec(`UPDATE subscription SET status = ? WHERE user_id = ?`, statusInt, id)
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
	if params.AssignedNodes != nil {
		u.AssignedNodes = *params.AssignedNodes
	}
	if params.ExpireAt != nil {
		u.ExpireAt = *params.ExpireAt
	}

	nodesJSON, _ := json.Marshal(u.AssignedNodes)
	statusInt := 0
	if u.Status {
		statusInt = 1
	}
	isStaffInt := 0
	if u.IsStaff {
		isStaffInt = 1
	}
	nowStr := time.Now().Format(time.RFC3339)
	expStr := u.ExpireAt.Format(time.RFC3339)

	if params.AssignedNodes != nil { // 管理接口显式给名单：按名单执行（空 = 全部节点）。单独写，不覆盖并发的自动分配
		if _, err := a.db.Exec(`UPDATE user SET assign_mode = ?, node_id = 0 WHERE id = ?`, listMode(*params.AssignedNodes), id); err != nil {
			return err
		}
	}

	_, err = a.db.Exec(`UPDATE user SET username = ?, password_hash = ?, sub_slug = ?, phone = ?, email = ?, status = ?, is_staff = ?, plan_name = ?, plan_months = ?, price_cents = ?, assigned_nodes_json = ?, expire_at = ?, updated_at = ? WHERE id = ?`,
		u.Username, u.PasswordHash, u.SubSlug, u.Phone, u.Email, statusInt, isStaffInt, u.PlanName, u.PlanMonths, u.PriceCents, string(nodesJSON), expStr, nowStr, id)
	return err
}

func (a *AeroDB) DeleteUser(id uint64) error {
	u, _ := a.GetUser(id)
	uuid := ""
	slug := ""
	if u != nil {
		uuid = u.UUID
		slug = u.SubSlug
	}
	_, _ = a.db.Exec(`DELETE FROM subscription WHERE user_id = ? OR (user_uuid != '' AND user_uuid = ?) OR (sub_slug != '' AND sub_slug = ?)`, id, uuid, slug)
	_, _ = a.db.Exec(`DELETE FROM order_record WHERE user_id = ?`, id)
	_, err := a.db.Exec(`DELETE FROM user WHERE id = ?`, id)
	return err
}

func (a *AeroDB) SetStaff(id uint64, isStaff bool) error {
	val := 0
	if isStaff {
		val = 1
	}
	_, err := a.db.Exec(`UPDATE user SET is_staff = ?, updated_at = ? WHERE id = ?`, val, time.Now().Format(time.RFC3339), id)
	return err
}

func (a *AeroDB) SetPassword(id uint64, hash string) error {
	_, err := a.db.Exec(`UPDATE user SET password_hash = ?, updated_at = ? WHERE id = ?`, hash, time.Now().Format(time.RFC3339), id)
	return err
}

func (a *AeroDB) UpdateSubSlug(id uint64, slug string) error {
	_, err := a.db.Exec(`UPDATE user SET sub_slug = ?, updated_at = ? WHERE id = ?`, slug, time.Now().Format(time.RFC3339), id)
	return err
}

func (a *AeroDB) Renew(id uint64, planName string, months int32, priceCents int64) (*User, error) {
	u, err := a.GetUser(id)
	if err != nil {
		return nil, err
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

	// Also renew user's subscriptions
	expStr := u.ExpireAt.Format(time.RFC3339)
	nowStr := now.Format(time.RFC3339)
	_, _ = a.db.Exec(`UPDATE subscription SET expire_at = ?, switch_status = 'on', status = 1, updated_at = ? WHERE user_id = ?`,
		expStr, nowStr, id)

	_ = a.UpdateUser(id, UpdateUserParams{
		PlanName:   &u.PlanName,
		PlanMonths: &u.PlanMonths,
		PriceCents: &u.PriceCents,
		ExpireAt:   &u.ExpireAt,
	})
	return u, nil
}

// ----------------------------------------------------------------------
// Subscription Operations
// ----------------------------------------------------------------------

func (a *AeroDB) CreateSubscription(sub *Subscription) error {
	return insertSubscription(a.db, sub)
}

// insertSubscription 写入一条新订阅（exec 为库或事务）。
func insertSubscription(exec interface {
	Exec(query string, args ...any) (sql.Result, error)
}, sub *Subscription) error {
	now := time.Now()
	nowStr := now.Format(time.RFC3339)
	expStr := sub.ExpireAt.Format(time.RFC3339)
	nodesJSON, _ := json.Marshal(sub.AssignedNodes)
	statusInt := 0
	if sub.Status {
		statusInt = 1
	}
	sw := sub.SwitchStatus
	if sw == "" {
		sw = "on"
	}

	// 纯 INSERT：sub_id 或 slug 撞库时报错（调用方换 slug 重试），不再静默替换并删掉另一条订阅。
	_, err := exec.Exec(`INSERT INTO subscription
		(sub_id, user_id, user_uuid, sub_slug, sub_token, sub_ticket_seed, plan_id, plan_name, assigned_nodes_json, limit_bytes, used_bytes, expire_at, switch_status, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sub.SubID, sub.UserID, sub.UserUUID, sub.SubSlug, sub.SubToken, sub.SubTicketSeed,
		sub.PlanName, string(nodesJSON), sub.LimitBytes, sub.UsedBytes, expStr, sw, statusInt, nowStr, nowStr)
	return err
}

// migrateFulfillmentKind 给旧版 subscription_fulfillment 补 kind 列（旧标记一律按 renew：不重做新开后的赋值，与旧行为相同）。
func migrateFulfillmentKind(db *sql.DB) error {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('subscription_fulfillment') WHERE name = 'kind'`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	_, err := db.Exec(`ALTER TABLE subscription_fulfillment ADD COLUMN kind TEXT NOT NULL DEFAULT 'renew'`)
	return err
}

// migrateUserAssignment 给 user 表补节点分配列。列默认值是 legacy：升级前的行（以及旧版本回退后写入的行）
// 因此能与本版本新建的行区分开，由 NodeAssigner.MigrateLegacy 归类；只加列，回退到旧版本不受影响。
func migrateUserAssignment(db *sql.DB) error {
	for _, col := range []struct{ name, def string }{
		{"assign_mode", "TEXT NOT NULL DEFAULT 'legacy'"},
		{"node_id", "INTEGER NOT NULL DEFAULT 0"},
	} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('user') WHERE name = ?`, col.name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		if _, err := db.Exec(`ALTER TABLE user ADD COLUMN ` + col.name + ` ` + col.def); err != nil {
			return err
		}
	}
	return nil
}

func (a *AeroDB) SetAssignment(id uint64, from, to Assignment) (bool, error) {
	res, err := a.db.Exec(`UPDATE user SET assign_mode = ?, node_id = ?, updated_at = ? WHERE id = ? AND assign_mode = ? AND node_id = ?`,
		to.Mode, to.NodeID, time.Now().Format(time.RFC3339), id, from.Mode, from.NodeID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ExtendExpiry 在一个事务里读当前到期再写（单连接：期间没有别的写入）。
func (a *AeroDB) ExtendExpiry(id uint64, until time.Time) error {
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var cur string
	if err := tx.QueryRow(`SELECT expire_at FROM user WHERE id = ?`, id).Scan(&cur); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUserNotFound
		}
		return err
	}
	if t, err := time.Parse(time.RFC3339, cur); err == nil && !until.After(t) {
		return nil
	}
	if _, err := tx.Exec(`UPDATE user SET expire_at = ?, updated_at = ? WHERE id = ?`,
		until.Format(time.RFC3339), time.Now().Format(time.RFC3339), id); err != nil {
		return err
	}
	return tx.Commit()
}

func (a *AeroDB) SetCredentials(id uint64, slug, token, seed string) error {
	_, err := a.db.Exec(`UPDATE user SET sub_slug = ?, sub_token = ?, sub_ticket_seed = ?, updated_at = ? WHERE id = ?`,
		slug, token, seed, time.Now().Format(time.RFC3339), id)
	return err
}

// laterOf 返回其中最晚的时刻。
func laterOf(t time.Time, others ...time.Time) time.Time {
	for _, o := range others {
		if o.After(t) {
			t = o
		}
	}
	return t
}

// migrateOrderPlanSnapshot 给旧版 order_record 补套餐快照列（旧订单无快照：PlanMonths=0，履约时转人工）。
func migrateOrderPlanSnapshot(db *sql.DB) error {
	for _, col := range []struct{ name, def string }{
		{"plan_traffic_bytes", "INTEGER NOT NULL DEFAULT 0"},
		{"plan_months", "INTEGER NOT NULL DEFAULT 0"},
	} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('order_record') WHERE name = ?`, col.name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		if _, err := db.Exec(`ALTER TABLE order_record ADD COLUMN ` + col.name + ` ` + col.def); err != nil {
			return err
		}
	}
	return nil
}

// fulfillmentMarkTx 读取订单的开通/续期标记（订阅号与种类）；没有返回空串。
func fulfillmentMarkTx(tx *sql.Tx, orderNo string) (subID, kind string, err error) {
	err = tx.QueryRow(`SELECT sub_id, kind FROM subscription_fulfillment WHERE order_no = ?`, orderNo).Scan(&subID, &kind)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return subID, kind, err
}

// markedFulfillment 结束事务后读回已标记的订阅（单连接：先结束事务再读）。
func (a *AeroDB) markedFulfillment(tx *sql.Tx, subID, kind string) (OrderFulfillment, error) {
	_ = tx.Rollback()
	sub, err := a.GetSubscription(subID)
	if err != nil {
		return OrderFulfillment{}, err
	}
	return OrderFulfillment{Sub: sub, Kind: kind}, nil
}

// RenewSubscriptionForOrder 因订单 orderNo 续期订阅（规则同 RenewSubscription），并在同一事务写入该订单的 renew 标记。
// 订单已有标记（上次履约中途失败，对账或重投再次进入）时不再续期，返回标记的订阅与种类，Applied=false。
func (a *AeroDB) RenewSubscriptionForOrder(orderNo, subID string, months int32, priceCents int64, planName string, notBefore time.Time) (OrderFulfillment, error) {
	tx, err := a.db.Begin()
	if err != nil {
		return OrderFulfillment{}, err
	}
	defer func() { _ = tx.Rollback() }()
	marked, kind, err := fulfillmentMarkTx(tx, orderNo)
	if err != nil {
		return OrderFulfillment{}, err
	}
	if marked != "" {
		return a.markedFulfillment(tx, marked, kind)
	}
	var expStr string
	if err := tx.QueryRow(`SELECT expire_at FROM subscription WHERE sub_id = ?`, subID).Scan(&expStr); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return OrderFulfillment{}, errors.New("subscription not found")
		}
		return OrderFulfillment{}, err
	}
	exp, err := time.Parse(time.RFC3339, expStr)
	if err != nil {
		return OrderFulfillment{}, fmt.Errorf("parse subscription expiry: %w", err)
	}
	now := time.Now()
	base := laterOf(now, exp, notBefore)
	nowStr := now.Format(time.RFC3339)
	if _, err := tx.Exec(`UPDATE subscription SET expire_at = ?, plan_name = CASE WHEN ? != '' THEN ? ELSE plan_name END,
		switch_status = 'on', status = 1, updated_at = ? WHERE sub_id = ?`,
		base.AddDate(0, int(months), 0).Format(time.RFC3339), planName, planName, nowStr, subID); err != nil {
		return OrderFulfillment{}, err
	}
	if _, err := tx.Exec(`INSERT INTO subscription_fulfillment (order_no, sub_id, kind, created_at) VALUES (?, ?, ?, ?)`,
		orderNo, subID, FulfillRenew, nowStr); err != nil {
		return OrderFulfillment{}, err
	}
	if err := tx.Commit(); err != nil {
		return OrderFulfillment{}, err
	}
	sub, err := a.GetSubscription(subID)
	if err != nil {
		return OrderFulfillment{}, err
	}
	return OrderFulfillment{Sub: sub, Applied: true, Kind: FulfillRenew}, nil
}

// CreateSubscriptionForOrder 为订单 orderNo 新开订阅，并在同一事务写入该订单的 create 标记；
// 订单已有标记时不新开，返回标记的订阅与种类，Applied=false。sub_id 或 slug 撞库时报错（调用方换 slug 重试）。
func (a *AeroDB) CreateSubscriptionForOrder(orderNo string, sub *Subscription) (OrderFulfillment, error) {
	tx, err := a.db.Begin()
	if err != nil {
		return OrderFulfillment{}, err
	}
	defer func() { _ = tx.Rollback() }()
	marked, kind, err := fulfillmentMarkTx(tx, orderNo)
	if err != nil {
		return OrderFulfillment{}, err
	}
	if marked != "" {
		return a.markedFulfillment(tx, marked, kind)
	}
	if err := insertSubscription(tx, sub); err != nil {
		return OrderFulfillment{}, err
	}
	if _, err := tx.Exec(`INSERT INTO subscription_fulfillment (order_no, sub_id, kind, created_at) VALUES (?, ?, ?, ?)`,
		orderNo, sub.SubID, FulfillCreate, time.Now().Format(time.RFC3339)); err != nil {
		return OrderFulfillment{}, err
	}
	if err := tx.Commit(); err != nil {
		return OrderFulfillment{}, err
	}
	return OrderFulfillment{Sub: sub, Applied: true, Kind: FulfillCreate}, nil
}

// RevokeSubscriptionForOrder 在一个事务里：登记“订单 orderNo 已扣”标记（重复则不再扣，返回 false），
// 读取订阅当前到期并回退 months 个月，只改 status/expire_at/updated_at，保留其余列。
func (a *AeroDB) RevokeSubscriptionForOrder(orderNo, subID string, months int32, now time.Time) (bool, error) {
	tx, err := a.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	nowStr := now.Format(time.RFC3339)
	res, err := tx.Exec(`INSERT OR IGNORE INTO subscription_revocation (order_no, sub_id, created_at) VALUES (?, ?, ?)`, orderNo, subID, nowStr)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return false, err
	} else if n == 0 {
		return false, nil
	}
	var expStr string
	if err := tx.QueryRow(`SELECT expire_at FROM subscription WHERE sub_id = ?`, subID).Scan(&expStr); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, errors.New("subscription not found")
		}
		return false, err
	}
	exp, err := time.Parse(time.RFC3339, expStr)
	if err != nil {
		return false, fmt.Errorf("parse subscription expiry: %w", err)
	}
	active, newExp := revokedExpiry(exp, months, now)
	statusInt := 0
	if active {
		statusInt = 1
	}
	if _, err := tx.Exec(`UPDATE subscription SET status = ?, expire_at = ?, updated_at = ? WHERE sub_id = ?`,
		statusInt, newExp.Format(time.RFC3339), nowStr, subID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (a *AeroDB) GetSubscription(subID string) (*Subscription, error) {
	row := a.db.QueryRow(`SELECT sub_id, user_id, user_uuid, sub_slug, sub_token, sub_ticket_seed, plan_id, plan_name, assigned_nodes_json, limit_bytes, used_bytes, expire_at, switch_status, status, created_at, updated_at 
		FROM subscription WHERE sub_id = ?`, subID)
	return a.scanSubscription(row)
}

func (a *AeroDB) GetSubscriptionBySlug(slug string) (*Subscription, error) {
	row := a.db.QueryRow(`SELECT sub_id, user_id, user_uuid, sub_slug, sub_token, sub_ticket_seed, plan_id, plan_name, assigned_nodes_json, limit_bytes, used_bytes, expire_at, switch_status, status, created_at, updated_at 
		FROM subscription WHERE sub_slug = ?`, slug)
	return a.scanSubscription(row)
}

// GetSubscriptionByToken fetches a subscription by its sub_token.
func (a *AeroDB) GetSubscriptionByToken(token string) (*Subscription, error) {
	row := a.db.QueryRow(`SELECT sub_id, user_id, user_uuid, sub_slug, sub_token, sub_ticket_seed, plan_id, plan_name, assigned_nodes_json, limit_bytes, used_bytes, expire_at, switch_status, status, created_at, updated_at 
		FROM subscription WHERE sub_token = ?`, token)
	return a.scanSubscription(row)
}

func (a *AeroDB) scanSubscription(row *sql.Row) (*Subscription, error) {
	var s Subscription
	var planID int
	var nodesJSON, expStr, sw, createdStr, updatedStr string
	var statusInt int
	err := row.Scan(&s.SubID, &s.UserID, &s.UserUUID, &s.SubSlug, &s.SubToken, &s.SubTicketSeed,
		&planID, &s.PlanName, &nodesJSON, &s.LimitBytes, &s.UsedBytes, &expStr, &sw, &statusInt, &createdStr, &updatedStr)
	if err != nil {
		return nil, errors.New("subscription not found")
	}
	s.Status = statusInt == 1
	s.SwitchStatus = sw
	_ = json.Unmarshal([]byte(nodesJSON), &s.AssignedNodes)
	if s.AssignedNodes == nil {
		s.AssignedNodes = []string{}
	}
	if t, perr := time.Parse(time.RFC3339, expStr); perr == nil {
		s.ExpireAt = t
	}
	if t, perr := time.Parse(time.RFC3339, createdStr); perr == nil {
		s.CreatedAt = t
	}
	if t, perr := time.Parse(time.RFC3339, updatedStr); perr == nil {
		s.UpdatedAt = t
	}
	return &s, nil
}

func (a *AeroDB) ListSubscriptions(userID uint64) ([]*Subscription, error) {
	q := `SELECT sub_id, user_id, user_uuid, sub_slug, sub_token, sub_ticket_seed, plan_id, plan_name, assigned_nodes_json, limit_bytes, used_bytes, expire_at, switch_status, status, created_at, updated_at 
		FROM subscription`
	var args []any
	if userID > 0 {
		q += ` WHERE user_id = ?`
		args = append(args, userID)
	}
	q += ` ORDER BY created_at DESC`

	rows, err := a.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []*Subscription
	for rows.Next() {
		var s Subscription
		var planID int
		var nodesJSON, expStr, sw, createdStr, updatedStr string
		var statusInt int
		if scanErr := rows.Scan(&s.SubID, &s.UserID, &s.UserUUID, &s.SubSlug, &s.SubToken, &s.SubTicketSeed,
			&planID, &s.PlanName, &nodesJSON, &s.LimitBytes, &s.UsedBytes, &expStr, &sw, &statusInt, &createdStr, &updatedStr); scanErr == nil {
			s.Status = statusInt == 1
			s.SwitchStatus = sw
			_ = json.Unmarshal([]byte(nodesJSON), &s.AssignedNodes)
			if s.AssignedNodes == nil {
				s.AssignedNodes = []string{}
			}
			if t, perr := time.Parse(time.RFC3339, expStr); perr == nil {
				s.ExpireAt = t
			}
			if t, perr := time.Parse(time.RFC3339, createdStr); perr == nil {
				s.CreatedAt = t
			}
			if t, perr := time.Parse(time.RFC3339, updatedStr); perr == nil {
				s.UpdatedAt = t
			}
			list = append(list, &s)
		}
	}
	return list, nil
}

func (a *AeroDB) RenewSubscription(subID string, months int32, priceCents int64, planName string) (*Subscription, error) {
	sub, err := a.GetSubscription(subID)
	if err != nil {
		return nil, err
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

	expStr := sub.ExpireAt.Format(time.RFC3339)
	nowStr := now.Format(time.RFC3339)

	_, err = a.db.Exec(`UPDATE subscription SET expire_at = ?, plan_name = ?, switch_status = 'on', status = 1, updated_at = ? WHERE sub_id = ?`,
		expStr, sub.PlanName, nowStr, subID)
	if err != nil {
		return nil, err
	}
	return sub, nil
}

func (a *AeroDB) UpdateSubscription(subID string, status bool, assignedNodes []string) error {
	statusInt := 0
	if status {
		statusInt = 1
	}
	nodesJSON, _ := json.Marshal(assignedNodes)
	nowStr := time.Now().Format(time.RFC3339)
	_, err := a.db.Exec(`UPDATE subscription SET status = ?, assigned_nodes_json = ?, updated_at = ? WHERE sub_id = ?`,
		statusInt, string(nodesJSON), nowStr, subID)
	return err
}

// UpdateSubscriptionSlug 更换订阅 slug；订阅不存在时返回错误，slug 冲突由唯一约束拒绝。
func (a *AeroDB) UpdateSubscriptionSlug(subID, slug string) error {
	res, err := a.db.Exec(`UPDATE subscription SET sub_slug = ?, updated_at = ? WHERE sub_id = ?`,
		slug, time.Now().Format(time.RFC3339), subID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("subscription not found")
	}
	return nil
}

// ----------------------------------------------------------------------
// Orders, Traffic & Plans
// ----------------------------------------------------------------------

func (a *AeroDB) CreateOrder(order *Order) error {
	now := time.Now().Format(time.RFC3339)
	if order.PlanMonths <= 0 && order.PlanID > 0 { // 调用方没给快照：按库里的套餐补（查不到则无快照，履约时转人工）
		if p, err := a.GetPlan(int64(order.PlanID)); err == nil && p != nil {
			order.PlanTrafficBytes, order.PlanMonths = p.TrafficBytes, p.DurationMonths
		}
	}

	nodesJSON, _ := json.Marshal(order.AssignedNodes)
	var paidStr *string
	if order.PaidAt != nil {
		p := order.PaidAt.Format(time.RFC3339)
		paidStr = &p
	}

	// 纯 INSERT：订单号撞库时报错，不静默覆盖已有订单（含其状态）。
	_, err := a.db.Exec(`INSERT INTO order_record 
		(order_no, user_id, plan_id, plan_name, assigned_nodes_json, amount_cents, pay_channel, status, created_at, paid_at, plan_traffic_bytes, plan_months)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		order.OrderNo, order.UserID, order.PlanID, order.PlanName, string(nodesJSON), order.AmountCents, order.PayChannel, order.Status, now, paidStr,
		order.PlanTrafficBytes, order.PlanMonths)
	if err != nil {
		return err
	}

	// 同步到 aeropay.db：入账记录是 webhook 找订单的依据，失败必须报给调用方，
	// 并删掉刚写入的订单，避免留下永远无法支付的孤儿订单。
	if a.payDB != nil {
		if err := a.payDB.RecordIncome(order); err != nil {
			err = fmt.Errorf("record income: %w", err)
			if _, derr := a.db.Exec(`DELETE FROM order_record WHERE order_no = ?`, order.OrderNo); derr != nil {
				err = errors.Join(err, fmt.Errorf("remove orphan order: %w", derr))
			}
			return err
		}
	}
	return nil
}

func (a *AeroDB) ListOrders(userID uint64) ([]Order, error) {
	q := `SELECT order_no, user_id, plan_id, plan_name, assigned_nodes_json, amount_cents, pay_channel, status, created_at, paid_at FROM order_record`
	var args []any
	if userID > 0 {
		q += ` WHERE user_id = ?`
		args = append(args, userID)
	}
	q += ` ORDER BY created_at DESC`

	rows, err := a.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Order
	for rows.Next() {
		var o Order
		var nodesJSON string
		var createdStr string
		var paidStr sql.NullString
		if err := rows.Scan(&o.OrderNo, &o.UserID, &o.PlanID, &o.PlanName, &nodesJSON, &o.AmountCents, &o.PayChannel, &o.Status, &createdStr, &paidStr); err == nil {
			_ = json.Unmarshal([]byte(nodesJSON), &o.AssignedNodes)
			if o.AssignedNodes == nil {
				o.AssignedNodes = []string{}
			}
			if t, perr := time.Parse(time.RFC3339, createdStr); perr == nil {
				o.CreatedAt = t
			}
			if paidStr.Valid && paidStr.String != "" {
				if t, perr := time.Parse(time.RFC3339, paidStr.String); perr == nil {
					o.PaidAt = &t
				}
			}
			list = append(list, o)
		}
	}
	return list, nil
}

func (a *AeroDB) GetOrderByOrderNo(orderNo string) (*Order, error) {
	row := a.db.QueryRow(`SELECT order_no, user_id, plan_id, plan_name, assigned_nodes_json, amount_cents, pay_channel, status, created_at, paid_at, plan_traffic_bytes, plan_months FROM order_record WHERE order_no = ?`, orderNo)
	var o Order
	var nodesJSON string
	var createdStr string
	var paidStr sql.NullString
	if err := row.Scan(&o.OrderNo, &o.UserID, &o.PlanID, &o.PlanName, &nodesJSON, &o.AmountCents, &o.PayChannel, &o.Status, &createdStr, &paidStr, &o.PlanTrafficBytes, &o.PlanMonths); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(nodesJSON), &o.AssignedNodes)
	if o.AssignedNodes == nil {
		o.AssignedNodes = []string{}
	}
	if t, perr := time.Parse(time.RFC3339, createdStr); perr == nil {
		o.CreatedAt = t
	}
	if paidStr.Valid && paidStr.String != "" {
		if t, perr := time.Parse(time.RFC3339, paidStr.String); perr == nil {
			o.PaidAt = &t
		}
	}
	return &o, nil
}

func (a *AeroDB) UpdateOrderStatus(orderNo string, status string) error {
	nowStr := time.Now().Format(time.RFC3339)
	var paidStr *string
	if status == "completed" {
		paidStr = &nowStr
	}
	_, err := a.db.Exec(`UPDATE order_record SET status = ?, paid_at = ? WHERE order_no = ?`, status, paidStr, orderNo)
	return err
}

func (a *AeroDB) ListPlans() ([]Plan, error) {
	rows, err := a.db.Query(`SELECT id, name, period_type, period_value, price_cents, traffic_bytes, assigned_nodes_json, status, sort_order, created_at, updated_at FROM plan ORDER BY sort_order ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Plan
	for rows.Next() {
		var p Plan
		var statusInt int
		var nodesJSON, createdStr, updatedStr string
		if scanErr := rows.Scan(&p.ID, &p.Name, &p.PeriodType, &p.PeriodValue, &p.PriceCents, &p.TrafficBytes, &nodesJSON, &statusInt, &p.SortOrder, &createdStr, &updatedStr); scanErr == nil {
			p.Status = statusInt == 1
			p.DurationMonths = p.PeriodValue
			_ = json.Unmarshal([]byte(nodesJSON), &p.AssignedNodes)
			if p.AssignedNodes == nil {
				p.AssignedNodes = []string{}
			}
			if t, perr := time.Parse(time.RFC3339, createdStr); perr == nil {
				p.CreatedAt = t
			}
			out = append(out, p)
		}
	}
	return out, nil
}

func (a *AeroDB) CreatePlan(p *Plan) (*Plan, error) {
	now := time.Now()
	nowStr := now.Format(time.RFC3339)
	nodesJSON, _ := json.Marshal(p.AssignedNodes)
	statusInt := 0
	if p.Status {
		statusInt = 1
	}
	periodType := p.PeriodType
	if periodType == "" {
		periodType = "month"
	}
	periodVal := p.PeriodValue
	if periodVal <= 0 {
		if p.DurationMonths > 0 {
			periodVal = p.DurationMonths
		} else {
			periodVal = 1
		}
	}
	res, err := a.db.Exec(`INSERT INTO plan 
		(name, period_type, period_value, price_cents, traffic_bytes, assigned_nodes_json, status, sort_order, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Name, periodType, periodVal, p.PriceCents, p.TrafficBytes, string(nodesJSON), statusInt, p.SortOrder, nowStr, nowStr)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	p.ID = id
	p.DurationMonths = periodVal
	p.CreatedAt = now
	p.UpdatedAt = now
	return p, nil
}

func (a *AeroDB) GetPlan(id int64) (*Plan, error) {
	row := a.db.QueryRow(`SELECT id, name, period_type, period_value, price_cents, traffic_bytes, assigned_nodes_json, status, sort_order, created_at, updated_at FROM plan WHERE id = ?`, id)
	var p Plan
	var statusInt int
	var nodesJSON, createdStr, updatedStr string
	if err := row.Scan(&p.ID, &p.Name, &p.PeriodType, &p.PeriodValue, &p.PriceCents, &p.TrafficBytes, &nodesJSON, &statusInt, &p.SortOrder, &createdStr, &updatedStr); err != nil {
		// 只有“不存在”才报 errPlanNotFound；数据库故障如实返回，调用方不得把它当成套餐不存在而改用默认值。
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errPlanNotFound
		}
		return nil, fmt.Errorf("get plan %d: %w", id, err)
	}
	p.Status = statusInt == 1
	p.DurationMonths = p.PeriodValue
	_ = json.Unmarshal([]byte(nodesJSON), &p.AssignedNodes)
	if p.AssignedNodes == nil {
		p.AssignedNodes = []string{}
	}
	if t, perr := time.Parse(time.RFC3339, createdStr); perr == nil {
		p.CreatedAt = t
	}
	if t, perr := time.Parse(time.RFC3339, updatedStr); perr == nil {
		p.UpdatedAt = t
	}
	return &p, nil
}

func (a *AeroDB) UpdatePlan(id int64, name *string, price *int64, traffic *int64, status *bool, nodes []string) error {
	p, err := a.GetPlan(id)
	if err != nil {
		return err
	}
	if name != nil {
		p.Name = *name
	}
	if price != nil {
		p.PriceCents = *price
	}
	if traffic != nil {
		p.TrafficBytes = *traffic
	}
	if status != nil {
		p.Status = *status
	}
	if nodes != nil {
		p.AssignedNodes = nodes
	}
	statusInt := 0
	if p.Status {
		statusInt = 1
	}
	nodesJSON, _ := json.Marshal(p.AssignedNodes)
	nowStr := time.Now().Format(time.RFC3339)
	_, err = a.db.Exec(`UPDATE plan SET name = ?, price_cents = ?, traffic_bytes = ?, assigned_nodes_json = ?, status = ?, updated_at = ? WHERE id = ?`,
		p.Name, p.PriceCents, p.TrafficBytes, string(nodesJSON), statusInt, nowStr, id)
	return err
}

func (a *AeroDB) DeletePlan(id int64) error {
	_, err := a.db.Exec(`DELETE FROM plan WHERE id = ?`, id)
	return err
}

func (a *AeroDB) DeleteSubscription(subID string) error {
	sub, _ := a.GetSubscription(subID)
	if sub != nil {
		nowStr := time.Now().Format(time.RFC3339)
		_, _ = a.db.Exec(`UPDATE user SET sub_slug = '', updated_at = ? WHERE id = ? AND sub_slug = ?`, nowStr, sub.UserID, sub.SubSlug)
	}
	_, err := a.db.Exec(`DELETE FROM subscription WHERE sub_id = ?`, subID)
	return err
}

func (a *AeroDB) UpdateSubscriptionSwitch(subID string, switchStatus string) error {
	nowStr := time.Now().Format(time.RFC3339)
	_, err := a.db.Exec(`UPDATE subscription SET switch_status = ?, updated_at = ? WHERE sub_id = ?`, switchStatus, nowStr, subID)
	return err
}
