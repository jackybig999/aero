// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// 节点库 users.db（ADR-0031 D4）：节点自己的全部持久业务数据放在这一个文件里。
// 与中台的库没有任何关系：不同进程、不同目录、不同文件，中台只经 C13/C6 读取节点数据。
//
// 本文件目前放“用户”、非用户 token 与 meta（第 2 部分 2a-1、2a-2）；usage.db 之后并入同一个库。
//
// token 的归属（2a-2，避免两处各存一份而冲突）：**用户 token 只存在于 users.token，由用户行推导出来挂进校验器，不持久化到 tokens 表**；
// tokens 表只存非用户 token（引导用的 default token 等，标签不以 "user:" 开头）。
const (
	nodeDBFile          = "users.db"
	nodeDBSchemaVersion = 2

	metaUsersMigrated  = "users_migrated"  // 值：<时间戳>:<导入条数>:<来源文件摘要>；有它就不再从 sub_meta.json 导入
	metaTokensMigrated = "tokens_migrated" // 同上，来源是 tokens.json
)

type nodeDB struct {
	db   *sql.DB // 单写连接（PROJECT_RULES §6.10）
	path string
}

// openNodeDB 打开（必要时创建）dir/users.db：权限 0600，WAL，单连接，user_version 迁移。
func openNodeDB(dir string) (*nodeDB, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, nodeDBFile)
	// 先以 0600 创建主文件：SQLite 的 -wal/-shm 沿用主文件的权限，避免默认 0644 暴露订阅 token。
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create node db: %w", err)
	}
	_ = f.Close()
	// _txlock=immediate：事务一开始就取写锁（等 busy_timeout）。默认的延迟事务先读后写，WAL 下遇到别的连接在中间提交，
	// 升级写锁会得到 SQLITE_BUSY_SNAPSHOT（"database is locked (517)"）且不会重试——多个连接（测试里的独立 TokenStore）并发写时必现。
	dsn := "file:" + url.PathEscape(path) + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open node db: %w", err)
	}
	db.SetMaxOpenConns(1)
	n := &nodeDB{db: db, path: path}
	if err := n.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return n, nil
}

func (n *nodeDB) Close() error {
	if n == nil || n.db == nil {
		return nil
	}
	return n.db.Close()
}

func (n *nodeDB) migrate() error {
	var version int
	if err := n.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read node db schema version: %w", err)
	}
	if version > nodeDBSchemaVersion {
		return fmt.Errorf("node db schema %d is newer than supported %d", version, nodeDBSchemaVersion)
	}
	if version < 1 {
		if _, err := n.db.Exec(`
CREATE TABLE IF NOT EXISTS users (
	uid                 TEXT PRIMARY KEY,
	slug                TEXT NOT NULL UNIQUE,
	username            TEXT NOT NULL,
	token               TEXT NOT NULL DEFAULT '',
	expire_at           INTEGER NOT NULL DEFAULT 0,
	traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
	disabled            INTEGER NOT NULL DEFAULT 0,
	max_devices         INTEGER NOT NULL DEFAULT 0,
	bw_bps              INTEGER NOT NULL DEFAULT 0,
	tier                TEXT NOT NULL DEFAULT '',
	classes             TEXT NOT NULL DEFAULT '',
	period_start        INTEGER NOT NULL DEFAULT 0,
	servers             TEXT NOT NULL DEFAULT '[]',
	rev                 INTEGER NOT NULL DEFAULT 1,
	created_at          INTEGER NOT NULL,
	updated_at          INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
PRAGMA user_version = 1;`); err != nil {
			return fmt.Errorf("migrate node db: %w", err)
		}
	}
	if version < 2 { // v2：非用户 token（引导 token 等）
		if _, err := n.db.Exec(`
CREATE TABLE IF NOT EXISTS tokens (
	token      TEXT PRIMARY KEY,
	label      TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
PRAGMA user_version = 2;`); err != nil {
			return fmt.Errorf("migrate node db v2: %w", err)
		}
	}
	return nil
}

func (n *nodeDB) metaGet(k string) (string, bool, error) {
	var v string
	err := n.db.QueryRow(`SELECT v FROM meta WHERE k = ?`, k).Scan(&v)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// newLocalUID 生成新本地用户的 uid：edge_ + 16 位随机十六进制（前缀保留给节点本地用户，C3 §2）。
func newLocalUID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uid: %w", err)
	}
	return "edge_" + hex.EncodeToString(b[:]), nil
}

type userScanner interface{ Scan(dest ...any) error }

const userColumns = `uid, slug, username, token, expire_at, traffic_limit_bytes, disabled, max_devices, bw_bps, tier, classes, period_start, servers, rev, created_at, updated_at`

func scanUser(r userScanner) (UserSub, error) {
	var (
		u                  UserSub
		disabled           int
		classes, serversJS string
	)
	if err := r.Scan(&u.UID, &u.Slug, &u.Username, &u.Token, &u.ExpireAt, &u.TrafficLimitBytes, &disabled, &u.MaxDevices,
		&u.BwBps, &u.Tier, &classes, &u.PeriodStart, &serversJS, &u.Rev, &u.CreatedAt, &u.UpdatedAt); err != nil {
		return UserSub{}, err
	}
	u.Disabled = disabled != 0
	if classes != "" {
		if err := json.Unmarshal([]byte(classes), &u.Classes); err != nil {
			return UserSub{}, fmt.Errorf("user %s classes: %w", u.UID, err)
		}
	}
	if serversJS != "" {
		if err := json.Unmarshal([]byte(serversJS), &u.Servers); err != nil {
			return UserSub{}, fmt.Errorf("user %s servers: %w", u.UID, err)
		}
	}
	return u, nil
}

// loadUsers 读出全部用户，以 slug 为键。
func (n *nodeDB) loadUsers() (map[string]UserSub, error) {
	rows, err := n.db.Query(`SELECT ` + userColumns + ` FROM users`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]UserSub)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out[u.Slug] = u
	}
	return out, rows.Err()
}

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
	QueryRow(query string, args ...any) *sql.Row
}

// putUserTx 按 slug 插入或更新一个用户并返回落库后的值（uid 一经创建不变；rev 每次更新 +1）。
// 新用户的 uid 一律在库内生成，**调用方传入的 UID 被忽略**（信任边界：管理接口的请求体不得决定 uid，否则可能与
// 中台账户的 uid 撞车造成计量串号）；只有迁移旧数据时 trustUID=true，沿用旧派生值。已有该 slug 时沿用库里的 uid。
func putUserTx(tx execer, u UserSub, now int64, trustUID bool) (UserSub, error) {
	if u.Slug == "" {
		return UserSub{}, fmt.Errorf("empty slug")
	}
	if u.CreatedAt == 0 {
		u.CreatedAt = now
	}
	var existing string
	err := tx.QueryRow(`SELECT uid FROM users WHERE slug = ?`, u.Slug).Scan(&existing)
	switch {
	case err == nil:
		u.UID = existing
	case err == sql.ErrNoRows:
		if !trustUID || u.UID == "" {
			if u.UID, err = newLocalUID(); err != nil {
				return UserSub{}, err
			}
		}
	default:
		return UserSub{}, err
	}
	classes := ""
	if len(u.Classes) > 0 {
		b, err := json.Marshal(u.Classes)
		if err != nil {
			return UserSub{}, err
		}
		classes = string(b)
	}
	servers, err := json.Marshal(u.Servers)
	if err != nil {
		return UserSub{}, err
	}
	if string(servers) == "null" {
		servers = []byte("[]")
	}
	disabled := 0
	if u.Disabled {
		disabled = 1
	}
	period := u.PeriodStart // 0 = 没有显式重置过：读取时推导为创建时刻（UserSub.periodStart），不固化成 CreatedAt 的副本
	if _, err := tx.Exec(`
INSERT INTO users (`+userColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
ON CONFLICT (slug) DO UPDATE SET username = excluded.username, token = excluded.token, expire_at = excluded.expire_at,
	traffic_limit_bytes = excluded.traffic_limit_bytes, disabled = excluded.disabled, max_devices = excluded.max_devices,
	bw_bps = excluded.bw_bps, tier = excluded.tier, classes = excluded.classes, period_start = excluded.period_start,
	servers = excluded.servers, created_at = excluded.created_at, updated_at = excluded.updated_at, rev = users.rev + 1`,
		u.UID, u.Slug, u.Username, u.Token, u.ExpireAt, u.TrafficLimitBytes, disabled, u.MaxDevices, u.BwBps, u.Tier, classes,
		period, string(servers), u.CreatedAt, now); err != nil {
		return UserSub{}, err
	}
	var rev int64
	if err := tx.QueryRow(`SELECT rev FROM users WHERE slug = ?`, u.Slug).Scan(&rev); err != nil {
		return UserSub{}, err
	}
	u.PeriodStart, u.Rev, u.UpdatedAt = period, rev, now
	return u, nil
}

// putUser 写入一个用户（单语句事务）。
func (n *nodeDB) putUser(u UserSub) (UserSub, error) {
	tx, err := n.db.Begin()
	if err != nil {
		return UserSub{}, err
	}
	defer func() { _ = tx.Rollback() }()
	out, err := putUserTx(tx, u, time.Now().Unix(), false)
	if err != nil {
		return UserSub{}, err
	}
	return out, tx.Commit()
}

// putUsers 在一个事务里写入多个用户（全成功或全不写）。
func (n *nodeDB) putUsers(us []UserSub) ([]UserSub, error) {
	tx, err := n.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().Unix()
	out := make([]UserSub, 0, len(us))
	for _, u := range us {
		w, err := putUserTx(tx, u, now, false)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, tx.Commit()
}

func (n *nodeDB) deleteUser(slug string) error {
	_, err := n.db.Exec(`DELETE FROM users WHERE slug = ?`, slug)
	return err
}

// ---- 迁移：sub_meta.json 的 user_subs → users 表（ADR-0031 D4） ----

// archiveBeforeMigration 把 path 复制到 <dir>/archive/pre-2.1.0-<内容摘要>/ 下（权限 0600）；文件不存在返回 "" 不算错。
// 目录名用内容摘要而不是时间：迁移失败后重试（内容相同）复用同一份归档，不会堆出多份；内容不同则是另一份。
func archiveBeforeMigration(dir, path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	sum := sha256.Sum256(raw)
	dst := filepath.Join(dir, "archive", "pre-2.1.0-"+hex.EncodeToString(sum[:6]))
	outPath := filepath.Join(dst, filepath.Base(path))
	if have, err := os.ReadFile(outPath); err == nil && sha256.Sum256(have) == sum {
		return outPath, nil // 已经归档过同样内容
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return "", err
	}
	if err := writeFileAtomic(outPath, raw, 0o600); err != nil {
		return "", err
	}
	return outPath, nil
}

// importLegacyUsers 把旧 sub_meta.json 里的用户一次性导入。已导入过（meta 有标记）返回 imported=false。
// 步骤：先归档旧文件 → 单个事务写入全部用户并写标记（失败整体回滚，旧文件原样保留，下次启动重试）。
// 旧用户的 uid 沿用 edge_<sha256(slug) 前 8 字节>（localUID），保证 usage.db 里的历史计量与 C4/C6 的账户不断。
func (n *nodeDB) importLegacyUsers(dir, metaPath string, legacy map[string]UserSub) (imported bool, err error) {
	if _, ok, err := n.metaGet(metaUsersMigrated); err != nil {
		return false, err
	} else if ok {
		// 已迁移过，但 sub_meta.json 里又出现了用户（典型：升级后降回 2.0.x 新增了用户，再升级）。不再导入
		// （导入会让已在新版删除的用户复活），但这些数据随后会被 saveLocked 丢弃，所以先归档并告警，留给运维处理。
		if len(legacy) > 0 {
			if p, err := archiveBeforeMigration(dir, metaPath); err != nil {
				return false, fmt.Errorf("archive stale sub_meta.json: %w", err)
			} else {
				log.Printf("[EDGE] [WARN] sub_meta.json holds %d user(s) but users were already migrated to %s; they were NOT imported (archived at %s). If they should exist, re-create them from the console", len(legacy), nodeDBFile, p)
			}
		}
		return false, nil
	}
	if len(legacy) == 0 {
		if m, _ := filepath.Glob(filepath.Join(dir, "archive", "pre-2.1.0-*")); len(m) > 0 {
			log.Printf("[EDGE] [WARN] %s is new but %d pre-2.1.0 archive(s) exist under %s: if local users are missing, restore sub_meta.json/%s from there (see release notes)", nodeDBFile, len(m), filepath.Join(dir, "archive"), nodeDBFile)
		}
	}
	count := len(legacy)
	if count > 1 {
		seen := make(map[string]bool, count)
		dups := 0
		for _, u := range legacy {
			if u.Token == "" {
				continue
			}
			if seen[u.Token] {
				dups++
			}
			seen[u.Token] = true
		}
		if dups > 0 { // 旧版本没有这条约束：照样导入（迁移不能失败），但提醒运维——撤销其中一个会连带另一个
			log.Printf("[EDGE] [WARN] %d user(s) in sub_meta.json share a token with another user; deleting one of them also revokes the other's token. Give them distinct tokens", dups)
		}
	}
	digest := "none"
	if count > 0 {
		raw, rerr := os.ReadFile(metaPath)
		if rerr != nil {
			return false, rerr
		}
		sum := sha256.Sum256(raw)
		digest = hex.EncodeToString(sum[:6])
		if _, err := archiveBeforeMigration(dir, metaPath); err != nil {
			return false, fmt.Errorf("archive sub_meta.json: %w", err)
		}
	}
	tx, err := n.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().Unix()
	keys := make([]string, 0, len(legacy))
	for k := range legacy {
		keys = append(keys, k)
	}
	sort.Strings(keys) // 固定导入顺序，便于复现
	for _, key := range keys {
		u := legacy[key]
		if u.Slug == "" {
			u.Slug = key
		}
		u.UID = localUID(u.Slug)
		u.Signature = ""
		if _, err := putUserTx(tx, u, now, true); err != nil {
			return false, fmt.Errorf("import user %s: %w", MaskToken(u.Slug), err)
		}
	}
	if _, err := tx.Exec(`INSERT INTO meta (k, v) VALUES (?, ?)`, metaUsersMigrated, fmt.Sprintf("%d:%d:%s", now, count, digest)); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	if count > 0 {
		log.Printf("[EDGE] migrated %d local user(s) from sub_meta.json to %s (archived copy kept under %s)", count, nodeDBFile, filepath.Join(dir, "archive"))
	}
	return count > 0, nil
}

// ---- 非用户 token（tokens 表）与 tokens.json 迁移（2a-2） ----

// isUserLabel 报告标签是否属于“用户 token”（控制台、管理接口、启动同步为用户登记的 token 都带 "user:" 前缀）。
func isUserLabel(label string) bool { return strings.HasPrefix(label, "user:") }

func (n *nodeDB) putToken(t TokenInfo) error {
	_, err := n.db.Exec(`INSERT INTO tokens (token, label, created_at, expires_at) VALUES (?, ?, ?, ?)
ON CONFLICT (token) DO UPDATE SET label = excluded.label, created_at = excluded.created_at, expires_at = excluded.expires_at`,
		t.Token, t.Label, t.CreatedAt.Unix(), t.ExpiresAt.Unix())
	return err
}

func (n *nodeDB) deleteToken(token string) error {
	_, err := n.db.Exec(`DELETE FROM tokens WHERE token = ?`, token)
	return err
}

// loadTokens 读出未过期的非用户 token。
func (n *nodeDB) loadTokens(now time.Time) (map[string]*TokenInfo, error) {
	rows, err := n.db.Query(`SELECT token, label, created_at, expires_at FROM tokens`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]*TokenInfo)
	for rows.Next() {
		var t TokenInfo
		var created, expires int64
		if err := rows.Scan(&t.Token, &t.Label, &created, &expires); err != nil {
			return nil, err
		}
		t.CreatedAt, t.ExpiresAt = time.Unix(created, 0), time.Unix(expires, 0)
		if !now.Before(t.ExpiresAt) {
			continue
		}
		out[t.Token] = &t
	}
	return out, rows.Err()
}

// importLegacyTokens 把旧 tokens.json 里的**非用户** token 一次性导入 tokens 表；"user:" 标签的记录不导入——
// 用户 token 现在只由 users.token 推导（启动同步挂进校验器），再存一份就是两个真相源。
// 已过期的记录丢弃（旧版本读取时同样跳过）。步骤与用户迁移相同：归档 → 单事务写入并写标记 → 删除原文件。
// tokens.json 无法解析时返回错误（不写标记，不动文件），与旧版本“文件损坏拒绝启动”一致。
func (n *nodeDB) importLegacyTokens(dir, path string) (imported, skippedUser int, err error) {
	if _, ok, err := n.metaGet(metaTokensMigrated); err != nil {
		return 0, 0, err
	} else if ok {
		if _, statErr := os.Stat(path); statErr == nil { // 已迁移却又出现 tokens.json（降级后再升级）：归档并告警，不导入
			if p, err := archiveBeforeMigration(dir, path); err != nil {
				return 0, 0, fmt.Errorf("archive stale tokens.json: %w", err)
			} else {
				log.Printf("[EDGE] [WARN] tokens.json exists but tokens were already migrated to %s; it was NOT imported (archived at %s)", nodeDBFile, p)
			}
			_ = os.Remove(path)
		}
		return 0, 0, nil
	}
	raw, rerr := os.ReadFile(path)
	if rerr != nil && !os.IsNotExist(rerr) {
		return 0, 0, rerr
	}
	var doc tokenFileDoc
	digest := "none"
	if rerr == nil {
		if err := json.Unmarshal(raw, &doc); err != nil {
			return 0, 0, fmt.Errorf("parse %s: %w", path, err)
		}
		sum := sha256.Sum256(raw)
		digest = hex.EncodeToString(sum[:6])
		if len(doc.Tokens) > 0 {
			if _, err := archiveBeforeMigration(dir, path); err != nil {
				return 0, 0, fmt.Errorf("archive tokens.json: %w", err)
			}
		}
	}
	// 用户行在用的 token：不论旧标签是什么，都归用户（v1.2.x 的 /admin/tokens 可以给 token 任意标签）。
	// 这份名单读不全就会把用户 token 错当主人 token 导入，且标记一写就不再重试，所以读失败/解析失败必须中止迁移
	// （sub_meta.json 损坏时用户迁移本来也会拒绝启动；修好文件再启动，两边一起重试）。
	userTokens, err := n.knownUserTokens(dir)
	if err != nil {
		return 0, 0, fmt.Errorf("collect user tokens before migrating tokens.json: %w", err)
	}
	tx, err := n.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now()
	for _, r := range doc.Tokens {
		if r.Token == "" {
			continue
		}
		if isUserLabel(r.Label) {
			skippedUser++
			continue
		}
		if userTokens[r.Token] {
			if r.Label == "default" { // 引导 token 与某个用户的 token 同字符串：保留为主人 token（冲突规则：主人优先），告警
				log.Printf("[EDGE] [WARN] the bootstrap token %s is also the token of a user; it stays an owner token and that user cannot connect with it — give the user a new token", MaskToken(r.Token))
			} else {
				skippedUser++ // 标签不是 user: 但属于某个用户：按用户 token 处理（由用户行推导），不能变成主人 token
				continue
			}
		}
		expires := r.ExpiresAt
		if expires.IsZero() {
			expires = now.Add(365 * 24 * time.Hour) // 与旧行为一致：未设置过期时间视为一年
		} else if !now.Before(expires) {
			continue
		}
		created := r.CreatedAt
		if created.IsZero() {
			created = now
		}
		if _, err := tx.Exec(`INSERT INTO tokens (token, label, created_at, expires_at) VALUES (?, ?, ?, ?)
ON CONFLICT (token) DO UPDATE SET label = excluded.label, created_at = excluded.created_at, expires_at = excluded.expires_at`,
			r.Token, r.Label, created.Unix(), expires.Unix()); err != nil {
			return 0, 0, fmt.Errorf("import token %s: %w", MaskToken(r.Token), err)
		}
		imported++
	}
	if _, err := tx.Exec(`INSERT INTO meta (k, v) VALUES (?, ?)`, metaTokensMigrated, fmt.Sprintf("%d:%d:%s", now.Unix(), imported, digest)); err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	if rerr == nil { // 已提交且已归档：删掉原文件，避免留下第二个真相源
		if err := os.Remove(path); err != nil {
			log.Printf("[EDGE] [WARN] remove migrated tokens.json: %v", err)
		}
		log.Printf("[EDGE] migrated %d non-user token(s) from tokens.json to %s; %d user token(s) are now derived from users only (archived copy kept under %s)", imported, nodeDBFile, skippedUser, filepath.Join(dir, "archive"))
	}
	return imported, skippedUser, nil
}

// knownUserTokens 汇集已知的用户 token：users 表里的，以及（用户尚未迁移时）旧 sub_meta.json 的 user_subs 里的。
// 任何读取或解析错误都返回 error（调用方据此中止迁移）：少认一个用户 token，它就会被当成主人 token 导入。
func (n *nodeDB) knownUserTokens(dir string) (map[string]bool, error) {
	out := make(map[string]bool)
	rows, err := n.db.Query(`SELECT token FROM users WHERE token <> ''`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out[t] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()
	raw, err := os.ReadFile(filepath.Join(dir, "sub_meta.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	var m struct {
		UserSubs map[string]struct {
			Token string `json:"token"`
		} `json:"user_subs"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse sub_meta.json: %w", err)
	}
	for _, u := range m.UserSubs {
		if u.Token != "" {
			out[u.Token] = true
		}
	}
	return out, nil
}
