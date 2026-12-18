// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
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
// 本文件放“用户”、非用户 token、C6 计量（usage/usage_meta/period_usage）与 meta（第 2 部分 2a-1、2a-2、2b-1）：节点的全部持久业务数据。
//
// token 的归属（2a-2，避免两处各存一份而冲突）：**用户 token 只存在于 users.token，由用户行推导出来挂进校验器，不持久化到 tokens 表**；
// tokens 表只存非用户 token（引导用的 default token 等，标签不以 "user:" 开头）。
const (
	nodeDBFile          = "users.db"
	nodeDBSchemaVersion = 6

	metaUsersMigrated  = "users_migrated"  // 值：<时间戳>:<导入条数>:<来源文件摘要>；有它就不再从 sub_meta.json 导入
	metaTokensMigrated = "tokens_migrated" // 同上，来源是 tokens.json
	metaUsageMigrated  = "usage_migrated"  // 同上，来源是 usage.db（C6 计量）
	metaInstanceID     = "instance_id"     // 节点实例标识：首次启动生成，随 users.db 保留，永不变（C13 状态的 instance_id）
)

type nodeDB struct {
	db         *sql.DB // 单写连接（PROJECT_RULES §6.10）
	path       string
	instanceID string // 打开时确定，之后只读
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
	if err := n.importLegacyUsage(dir); err != nil { // 旧 usage.db（C6 计量）并入；失败拒绝启动，旧文件原样保留
		_ = db.Close()
		return nil, fmt.Errorf("migrate usage.db: %w", err)
	}
	if n.instanceID, err = n.ensureInstanceID(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("node instance id: %w", err)
	}
	return n, nil
}

// ensureInstanceID 返回节点实例标识，没有就生成（"ni_" + 32 位随机十六进制）。
// 它是节点身份的一部分：数据目录保留则不变，删除数据目录重装则变——中台据此发现“域名被指到另一台机器/节点被重装”（ADR-0032）。
// 写入用 upsert 且只在原值为空串时才覆盖（ON CONFLICT … WHERE v = ”），写完再读：重复调用都得到同一个值，非空值绝不被改。
func (n *nodeDB) ensureInstanceID() (string, error) {
	if v, ok, err := n.metaGet(metaInstanceID); err != nil {
		return "", err
	} else if ok && v != "" {
		return v, nil
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate instance id: %w", err)
	}
	id := "ni_" + hex.EncodeToString(b[:])
	if _, err := n.db.Exec(`INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v WHERE v = ''`, metaInstanceID, id); err != nil {
		return "", err
	}
	v, _, err := n.metaGet(metaInstanceID)
	return v, err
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
	if version < 3 { // v3：C6 计量，三张表与原 usage.db v2 完全相同（seq 游标、清理水位、当前周期累计）
		if _, err := n.db.Exec(`
CREATE TABLE IF NOT EXISTS usage (
	uid          TEXT NOT NULL,
	iss          TEXT NOT NULL,
	period_start INTEGER NOT NULL,
	bytes_up     INTEGER NOT NULL CHECK (bytes_up >= 0),
	bytes_down   INTEGER NOT NULL CHECK (bytes_down >= 0),
	seq          INTEGER NOT NULL UNIQUE,
	PRIMARY KEY (uid, period_start)
);
CREATE TABLE IF NOT EXISTS usage_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS period_usage (
	uid          TEXT PRIMARY KEY,
	window_start INTEGER NOT NULL,
	bytes        INTEGER NOT NULL
);
PRAGMA user_version = 3;`); err != nil {
			return fmt.Errorf("migrate node db v3: %w", err)
		}
	}
	if version < 4 { // v4：已退役 token（换订阅码时被换掉的旧 token 的 SHA-256；旧 /admin/subs 推送不得把它们重新挂回去）
		if _, err := n.db.Exec(`
CREATE TABLE IF NOT EXISTS retired_tokens (
	hash       TEXT PRIMARY KEY,
	retired_at INTEGER NOT NULL
);
PRAGMA user_version = 4;`); err != nil {
			return fmt.Errorf("migrate node db v4: %w", err)
		}
	}
	if version < 5 { // v5：users.pushed_at——最近一次被中台经旧 /admin/subs 推送的时刻（0 = 从未）。ALTER 与版本号放进同一事务，中途崩溃不会留下“列已加、版本未升”而下次重复 ALTER 失败
		tx, err := n.db.Begin()
		if err != nil {
			return fmt.Errorf("migrate node db v5: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		var have int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name = 'pushed_at'`).Scan(&have); err != nil {
			return fmt.Errorf("migrate node db v5: %w", err)
		}
		if have == 0 { // 幂等：版本号被人为改回（或开发库）时列可能已经在
			if _, err := tx.Exec(`ALTER TABLE users ADD COLUMN pushed_at INTEGER NOT NULL DEFAULT 0`); err != nil {
				return fmt.Errorf("migrate node db v5: %w", err)
			}
		}
		if _, err := tx.Exec(`PRAGMA user_version = 5`); err != nil {
			return fmt.Errorf("migrate node db v5: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migrate node db v5: %w", err)
		}
	}
	if version < 6 { // v6：last_seen——每 uid 最近一次在线或有流量的时刻（控制台“最近在线”，跨重启保留；不是计费数据，丢了只影响显示）
		if _, err := n.db.Exec(`
CREATE TABLE IF NOT EXISTS last_seen (
	uid TEXT PRIMARY KEY,
	at  INTEGER NOT NULL
);
PRAGMA user_version = 6;`); err != nil {
			return fmt.Errorf("migrate node db v6: %w", err)
		}
	}
	return nil
}

// ---- last_seen（user_rate.go 的持久化后端） ----

// loadLastSeen 读出 at >= minAt 的记录，同时删除更早的（超过保留期的 uid 不再占库）。
func (n *nodeDB) loadLastSeen(minAt int64) (map[string]int64, error) {
	if _, err := n.db.Exec(`DELETE FROM last_seen WHERE at < ?`, minAt); err != nil {
		return nil, err
	}
	rows, err := n.db.Query(`SELECT uid, at FROM last_seen`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]int64)
	for rows.Next() {
		var uid string
		var at int64
		if err := rows.Scan(&uid, &at); err != nil {
			return nil, err
		}
		out[uid] = at
	}
	return out, rows.Err()
}

// saveLastSeen 在一个事务里写入 upserts 并删除 deletes（全成功或全不写）。
func (n *nodeDB) saveLastSeen(upserts map[string]int64, deletes []string) error {
	tx, err := n.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, uid := range deletes { // 先删后写：被清理的 uid 在落盘前又上线时，同一次里的新值要留下
		if _, err := tx.Exec(`DELETE FROM last_seen WHERE uid = ?`, uid); err != nil {
			return err
		}
	}
	for uid, at := range upserts {
		if _, err := tx.Exec(`INSERT INTO last_seen (uid, at) VALUES (?, ?) ON CONFLICT (uid) DO UPDATE SET at = excluded.at`, uid, at); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// tokenHash 是 token 的 SHA-256 十六进制（已退役表只存哈希，库里不留明文）。
func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// checkRetiredToken 查 token 是否被换订阅码退役过；读库失败返回错误（调用方决定怎么处理，不能当成“没退役”）。
func (n *nodeDB) checkRetiredToken(token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	var one int
	err := n.db.QueryRow(`SELECT 1 FROM retired_tokens WHERE hash = ?`, tokenHash(token)).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// isRetiredToken 报告 token 是否被换订阅码退役过。读库失败按“已退役”处理（fail closed：宁可让写入失败，也不把已撤销的 token 放回去）。
func (n *nodeDB) isRetiredToken(token string) bool {
	retired, err := n.checkRetiredToken(token)
	if err != nil {
		log.Printf("[EDGE] [WARN] read retired tokens: %v", err)
		return true
	}
	return retired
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

const userColumns = `uid, slug, username, token, expire_at, traffic_limit_bytes, disabled, max_devices, bw_bps, tier, classes, period_start, servers, rev, created_at, updated_at, pushed_at`

func scanUser(r userScanner) (UserSub, error) {
	var (
		u                  UserSub
		disabled           int
		classes, serversJS string
	)
	if err := r.Scan(&u.UID, &u.Slug, &u.Username, &u.Token, &u.ExpireAt, &u.TrafficLimitBytes, &disabled, &u.MaxDevices,
		&u.BwBps, &u.Tier, &classes, &u.PeriodStart, &serversJS, &u.Rev, &u.CreatedAt, &u.UpdatedAt, &u.PushedAt); err != nil {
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
INSERT INTO users (`+userColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
ON CONFLICT (slug) DO UPDATE SET username = excluded.username, token = excluded.token, expire_at = excluded.expire_at,
	traffic_limit_bytes = excluded.traffic_limit_bytes, disabled = excluded.disabled, max_devices = excluded.max_devices,
	bw_bps = excluded.bw_bps, tier = excluded.tier, classes = excluded.classes, period_start = excluded.period_start,
	servers = excluded.servers, created_at = excluded.created_at, updated_at = excluded.updated_at, rev = users.rev + 1,
	pushed_at = CASE WHEN excluded.pushed_at > 0 THEN excluded.pushed_at ELSE users.pushed_at END`, // 只有推送会写：其它写入不得清掉“被中台管理”的标记
		u.UID, u.Slug, u.Username, u.Token, u.ExpireAt, u.TrafficLimitBytes, disabled, u.MaxDevices, u.BwBps, u.Tier, classes,
		period, string(servers), u.CreatedAt, now, u.PushedAt); err != nil {
		return UserSub{}, err
	}
	var rev int64
	if err := tx.QueryRow(`SELECT rev, pushed_at FROM users WHERE slug = ?`, u.Slug).Scan(&rev, &u.PushedAt); err != nil {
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

// updateUserByUID 按 uid 整行更新一个已存在的用户（可以改 slug；uid 不变），rev + 1，返回落库后的值；uid 不存在返回 errUserNotFound。
func (n *nodeDB) updateUserByUID(u UserSub) (UserSub, error) {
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
	now := time.Now().Unix()
	tx, err := n.db.Begin()
	if err != nil {
		return UserSub{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var oldToken string
	if err := tx.QueryRow(`SELECT token FROM users WHERE uid = ?`, u.UID).Scan(&oldToken); err != nil && err != sql.ErrNoRows {
		return UserSub{}, err // 读不出旧 token 就不能确定要不要退役：整个事务回滚，不静默跳过（fail closed）
	}
	if oldToken != "" && oldToken != u.Token {
		// token 被换掉（换订阅码）：旧 token 与用户行的更新在同一个事务里退役，之后任何入口都不能把它重新登记
		if _, err := tx.Exec(`INSERT OR IGNORE INTO retired_tokens (hash, retired_at) VALUES (?, ?)`, tokenHash(oldToken), now); err != nil {
			return UserSub{}, err
		}
	}
	res, err := tx.Exec(`UPDATE users SET slug = ?, username = ?, token = ?, expire_at = ?, traffic_limit_bytes = ?, disabled = ?, max_devices = ?,
	bw_bps = ?, tier = ?, classes = ?, period_start = ?, servers = ?, created_at = ?, updated_at = ?, rev = rev + 1 WHERE uid = ?`,
		u.Slug, u.Username, u.Token, u.ExpireAt, u.TrafficLimitBytes, disabled, u.MaxDevices, u.BwBps, u.Tier, classes,
		u.PeriodStart, string(servers), u.CreatedAt, now, u.UID)
	if err != nil {
		return UserSub{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return UserSub{}, errUserNotFound
	}
	var rev int64
	if err := tx.QueryRow(`SELECT rev FROM users WHERE uid = ?`, u.UID).Scan(&rev); err != nil {
		return UserSub{}, err
	}
	if err := tx.Commit(); err != nil {
		return UserSub{}, err
	}
	u.Rev, u.UpdatedAt = rev, now
	return u, nil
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

// ---- 计量库 usage.db 并入（2b-1） ----
//
// 三张表（usage、usage_meta、period_usage）原样复制，**seq 与清理水位 pruned_below 保持不变**：中台按 seq 游标增量拉取，
// 游标不回退、seq 不复用，已拉取的记录不会重复、没拉取的不会丢。流程：ATTACH 旧库 → 指纹（行数/最大 seq/字节和）→
// VACUUM INTO 归档（一致快照，含 WAL 里尚未检查点的内容；先写临时文件、落盘后改名，复用前重新核对）→ 单事务复制并核对
// （指纹 + 三张表双向逐行比对，不符整体回滚）→ 写标记 → 提交 → 删除旧文件。任何一步失败：旧文件原样保留，下次启动重试；
// 目标表非空而没有标记则拒绝（不盲目合并，避免 seq 冲突）。

type usageFingerprint struct {
	usageRows, usageMaxSeq, up, down int64
	metaRows, periodRows, periodSum  int64
}

func (f usageFingerprint) String() string {
	return fmt.Sprintf("u%d:%d:%d:%d,m%d,p%d:%d", f.usageRows, f.usageMaxSeq, f.up, f.down, f.metaRows, f.periodRows, f.periodSum)
}

// meteringTables 是并入的三张表与列（顺序固定，逐行比对与复制共用）。
var meteringTables = []struct{ name, cols string }{
	{"usage", "uid, iss, period_start, bytes_up, bytes_down, seq"},
	{"usage_meta", "k, v"},
	{"period_usage", "uid, window_start, bytes"},
}

var allMeteringTables = map[string]bool{"usage": true, "usage_meta": true, "period_usage": true}

// rowQuerier 让指纹与比对既能在 *sql.Conn 上跑，也能在事务（*sql.Tx）里跑。
type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// fingerprintOf 计算 schema（"main"、"legacy" 或 "arch"）里三张表的指纹；表不存在（老 v1 没有 period_usage）按空算。
func fingerprintOf(ctx context.Context, q rowQuerier, schema string, have map[string]bool) (usageFingerprint, error) {
	var f usageFingerprint
	if have["usage"] {
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(seq), 0), COALESCE(SUM(bytes_up), 0), COALESCE(SUM(bytes_down), 0) FROM `+schema+`.usage`).
			Scan(&f.usageRows, &f.usageMaxSeq, &f.up, &f.down); err != nil {
			return f, err
		}
	}
	if have["usage_meta"] {
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+schema+`.usage_meta`).Scan(&f.metaRows); err != nil {
			return f, err
		}
	}
	if have["period_usage"] {
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(bytes), 0) FROM `+schema+`.period_usage`).Scan(&f.periodRows, &f.periodSum); err != nil {
			return f, err
		}
	}
	return f, nil
}

// sameRows 对 have 里的每张表做双向精确比对（a 有 b 没有、b 有 a 没有的行数都必须为 0）。
// 指纹只比行数与求和，发现不了 usage_meta 的值被改、行间字节互换；这里逐行比。三张表的主键都使行唯一，所以集合比较等价于逐行相等。
func sameRows(ctx context.Context, q rowQuerier, a, b string, have map[string]bool) error {
	for _, t := range meteringTables {
		if !have[t.name] {
			continue
		}
		for _, d := range [][2]string{{a, b}, {b, a}} {
			var n int64
			query := fmt.Sprintf(`SELECT COUNT(*) FROM (SELECT %[1]s FROM %[2]s.%[3]s EXCEPT SELECT %[1]s FROM %[4]s.%[3]s)`, t.cols, d[0], t.name, d[1])
			if err := q.QueryRowContext(ctx, query).Scan(&n); err != nil {
				return fmt.Errorf("compare %s: %w", t.name, err)
			}
			if n != 0 {
				return fmt.Errorf("table %s differs: %d row(s) only in %s", t.name, n, d[0])
			}
		}
	}
	return nil
}

// attachedTables 列出已 ATTACH 的 schema 里的表名；读不出（损坏、不是数据库）返回错误。
func attachedTables(ctx context.Context, c *sql.Conn, schema string) (map[string]bool, error) {
	have := map[string]bool{}
	rows, err := c.QueryContext(ctx, `SELECT name FROM `+schema+`.sqlite_master WHERE type = 'table'`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return nil, err
		}
		have[name] = true
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	return have, nil
}

func removeSQLiteFiles(path string) {
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Remove(path + suffix); err != nil && !os.IsNotExist(err) {
			log.Printf("[EDGE] [WARN] remove %s: %v", path+suffix, err)
		}
	}
}

// syncPath 把文件内容刷到磁盘（Windows 上 FlushFileBuffers 需要写权限，所以用读写打开）。
func syncPath(p string) error {
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// syncDir 尽力刷目录项（部分平台不支持，忽略错误）。
func syncDir(p string) {
	if f, err := os.Open(p); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
}

// verifyArchive 核对一份已存在的归档与 legacy 完全一致：指纹相同 + 三张表逐行相同。
func verifyArchive(ctx context.Context, c *sql.Conn, path string, fp usageFingerprint, have map[string]bool) error {
	if _, err := c.ExecContext(ctx, `ATTACH DATABASE ? AS arch`, path); err != nil {
		return err
	}
	defer func() { _, _ = c.ExecContext(ctx, `DETACH DATABASE arch`) }()
	archHave, err := attachedTables(ctx, c, "arch")
	if err != nil {
		return err
	}
	got, err := fingerprintOf(ctx, c, "arch", archHave)
	if err != nil {
		return err
	}
	if got != fp {
		return fmt.Errorf("fingerprint %s, want %s", got, fp)
	}
	return sameRows(ctx, c, "legacy", "arch", have)
}

// vacuumArchive 用 VACUUM INTO 把已 ATTACH 的 legacy 库做成一致快照放进 archive/（0600）。
// 先写到临时文件、刷盘后再改名：崩溃只会留下 .tmp，不会留下一份残缺却看起来有效的归档；
// 同指纹的归档已存在时，复用前先 ATTACH 它与 legacy 逐行核对，不一致（残缺、被改过）就重做。
func vacuumArchive(ctx context.Context, c *sql.Conn, dir string, fp usageFingerprint, have map[string]bool) (string, error) {
	sum := sha256.Sum256([]byte(fp.String()))
	dst := filepath.Join(dir, "archive", "pre-2.1.0-usage-"+hex.EncodeToString(sum[:6]))
	out := filepath.Join(dst, "usage.db")
	if _, err := os.Stat(out); err == nil {
		verr := verifyArchive(ctx, c, out, fp, have)
		if verr == nil {
			return out, nil
		}
		log.Printf("[EDGE] [WARN] existing usage.db archive %s does not match the source (%v); rebuilding it", out, verr)
		removeSQLiteFiles(out)
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return "", err
	}
	tmp := out + ".tmp"
	removeSQLiteFiles(tmp)
	if _, err := c.ExecContext(ctx, `VACUUM legacy INTO ?`, tmp); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return "", err
	}
	if err := syncPath(tmp); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, out); err != nil {
		return "", err
	}
	syncDir(dst)
	return out, nil
}

// orphanWAL 报告 path 是“主文件 0 字节、-wal 里却有内容”：主文件被截断（断电后文件系统常见）时，SQLite 第一次读就会悄悄删掉 WAL
// 并按空库处理，WAL 里尚未检查点的计量数据就彻底没了。遇到这种状态不能 ATTACH，必须先原样保全。
func orphanWAL(path string) bool {
	st, err := os.Stat(path)
	if err != nil || st.Size() != 0 {
		return false
	}
	w, err := os.Stat(path + "-wal")
	return err == nil && w.Size() > 0
}

// moveAsideUsage 把 usage.db（含 -wal/-shm）原样移进 archive/，用于无法解读的陈旧文件：不读它的内容，只保证它不再挡路。
func moveAsideUsage(dir, legacy string) (string, error) {
	dst := filepath.Join(dir, "archive", fmt.Sprintf("pre-2.1.0-usage-stale-%d", time.Now().UnixNano()))
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return "", err
	}
	for _, suf := range []string{"", "-wal", "-shm"} {
		err := os.Rename(legacy+suf, filepath.Join(dst, "usage.db"+suf))
		if err == nil {
			_ = os.Chmod(filepath.Join(dst, "usage.db"+suf), 0o600)
		} else if !os.IsNotExist(err) {
			return "", err
		}
	}
	return dst, nil
}

// quarantineStaleUsage 处理“已迁移后又出现”的 usage.db（降级到 2.0.x 运行过再升级）：其中的 seq 与现库冲突，不能导入。
// 能读就 VACUUM INTO 归档后删除；读不了（损坏、0 字节、没有表）就原样移进 archive/。两条路都不阻止启动——
// 计量已在 users.db 里，这个文件只是遗留物，不该因为它起不来。
func (n *nodeDB) quarantineStaleUsage(dir, legacy string) {
	ctx := context.Background()
	var archived string
	var c *sql.Conn
	var err error
	if orphanWAL(legacy) { // 不 ATTACH：SQLite 会删掉 WAL。原样移开保全
		err = errors.New("main file is empty but its -wal holds data")
	} else if c, err = n.db.Conn(ctx); err == nil {
		archived, err = archiveStaleUsage(ctx, c, dir, legacy)
		_ = c.Close()
	}
	if err == nil {
		removeSQLiteFiles(legacy)
		log.Printf("[EDGE] [WARN] usage.db exists but metering was already migrated to %s; it was NOT imported (archived at %s). Metering recorded while running the older version is not carried over", nodeDBFile, archived)
		return
	}
	moved, merr := moveAsideUsage(dir, legacy)
	if merr != nil {
		log.Printf("[EDGE] [WARN] stale usage.db is unreadable (%v) and could not be moved aside (%v); leaving it in place, it is ignored", err, merr)
		return
	}
	log.Printf("[EDGE] [WARN] usage.db exists but metering was already migrated to %s; it was NOT imported and could not be read as a database (%v), so it was moved aside as-is to %s", nodeDBFile, err, moved)
}

func (n *nodeDB) importLegacyUsage(dir string) error {
	legacy := filepath.Join(dir, "usage.db")
	_, statErr := os.Stat(legacy)
	if _, ok, err := n.metaGet(metaUsageMigrated); err != nil {
		return err
	} else if ok { // 已迁移：之后出现的 usage.db 只是陈旧文件
		switch {
		case statErr == nil:
			n.quarantineStaleUsage(dir, legacy)
		case !errors.Is(statErr, fs.ErrNotExist):
			log.Printf("[EDGE] [WARN] cannot stat %s (%v); ignored because metering was already migrated", legacy, statErr)
		}
		return nil
	}
	if errors.Is(statErr, fs.ErrNotExist) { // 确认没有旧计量库：写标记（之后出现的 usage.db 按“陈旧文件”处理）
		_, err := n.db.Exec(`INSERT INTO meta (k, v) VALUES (?, ?)`, metaUsageMigrated, fmt.Sprintf("%d:none", time.Now().Unix()))
		return err
	}
	if statErr != nil { // 权限/IO 等临时错误不等于“没有旧库”：写了 none 标记，下次启动会把真实的 usage.db 当陈旧文件归档删除，计费数据就丢了
		return fmt.Errorf("stat legacy usage.db: %w (refusing to treat it as absent)", statErr)
	}

	if orphanWAL(legacy) { // 拒绝启动、文件原样保留：运维可把主文件换成备份，或确认可丢弃后连同 -wal 一起移开
		return fmt.Errorf("legacy usage.db is empty but %s-wal holds data (truncated main file?); refusing to start so the WAL is not discarded", legacy)
	}
	ctx := context.Background()
	c, err := n.db.Conn(ctx) // ATTACH 与事务必须在同一个连接上
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, `ATTACH DATABASE ? AS legacy`, legacy); err != nil {
		return fmt.Errorf("attach legacy usage.db: %w", err)
	}
	defer func() { _, _ = c.ExecContext(ctx, `DETACH DATABASE legacy`) }()

	var ver int
	if err := c.QueryRowContext(ctx, `PRAGMA legacy.user_version`).Scan(&ver); err != nil {
		return fmt.Errorf("read legacy usage.db version: %w", err)
	}
	if ver > 2 {
		return fmt.Errorf("legacy usage.db schema %d is newer than supported 2", ver)
	}
	have, err := attachedTables(ctx, c, "legacy")
	if err != nil {
		return fmt.Errorf("read legacy usage.db (corrupt?): %w", err)
	}
	if len(have) == 0 { // 0 字节或没有任何表：从未写入过计量，视为空库——移开并写标记，照常启动
		if _, err := c.ExecContext(ctx, `DETACH DATABASE legacy`); err != nil {
			return err
		}
		moved, err := moveAsideUsage(dir, legacy)
		if err != nil {
			return fmt.Errorf("move aside empty usage.db: %w", err)
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO main.meta (k, v) VALUES (?, ?)`, metaUsageMigrated, fmt.Sprintf("%d:empty", time.Now().Unix())); err != nil {
			return err
		}
		log.Printf("[EDGE] [WARN] usage.db has no tables (empty file); moved aside to %s and metering starts empty", moved)
		return nil
	}
	if !have["usage"] {
		return errors.New("legacy usage.db has no usage table (not a node metering db?)")
	}
	want, err := fingerprintOf(ctx, c, "legacy", have)
	if err != nil {
		return fmt.Errorf("fingerprint legacy usage.db: %w", err)
	}
	if cur, err := fingerprintOf(ctx, c, "main", allMeteringTables); err != nil {
		return err
	} else if cur.usageRows != 0 || cur.periodRows != 0 || cur.metaRows != 0 {
		return fmt.Errorf("%s already holds metering rows (%s) but usage.db was never migrated; refusing to merge (seq would collide). Move usage.db aside to start fresh", nodeDBFile, cur)
	}
	archived, err := vacuumArchive(ctx, c, dir, want, have)
	if err != nil {
		return fmt.Errorf("archive usage.db: %w", err)
	}

	tx, err := c.BeginTx(ctx, nil) // DSN 的 _txlock=immediate：一开始就取写锁
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // 已提交时返回 ErrTxDone，忽略
	if _, err := tx.ExecContext(ctx, `INSERT INTO main.usage (uid, iss, period_start, bytes_up, bytes_down, seq) SELECT uid, iss, period_start, bytes_up, bytes_down, seq FROM legacy.usage`); err != nil {
		return fmt.Errorf("copy usage: %w", err)
	}
	if have["usage_meta"] {
		if _, err := tx.ExecContext(ctx, `INSERT INTO main.usage_meta (k, v) SELECT k, v FROM legacy.usage_meta`); err != nil {
			return fmt.Errorf("copy usage_meta: %w", err)
		}
	}
	if have["period_usage"] {
		if _, err := tx.ExecContext(ctx, `INSERT INTO main.period_usage (uid, window_start, bytes) SELECT uid, window_start, bytes FROM legacy.period_usage`); err != nil {
			return fmt.Errorf("copy period_usage: %w", err)
		}
	}
	got, err := fingerprintOf(ctx, tx, "main", allMeteringTables)
	if err != nil {
		return err
	}
	if got != want { // 复制后与源不一致（行数/最大 seq/字节和）：整体回滚
		return fmt.Errorf("verification failed after copy: source %s, copied %s", want, got)
	}
	if err := sameRows(ctx, tx, "main", "legacy", have); err != nil { // 逐行比对：usage_meta 的值被改、行间字节互换这类指纹发现不了的差异
		return fmt.Errorf("verification failed after copy: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO main.meta (k, v) VALUES (?, ?)`, metaUsageMigrated, fmt.Sprintf("%d:%s", time.Now().Unix(), want)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, _ = c.ExecContext(ctx, `DETACH DATABASE legacy`)
	removeSQLiteFiles(legacy) // 已归档且已提交：删掉旧文件，避免留下第二个真相源
	log.Printf("[EDGE] migrated metering from usage.db to %s (%s; archived copy at %s)", nodeDBFile, want, archived)
	return nil
}

// archiveStaleUsage 归档一个“已迁移后又出现”的 usage.db：ATTACH（读写方式打开，但不改内容）后 VACUUM INTO 成一致快照。
func archiveStaleUsage(ctx context.Context, c *sql.Conn, dir, legacy string) (string, error) {
	if _, err := c.ExecContext(ctx, `ATTACH DATABASE ? AS legacy`, legacy); err != nil {
		return "", err
	}
	defer func() { _, _ = c.ExecContext(ctx, `DETACH DATABASE legacy`) }()
	have, err := attachedTables(ctx, c, "legacy")
	if err != nil {
		return "", err
	}
	if len(have) == 0 {
		return "", errors.New("no tables (empty file)")
	}
	fp, err := fingerprintOf(ctx, c, "legacy", have)
	if err != nil {
		return "", err
	}
	return vacuumArchive(ctx, c, dir, fp, have)
}
