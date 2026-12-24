// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

// 按节点下发（ADR-0035）。账户事实由装配方经函数给出；凭据、节点分配与“各节点应有什么”存在 sub.db。
// 线上格式沿用 C4（api/sub-revocation.yaml）：rev 按节点计，节点只收到分给它的账户；停用与移除是一条
// disabled 条目（保留 token 哈希），不清理，因此没有压缩点。
// 它应答 GET /v1/edge/feed。

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const dispatchSchemaVersion = 1

// ErrInvalidNodes：指定的节点不存在、重复或过多。
var ErrInvalidNodes = errors.New("sub: invalid node list")

const dispatchSchema = `
CREATE TABLE meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL) STRICT;
CREATE TABLE nodes (                -- 只存游标；节点的域名与密钥以装配方给的清单为准
  node_id INTEGER PRIMARY KEY,
  base INTEGER NOT NULL,            -- rev 起点（建行时的 Unix 秒）：早于它的游标来自别的库，须全量
  rev INTEGER NOT NULL,
  applied_rev INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE creds (uid TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, token TEXT NOT NULL UNIQUE) STRICT;
CREATE TABLE assignments (          -- retiring：已换掉，等新主节点确认收到后再停
  uid TEXT NOT NULL, node_id INTEGER NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('primary','standby','retiring')),
  PRIMARY KEY (uid, node_id)
) STRICT;
CREATE UNIQUE INDEX one_primary ON assignments(uid) WHERE role='primary';
CREATE TABLE node_entries (         -- (节点, 账户) 一行 = 该节点应有的内容
  node_id INTEGER NOT NULL, uid TEXT NOT NULL, rev INTEGER NOT NULL, body TEXT NOT NULL,
  PRIMARY KEY (node_id, uid), UNIQUE (node_id, rev)
) STRICT;`

const (
	rolePrimary  = "primary"
	roleStandby  = "standby"
	roleRetiring = "retiring"

	accountActive   = "active"
	accountDisabled = "disabled"

	feedSignPrefix  = "aero-feed1."
	feedPageDefault = 500
	feedPageMax     = 1000
	feedWaitMax     = 25 * time.Second
	// feedFresh：节点在这段时间内拉取过账户状态才参与自动分配（长轮询每次最长 25 秒）。
	feedFresh = 5 * time.Minute

	dispatchHostsMax = 8 // 契约 AccountEntry.hosts maxItems
	publishTimeout   = 10 * time.Second
)

// DispatchAccount 是下发需要的账户事实。ExpireAt 是服务期限（含续费宽限，0 = 没有可用套餐）；
// PaidUntil 是给用户看的已付到期日。
type DispatchAccount struct {
	Username                            string
	Disabled, Closed                    bool
	ExpireAt, PeriodStart, TrafficLimit int64
	PaidUntil                           int64
	MaxDevices                          int
}

// DispatchNode 是一台可下发的节点。
type DispatchNode struct {
	ID                  uint64
	Domain, FeedKeyHash string
}

// DispatchSource 是装配方给的数据来源。
type DispatchSource struct {
	Account func(ctx context.Context, uid string) (DispatchAccount, error)
	UIDs    func(ctx context.Context) ([]string, error)
	Nodes   func() []DispatchNode
}

// Dispatcher 维护 sub.db 并应答节点的长轮询。
type Dispatcher struct {
	db      *sql.DB
	src     DispatchSource
	issuer  *TokenIssuer
	now     func() time.Time
	started time.Time

	pub sync.Mutex // 串行化“读账户 → 写条目”，后读到的事实一定后写

	mu      sync.Mutex
	seen    map[uint64]time.Time // 节点最近一次通过鉴权的拉取
	changed chan struct{}        // 有条目写入时关闭并换新
	waiting int
	stop    chan struct{}
	once    sync.Once
}

// OpenDispatcher 打开（或创建）dir 下的 sub.db。库里有订阅 token，只给属主读写。
func OpenDispatcher(ctx context.Context, dir string, issuer *TokenIssuer, src DispatchSource) (*Dispatcher, error) {
	path := filepath.Join(dir, "sub.db")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open sub.db: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("open sub.db: %w", err)
	}
	db, err := sql.Open("sqlite", "file:"+url.PathEscape(path)+
		"?_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, fmt.Errorf("open sub.db: %w", err)
	}
	db.SetMaxOpenConns(1)
	d := &Dispatcher{db: db, src: src, issuer: issuer, now: time.Now,
		seen: map[uint64]time.Time{}, changed: make(chan struct{}), stop: make(chan struct{})}
	d.started = d.now()
	if err := d.migrate(ctx); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return d, nil
}

func (d *Dispatcher) migrate(ctx context.Context) error {
	return d.tx(ctx, func(tx *sql.Tx) error {
		var v int
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
			return fmt.Errorf("read sub.db version: %w", err)
		}
		switch v {
		case dispatchSchemaVersion:
			// 库可能是从备份恢复的，rev 倒退后再追上节点的旧游标就会漏发：每次打开都抬高起点，让各节点全量一次。
			_, err := tx.ExecContext(ctx,
				"UPDATE nodes SET base=MAX(rev+1, ?1), rev=MAX(rev+1, ?1), applied_rev=0", d.now().Unix())
			return err
		case 0:
			if _, err := tx.ExecContext(ctx, dispatchSchema); err != nil {
				return fmt.Errorf("create sub.db schema: %w", err)
			}
			_, err := tx.ExecContext(ctx, "PRAGMA user_version = "+strconv.Itoa(dispatchSchemaVersion))
			return err
		}
		return fmt.Errorf("sub.db schema version %d is not supported (want %d)", v, dispatchSchemaVersion)
	})
}

func (d *Dispatcher) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // Commit 之后返回 ErrTxDone，可忽略
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Stop 让挂起的长轮询立即返回（服务排空时调用）。可重复调用。
func (d *Dispatcher) Stop() { d.once.Do(func() { close(d.stop) }) }

// Close 关闭数据库。
func (d *Dispatcher) Close() error { return d.db.Close() }

func (d *Dispatcher) nodes() map[uint64]DispatchNode {
	out := map[uint64]DispatchNode{}
	for _, n := range d.src.Nodes() {
		out[n.ID] = n
	}
	return out
}

func (d *Dispatcher) seenAt(id uint64) time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.seen[id]
}

// lost：节点太久没拉取。进程刚启动时还没人拉过，从启动时刻算起。
func (d *Dispatcher) lost(id uint64) bool {
	last := d.seenAt(id)
	if last.Before(d.started) {
		last = d.started
	}
	return d.now().Sub(last) > feedFresh
}

// Publish 把账户的当前事实写到各节点的条目上。失败只记日志，由定时 Sync 补上。
func (d *Dispatcher) Publish(uid string) {
	ctx, cancel := context.WithTimeout(context.Background(), publishTimeout)
	defer cancel()
	if err := d.publish(ctx, uid); err != nil {
		log.Printf("[DISPATCH] publish %s: %v", uid, err)
	}
}

// Sync 核对全部账户：补上漏掉的发布、节点增删、备用节点；换节点的收尾也在这里（定时调用）。
func (d *Dispatcher) Sync(ctx context.Context) error {
	uids, err := d.src.UIDs(ctx)
	if err != nil {
		return fmt.Errorf("sync: %w", err)
	}
	var errs []error
	for _, uid := range uids {
		if err := d.publish(ctx, uid); err != nil {
			errs = append(errs, fmt.Errorf("account %s: %w", uid, err))
		}
	}
	return errors.Join(errs...)
}

// SetNodes 换账户的节点。被换掉的节点先保留，等新主节点确认收到（或自己失联）才停。
// 没给备用时由系统补一台，节点不够时就是刚换下的那台。
func (d *Dispatcher) SetNodes(ctx context.Context, uid string, primary uint64, standby ...uint64) error {
	nodes := d.nodes()
	want := append([]uint64{primary}, standby...)
	for i, id := range want {
		if _, ok := nodes[id]; !ok || slices.Contains(want[:i], id) {
			return fmt.Errorf("%w: unknown or repeated node %d", ErrInvalidNodes, id)
		}
	}
	if len(want) >= dispatchHostsMax {
		return fmt.Errorf("%w: too many nodes", ErrInvalidNodes)
	}
	d.pub.Lock()
	err := d.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE assignments SET role=? WHERE uid=?", roleRetiring, uid); err != nil {
			return err
		}
		for i, id := range want {
			role := roleStandby
			if i == 0 {
				role = rolePrimary
			}
			if err := assign(ctx, tx, uid, id, role); err != nil {
				return err
			}
		}
		return nil
	})
	d.pub.Unlock()
	if err != nil {
		return fmt.Errorf("set nodes: %w", err)
	}
	return d.publish(ctx, uid)
}

// AccountLink 是账户当前的订阅链接与节点分配。
type AccountLink struct {
	URL     string // 主订阅链接；账户没有可用订阅时为空
	Primary uint64 // 0 = 未分配
	Standby []uint64
}

// Link 查账户的订阅链接与节点。备用节点的链接不给出：备用只用于主链接取不到时刷新（ADR-0035）。
func (d *Dispatcher) Link(ctx context.Context, uid string) (AccountLink, error) {
	var link AccountLink
	nodes := d.nodes()
	err := d.tx(ctx, func(tx *sql.Tx) error {
		roles, err := rolesOf(ctx, tx, uid)
		if err != nil {
			return err
		}
		for _, id := range sortedIDs(roles) {
			switch roles[id] {
			case rolePrimary:
				link.Primary = id
			case roleStandby:
				link.Standby = append(link.Standby, id)
			}
		}
		node, ok := nodes[link.Primary]
		if !ok {
			return nil
		}
		old, err := entriesOf(ctx, tx, uid)
		if err != nil {
			return err
		}
		if e, ok := old[link.Primary]; ok && e.entry.State == accountActive {
			link.URL = "https://" + node.Domain + "/sub/" + e.entry.Slug
		}
		return nil
	})
	if err != nil {
		return AccountLink{}, fmt.Errorf("account link: %w", err)
	}
	return link, nil
}

// retiredKeep 是每个账户保留的旧 token 哈希个数（契约上限 64）。
const retiredKeep = 16

// ResetLink 换掉账户的订阅码与连接 token：旧链接取不到订阅，旧 token 不能再建连接。
func (d *Dispatcher) ResetLink(ctx context.Context, uid string) error {
	d.pub.Lock()
	err := d.tx(ctx, func(tx *sql.Tx) error {
		var token string
		err := tx.QueryRowContext(ctx, "DELETE FROM creds WHERE uid=? RETURNING token", uid).Scan(&token)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		return d.retire(ctx, tx, uid, sha256Hex(token))
	})
	d.pub.Unlock()
	if err != nil {
		return fmt.Errorf("reset link: %w", err)
	}
	d.wake()
	return d.publish(ctx, uid)
}

// retire 让节点继续认得旧 token 并按“已吊销”拒绝：直接丢掉哈希，它就成了未知 token，还拿旧订阅的
// 设备会把自己的来源 IP 打进失败封禁（api/sub-revocation.yaml）。旧哈希不能留在有效条目里，
// 所以另放在一条停用的占位条目上（uid 由账户 uid 派生，只含哈希，注销后保留也无个人信息）。
func (d *Dispatcher) retire(ctx context.Context, tx *sql.Tx, uid, hash string) error {
	old, err := entriesOf(ctx, tx, uid)
	if err != nil {
		return err
	}
	ghost := sha256Hex("retired:" + uid)[:32]
	ghosts, err := entriesOf(ctx, tx, ghost)
	if err != nil {
		return err
	}
	for id := range old {
		hashes := append(slices.Clip(ghosts[id].entry.TokenSHA256), hash)
		hashes = hashes[max(0, len(hashes)-retiredKeep):]
		b, err := json.Marshal(feedEntry{UID: ghost, State: accountDisabled, ExpireAt: 1,
			Quota: feedQuota{LimitBytes: -1}, TokenSHA256: hashes})
		if err != nil {
			return err
		}
		if err := d.put(ctx, tx, id, ghost, string(b)); err != nil {
			return err
		}
	}
	return nil
}

// put 写一条节点条目并推进该节点的 rev。
func (d *Dispatcher) put(ctx context.Context, tx *sql.Tx, node uint64, uid, body string) error {
	if err := d.ensureNode(ctx, tx, node); err != nil {
		return err
	}
	var rev int64
	if err := tx.QueryRowContext(ctx, "UPDATE nodes SET rev=rev+1 WHERE node_id=? RETURNING rev", node).Scan(&rev); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO node_entries(node_id,uid,rev,body) VALUES(?,?,?,?)
		 ON CONFLICT(node_id,uid) DO UPDATE SET rev=excluded.rev, body=excluded.body`, node, uid, rev, body)
	return err
}

// wake 唤醒挂起的长轮询。
func (d *Dispatcher) wake() {
	d.mu.Lock()
	defer d.mu.Unlock()
	close(d.changed)
	d.changed = make(chan struct{})
}

func assign(ctx context.Context, tx *sql.Tx, uid string, node uint64, role string) error {
	_, err := tx.ExecContext(ctx,
		"INSERT INTO assignments(uid,node_id,role) VALUES(?,?,?) ON CONFLICT(uid,node_id) DO UPDATE SET role=excluded.role",
		uid, node, role)
	return err
}

type storedEntry struct {
	rev   int64
	entry feedEntry
	raw   string
}

func (d *Dispatcher) publish(ctx context.Context, uid string) error {
	d.pub.Lock()
	defer d.pub.Unlock()
	acct, err := d.src.Account(ctx, uid)
	if err != nil {
		return err
	}
	nodes := d.nodes()
	served := !acct.Closed && !acct.Disabled && acct.ExpireAt > 0
	wrote := false
	err = d.tx(ctx, func(tx *sql.Tx) error {
		old, err := entriesOf(ctx, tx, uid)
		if err != nil {
			return err
		}
		if acct.Closed { // 注销：订阅码里带用户名，连同凭据与分配一起删掉
			if _, err := tx.ExecContext(ctx, "DELETE FROM creds WHERE uid=?", uid); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM assignments WHERE uid=?", uid); err != nil {
				return err
			}
		}
		want := map[uint64]string{}
		if served {
			if want, err = d.render(ctx, tx, uid, acct, nodes, old); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, "DELETE FROM assignments WHERE uid=? AND role=?", uid, roleRetiring); err != nil {
			return err // 停用与移除立即对所有节点生效，不等确认
		}
		for id, o := range old { // 不该再有的节点：只留 token 哈希，节点按已知 token 拒绝
			if _, ok := want[id]; ok {
				continue
			}
			// 保留周期与限额：节点按 window_start 计本周期用量，清掉后恢复账户会丢计数。
			b, err := json.Marshal(feedEntry{UID: uid, State: accountDisabled, ExpireAt: 1, Quota: o.entry.Quota,
				TokenSHA256: o.entry.TokenSHA256})
			if err != nil {
				return err
			}
			want[id] = string(b)
		}
		for id, body := range want {
			if o, ok := old[id]; ok && o.raw == body {
				continue
			}
			if err := d.put(ctx, tx, id, uid, body); err != nil {
				return err
			}
			wrote = true
		}
		return nil
	})
	if err == nil && wrote {
		d.wake()
	}
	return err
}

func entriesOf(ctx context.Context, tx *sql.Tx, uid string) (out map[uint64]storedEntry, err error) {
	rows, err := tx.QueryContext(ctx, "SELECT node_id,rev,body FROM node_entries WHERE uid=?", uid)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	out = map[uint64]storedEntry{}
	for rows.Next() {
		var id uint64
		var e storedEntry
		if err := rows.Scan(&id, &e.rev, &e.raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(e.raw), &e.entry); err != nil {
			return nil, fmt.Errorf("stored entry: %w", err)
		}
		out[id] = e
	}
	return out, rows.Err()
}

// render 补齐凭据与节点分配，返回各节点应有的条目。
func (d *Dispatcher) render(ctx context.Context, tx *sql.Tx, uid string, acct DispatchAccount,
	nodes map[uint64]DispatchNode, old map[uint64]storedEntry) (map[uint64]string, error) {
	slug, token, err := credentials(ctx, tx, uid, acct.Username)
	if err != nil {
		return nil, err
	}
	roles, err := d.arrange(ctx, tx, uid, acct, nodes, old)
	if err != nil {
		return nil, err
	}
	// 订阅里的节点顺序：主在前，备用按编号；retiring 节点只在自己那份里排最后。
	var hosts []string
	for _, role := range []string{rolePrimary, roleStandby} {
		for _, id := range sortedIDs(roles) {
			if roles[id] == role && len(hosts) < dispatchHostsMax-1 {
				hosts = append(hosts, nodes[id].Domain)
			}
		}
	}
	out := map[uint64]string{}
	for id, role := range roles {
		list := hosts
		if role == roleRetiring {
			list = append(slices.Clip(hosts), nodes[id].Domain)
		}
		b, err := json.Marshal(feedEntry{UID: uid, State: accountActive, ExpireAt: acct.ExpireAt,
			Quota:       feedQuota{WindowStart: acct.PeriodStart, LimitBytes: acct.TrafficLimit}, // 备用给全额：别处用量恒 0
			TokenSHA256: []string{sha256Hex(token)}, MaxDevices: acct.MaxDevices, Slug: slug, Token: token, Hosts: list,
			PaidUntil: acct.PaidUntil})
		if err != nil {
			return nil, err
		}
		out[id] = string(b)
	}
	return out, nil
}

func sortedIDs(m map[uint64]string) []uint64 {
	ids := make([]uint64, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// credentials 返回账户的订阅码与连接 token，没有就生成。订阅码 = 用户名 + 6 位随机码。
func credentials(ctx context.Context, tx *sql.Tx, uid, username string) (slug, token string, err error) {
	err = tx.QueryRowContext(ctx, "SELECT slug,token FROM creds WHERE uid=?", uid).Scan(&slug, &token)
	if !errors.Is(err, sql.ErrNoRows) {
		return slug, token, err
	}
	if username == "" {
		return "", "", errors.New("account has no username")
	}
	slug = username + strings.ToLower(rand.Text()[:6])
	token = strings.ToLower(rand.Text())
	_, err = tx.ExecContext(ctx, "INSERT INTO creds(uid,slug,token) VALUES(?,?,?)", uid, slug, token)
	return slug, token, err
}

// arrange 整理账户的节点分配并返回 节点 → 角色：删掉已不存在的节点，结束已确认的换节点，
// 给有效账户补上主节点与一台备用。
func (d *Dispatcher) arrange(ctx context.Context, tx *sql.Tx, uid string, acct DispatchAccount,
	nodes map[uint64]DispatchNode, old map[uint64]storedEntry) (map[uint64]string, error) {
	roles, err := rolesOf(ctx, tx, uid)
	if err != nil {
		return nil, err
	}
	drop := func(id uint64) error {
		delete(roles, id)
		_, err := tx.ExecContext(ctx, "DELETE FROM assignments WHERE uid=? AND node_id=?", uid, id)
		return err
	}
	find := func(role string) (uint64, bool) {
		for _, id := range sortedIDs(roles) {
			if roles[id] == role {
				return id, true
			}
		}
		return 0, false
	}
	for _, id := range sortedIDs(roles) {
		if _, ok := nodes[id]; !ok {
			if err := drop(id); err != nil {
				return nil, err
			}
		}
	}
	confirmed, err := d.confirmed(ctx, tx, roles, old)
	if err != nil {
		return nil, err
	}
	for _, id := range sortedIDs(roles) {
		if roles[id] == roleRetiring && (confirmed || d.lost(id)) {
			if err := drop(id); err != nil {
				return nil, err
			}
		}
	}
	if acct.ExpireAt <= d.now().Unix() { // 已到期：保留原分配，续费后沿用；不新占节点
		return roles, nil
	}
	for _, role := range []string{rolePrimary, roleStandby} {
		if _, ok := find(role); ok {
			continue
		}
		id, ok := uint64(0), false
		if role == rolePrimary {
			id, ok = find(roleStandby) // 主节点没了：备用顶上，它已经有这个账户
		}
		if !ok {
			if id, ok, err = d.pick(ctx, tx, nodes, roles); err != nil {
				return nil, err
			}
		}
		if ok {
			roles[id] = role
			if err := assign(ctx, tx, uid, id, role); err != nil {
				return nil, err
			}
		}
	}
	return roles, nil
}

func rolesOf(ctx context.Context, tx *sql.Tx, uid string) (out map[uint64]string, err error) {
	rows, err := tx.QueryContext(ctx, "SELECT node_id,role FROM assignments WHERE uid=?", uid)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	out = map[uint64]string{}
	for rows.Next() {
		var id uint64
		var role string
		if err := rows.Scan(&id, &role); err != nil {
			return nil, err
		}
		out[id] = role
	}
	return out, rows.Err()
}

// confirmed：新主节点在线，且已应用过含这个账户的有效条目。
func (d *Dispatcher) confirmed(ctx context.Context, tx *sql.Tx, roles map[uint64]string, old map[uint64]storedEntry) (bool, error) {
	for id, role := range roles {
		if role != rolePrimary {
			continue
		}
		e, ok := old[id]
		if !ok || e.entry.State != accountActive || d.lost(id) {
			return false, nil
		}
		var applied int64
		err := tx.QueryRowContext(ctx, "SELECT applied_rev FROM nodes WHERE node_id=?", id).Scan(&applied)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return applied >= e.rev, err
	}
	return false, nil
}

// pick 在最近拉取过的节点里挑主账户最少的（再比总账户数、编号）。
func (d *Dispatcher) pick(ctx context.Context, tx *sql.Tx, nodes map[uint64]DispatchNode, taken map[uint64]string) (best uint64, found bool, err error) {
	load := map[uint64][2]int{}
	rows, err := tx.QueryContext(ctx, "SELECT node_id, SUM(role=?), COUNT(*) FROM assignments GROUP BY node_id", rolePrimary)
	if err != nil {
		return 0, false, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var id uint64
		var n [2]int
		if err := rows.Scan(&id, &n[0], &n[1]); err != nil {
			return 0, false, err
		}
		load[id] = n
	}
	ids := make([]uint64, 0, len(nodes))
	for id := range nodes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		if _, ok := taken[id]; ok || d.now().Sub(d.seenAt(id)) > feedFresh {
			continue
		}
		if a, b := load[id], load[best]; !found || a[0] < b[0] || (a[0] == b[0] && a[1] < b[1]) {
			best, found = id, true
		}
	}
	return best, found, rows.Err()
}

func (d *Dispatcher) ensureNode(ctx context.Context, tx *sql.Tx, id uint64) error {
	base := d.now().Unix()
	_, err := tx.ExecContext(ctx,
		"INSERT INTO nodes(node_id,base,rev) VALUES(?,?,?) ON CONFLICT(node_id) DO NOTHING", id, base, base)
	return err
}

// DispatchNodes 返回可下发的节点：已安装、用域名访问、已配置 C4。
func (s *EndpointStore) DispatchNodes() []DispatchNode {
	var out []DispatchNode
	for _, ep := range s.List() {
		if assignableNode(ep) {
			out = append(out, DispatchNode{ID: ep.VPSID, Domain: feedNodeHost(ep.Host), FeedKeyHash: ep.FeedKeyHash})
		}
	}
	return out
}

// PulledAt 返回节点最近一次通过鉴权拉取的时刻（健康探测用）。
func (d *Dispatcher) PulledAt(id uint64) time.Time { return d.seenAt(id) }

// ---- 节点拉取 ----

func (d *Dispatcher) authenticate(r *http.Request) (DispatchNode, bool) {
	key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(key) < 32 {
		return DispatchNode{}, false
	}
	h := sha256Hex(key)
	var found DispatchNode
	hit := false
	for _, n := range d.src.Nodes() {
		if subtle.ConstantTimeCompare([]byte(n.FeedKeyHash), []byte(h)) == 1 {
			found, hit = n, true
		}
	}
	return found, hit
}

// acknowledge 给节点建档并记下它已启用到的游标。快照续页的游标只是暂存进度，不算确认。
func (d *Dispatcher) acknowledge(ctx context.Context, id uint64, since int64, snapshot bool) error {
	return d.tx(ctx, func(tx *sql.Tx) error {
		if err := d.ensureNode(ctx, tx, id); err != nil || snapshot {
			return err
		}
		_, err := tx.ExecContext(ctx,
			"UPDATE nodes SET applied_rev = CASE WHEN ?1 BETWEEN base AND rev THEN ?1 ELSE 0 END WHERE node_id=?2", since, id)
		return err
	})
}

// page 生成一页载荷（未签名）。
func (d *Dispatcher) page(ctx context.Context, id uint64, since int64, limit int, snapshot bool) (*feedPayload, error) {
	var p *feedPayload
	err := d.tx(ctx, func(tx *sql.Tx) (err error) {
		var base, rev int64
		if err := tx.QueryRowContext(ctx, "SELECT base,rev FROM nodes WHERE node_id=?", id).Scan(&base, &rev); err != nil {
			return err
		}
		// 快照的后续页不按起点判全量，否则续拉页又从头开始。
		full := since > rev || (!snapshot && since < base)
		from := since
		if full {
			from = 0
		}
		p = &feedPayload{V: 1, Since: since, Next: from, Full: full, Entries: []feedEntry{}, JTIRevoked: []feedJTI{}}
		rows, err := tx.QueryContext(ctx,
			"SELECT rev,body FROM node_entries WHERE node_id=? AND rev>? ORDER BY rev LIMIT ?", id, from, limit+1)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, rows.Close()) }()
		for rows.Next() {
			if len(p.Entries) == limit {
				p.HasMore = true
				break
			}
			var e feedEntry
			var body string
			var entryRev int64
			if err := rows.Scan(&entryRev, &body); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(body), &e); err != nil {
				return fmt.Errorf("stored entry: %w", err)
			}
			e.Rev, p.Next = entryRev, entryRev
			p.Entries = append(p.Entries, e)
		}
		if !p.HasMore { // 停在当前 rev：抬高起点后旧条目的 rev 低于起点，不能拿它们当游标
			p.Next = rev
		}
		return rows.Err()
	})
	return p, err
}

// issuedAt 返回单调不减的签发时间（节点拒收更早的响应），落库以防重启后时钟回拨。
func (d *Dispatcher) issuedAt(ctx context.Context) (ms int64, err error) {
	err = d.db.QueryRowContext(ctx,
		`INSERT INTO meta(k,v) VALUES('issued_at_ms',?) ON CONFLICT(k) DO UPDATE SET v=MAX(v, excluded.v) RETURNING v`,
		d.now().UnixMilli()).Scan(&ms)
	return ms, err
}

// ServeHTTP 实现 GET /v1/edge/feed（按节点）。
func (d *Dispatcher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || d.issuer == nil {
		http.NotFound(w, r)
		return
	}
	node, ok := d.authenticate(r)
	if !ok {
		rejectFeed(w, r)
		return
	}
	body, status, err := d.answer(r, node)
	switch {
	case r.Context().Err() != nil:
	case err != nil:
		log.Printf("[DISPATCH] node %d: %v", node.ID, err)
		w.WriteHeader(http.StatusInternalServerError)
	case status != http.StatusOK:
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(status)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(body) // 节点断开时无处可报
	}
}

func (d *Dispatcher) answer(r *http.Request, node DispatchNode) ([]byte, int, error) {
	ctx := r.Context()
	q := r.URL.Query()
	since, _ := strconv.ParseInt(q.Get("since"), 10, 64) // 解析失败按 0：全量
	since = max(since, 0)
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit <= 0 {
		limit = feedPageDefault
	}
	limit = min(limit, feedPageMax)
	waitSec, _ := strconv.Atoi(q.Get("wait")) // 解析失败按 0：不挂起
	wait := min(time.Duration(max(waitSec, 0))*time.Second, feedWaitMax)
	snapshot := q.Get("snapshot") == "1"

	d.mu.Lock()
	d.seen[node.ID] = d.now()
	d.mu.Unlock()
	if err := d.acknowledge(ctx, node.ID, since, snapshot); err != nil {
		return nil, 0, err
	}
	if snapshot {
		wait = 0
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()
	held := false
	defer func() {
		if held {
			d.mu.Lock()
			d.waiting--
			d.mu.Unlock()
		}
	}()
	var p *feedPayload
	done := wait == 0
	for {
		d.mu.Lock()
		changed := d.changed // 先取通道再读库：读库之后的写入一定能唤醒
		d.mu.Unlock()
		if p, err = d.page(ctx, node.ID, since, limit, snapshot); err != nil {
			return nil, 0, err
		}
		if done || p.Full || len(p.Entries) > 0 {
			break
		}
		if !held {
			limitWaiting := max(4, 2*len(d.src.Nodes()))
			d.mu.Lock()
			held = d.waiting < limitWaiting
			if held {
				d.waiting++
			}
			d.mu.Unlock()
			if !held {
				return nil, http.StatusTooManyRequests, nil
			}
		}
		select {
		case <-changed: // 可能是别的节点的变化：重读，没有就接着等
		case <-timer.C:
			done = true
		case <-d.stop:
			done = true
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}
	p.NodeID = feedNodeID(node.FeedKeyHash)
	if p.IssuedAtMs, err = d.issuedAt(ctx); err != nil {
		return nil, 0, err
	}
	body, err := encodeFeed(d.issuer, p)
	return body, http.StatusOK, err
}

// ---- 线上格式与辅助 ----

type feedQuota struct {
	WindowStart        int64 `json:"window_start"`
	LimitBytes         int64 `json:"limit_bytes"`
	UsedElsewhereBytes int64 `json:"used_elsewhere_bytes"`
}

type feedEntry struct {
	UID         string    `json:"uid"`
	Rev         int64     `json:"rev"`
	State       string    `json:"state"`
	ExpireAt    int64     `json:"expire_at"`
	Quota       feedQuota `json:"quota"`
	TokenSHA256 []string  `json:"token_sha256"`
	MaxDevices  int       `json:"max_devices,omitempty"`
	// 节点代中台回订阅用（C4 1.2.0）；只有按节点下发（dispatch.go）填。
	Slug  string   `json:"slug,omitempty"`
	Token string   `json:"token,omitempty"`
	Hosts []string `json:"hosts,omitempty"`
	// PaidUntil 是给用户看的已付到期日；ExpireAt 在自动续费时另含宽限。
	PaidUntil int64 `json:"paid_until,omitempty"`
}

type feedJTI struct {
	JTI string `json:"jti"`
	Exp int64  `json:"exp"`
}

type feedPayload struct {
	V          int         `json:"v"`
	Kid        string      `json:"kid"`
	NodeID     string      `json:"node_id"`
	IssuedAtMs int64       `json:"issued_at_ms"`
	Since      int64       `json:"since"`
	Next       int64       `json:"next"`
	HasMore    bool        `json:"has_more"`
	Full       bool        `json:"full"`
	Entries    []feedEntry `json:"entries"`
	JTIRevoked []feedJTI   `json:"jti_revoked"`
}

type feedEnvelope struct {
	Kid     string `json:"kid"`
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

// encodeFeed 把载荷编码成签名信封（两套下发共用）。
func encodeFeed(issuer *TokenIssuer, p *feedPayload) ([]byte, error) {
	p.Kid = issuer.Kid()
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	sig := ed25519.Sign(issuer.priv, []byte(feedSignPrefix+enc))
	return json.Marshal(feedEnvelope{Kid: p.Kid, Payload: enc, Sig: base64.RawURLEncoding.EncodeToString(sig)})
}

// feedNodeHost 与订阅生成（SubBuilder）取主机名的规则一致：去端口；IP 形式不下发订阅，也不派生 token。
func feedNodeHost(h string) string {
	h = strings.TrimSpace(h)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	if net.ParseIP(h) != nil {
		return ""
	}
	return h
}

// feedNodeID 是 'fk-' + SHA-256(feed_key) 小写 hex 的前 16 个字符（契约 FeedPayload.node_id）。
func feedNodeID(keyHashHex string) string { return "fk-" + keyHashHex[:16] }

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// rejectFeed 回应密钥缺失或错误：404（与未知路径不可区分），按来源限速。
func rejectFeed(w http.ResponseWriter, r *http.Request) {
	limitKey := feedLimitKey(r)
	if retry := loginLimiter.blocked(limitKey, time.Now()); retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	loginLimiter.fail(limitKey, time.Now())
	http.NotFound(w, r)
}

func feedLimitKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return host + "|feed"
}

// assignableNode：能把账户分给它的节点——已安装、用域名访问、已配置 C4（中台不推送，没配 C4 的节点收不到账户）。
func assignableNode(ep EndpointInfo) bool {
	return ep.Installed && feedNodeHost(ep.Host) != "" && ep.FeedKeyHash != ""
}
