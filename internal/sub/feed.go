// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"crypto/ed25519"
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
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// C4 账户状态 / 吊销列表（api/sub-revocation.yaml，ADR-0022）：edge 只读拉取，中台不推送。
//
// rev 的产生：中台对每个账户计算“下发内容指纹”（状态、到期、token 哈希、周期、限额、已用量分档），
// 指纹变化时从全局序列取下一个 rev。指纹在账户写入后经通知立即重算（feedNotifyStore 包住 UserStore 的
// 全部写方法），另每 60 秒全量对账一次兜底，漏掉的写路径最迟 60 秒后也会下发。
// 响应内容在请求时按最新数据渲染，因此 edge 拿到的总是不旧于该 rev 的内容。

const (
	feedSignPrefix       = "aero-feed1."
	feedPageDefault      = 500
	feedPageMax          = 1000
	feedWaitMax          = 25 * time.Second
	feedTokensMax        = 64
	feedFullScanInterval = 60 * time.Second
	feedTombstoneKeep    = 30 * 24 * time.Hour // 删除标记保留期；更早的被压缩，落后的 edge 改拿全量快照
	feedUsedBucketMin    = 64 << 20            // 已用量分档下限（64 MiB）
	feedScanPageSize     = 500
)

const feedSchema = `
CREATE TABLE IF NOT EXISTS feed_state (
	user_id    INTEGER PRIMARY KEY,
	uid        TEXT NOT NULL,
	hash       TEXT NOT NULL,
	rev        INTEGER NOT NULL,
	deleted    INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS feed_state_rev ON feed_state (rev);
CREATE TABLE IF NOT EXISTS feed_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL);`

// FeedService 维护 rev 并提供 GET /v1/edge/feed。
type FeedService struct {
	db     *sql.DB // 与 UsageCollector 共用 usage.db（单连接）
	users  UserStore
	usage  *UsageCollector
	issuer *TokenIssuer
	eps    *EndpointStore
	now    func() time.Time
	assign *NodeAssigner // 节点分配（ADR-0034）；nil 时只按账户现有分配渲染

	kick     chan struct{}
	stop     chan struct{} // 关闭后唤醒挂起的长轮询（服务退出排空时用）
	stopOnce sync.Once

	mu         sync.Mutex
	dirty      map[uint64]struct{}
	changed    chan struct{}        // rev 前进时关闭并换新（广播给挂起的长轮询）
	waiting    int                  // 挂起的长轮询请求数
	lastIssued int64                // 已签发的最大 issued_at_ms（保证单调）
	issuedHW   int64                // 已持久化的 issued_at 高水位（重启后从它继续，时钟回拨也不回退）
	pulled     map[uint64]time.Time // vps_id → 最近一次通过鉴权的拉取（只在内存）
}

// feedIssuedReserve 是 issued_at 高水位每次预留的长度：每 10 分钟最多写一次库。
const feedIssuedReserve = int64(10 * 60 * 1000)

// NewFeedService 在 usage.db 上建表。issuer 为 nil 时接口返回 404（无法签名）。
func NewFeedService(usage *UsageCollector, users UserStore, issuer *TokenIssuer, eps *EndpointStore) (*FeedService, error) {
	if _, err := usage.db.Exec(feedSchema); err != nil {
		return nil, fmt.Errorf("migrate feed tables: %w", err)
	}
	f := &FeedService{db: usage.db, users: users, usage: usage, issuer: issuer, eps: eps, now: time.Now,
		kick: make(chan struct{}, 1), stop: make(chan struct{}), dirty: make(map[uint64]struct{}), changed: make(chan struct{}), pulled: make(map[uint64]time.Time)}
	hw, err := f.meta("issued_hw")
	if err != nil {
		return nil, fmt.Errorf("load feed issued_at: %w", err)
	}
	f.lastIssued, f.issuedHW = hw, hw // 重启/时钟回拨后不低于上次进程签发过的值（节点拒收更早的响应）
	return f, nil
}

// SetAssigner 让对账先经分配器：开通路径的写入与 60 秒全量对账都走这里，补上还没有节点的账户。须在 Run 之前调用。
func (f *FeedService) SetAssigner(a *NodeAssigner) {
	f.assign = a
	a.pulledAt = f.pulledAt
}

func (f *FeedService) pulledAt(vpsID uint64) time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pulled[vpsID]
}

// Stop 唤醒所有挂起的长轮询并让它们立即返回当前状态：服务退出排空时调用，
// 否则 http.Server.Shutdown 要等满最长 25 秒的长轮询。可重复调用。
func (f *FeedService) Stop() {
	if f == nil || f.stop == nil {
		return
	}
	f.stopOnce.Do(func() { close(f.stop) })
}

// Notify 标记账户待重算（非阻塞，可在任意写路径调用）。
func (f *FeedService) Notify(userID uint64) {
	if f == nil || userID == 0 {
		return
	}
	f.mu.Lock()
	f.dirty[userID] = struct{}{}
	f.mu.Unlock()
	select {
	case f.kick <- struct{}{}:
	default:
	}
}

// Run 处理通知并每 60 秒全量对账，直到 ctx 结束。协程数恒为 1。
func (f *FeedService) Run(ctx context.Context) {
	t := time.NewTicker(feedFullScanInterval)
	defer t.Stop()
	if err := f.FullScan(); err != nil {
		log.Printf("[FEED] full scan: %v", err)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-f.kick:
			if err := f.ProcessDirty(); err != nil {
				log.Printf("[FEED] reconcile: %v", err)
			}
		case <-t.C:
			if err := f.FullScan(); err != nil {
				log.Printf("[FEED] full scan: %v", err)
			}
			if err := f.compact(); err != nil {
				log.Printf("[FEED] compact: %v", err)
			}
		}
	}
}

// ProcessDirty 重算被通知的账户；失败的放回待重算集合。
func (f *FeedService) ProcessDirty() error {
	f.mu.Lock()
	ids := make([]uint64, 0, len(f.dirty))
	for id := range f.dirty {
		ids = append(ids, id)
	}
	clear(f.dirty)
	f.mu.Unlock()
	var errs []error
	for _, id := range ids {
		// 没有可分配的节点不重排队（会空转）：全量对账会再试并告警
		if err := f.reconcile(id); err != nil && !errors.Is(err, errNoAssignableNode) {
			errs = append(errs, fmt.Errorf("user %d: %w", id, err))
			f.mu.Lock()
			f.dirty[id] = struct{}{}
			f.mu.Unlock()
		}
	}
	return errors.Join(errs...)
}

// FullScan 分页遍历全部用户（不受 1000 条截断），并为已不存在的用户写删除标记。
func (f *FeedService) FullScan() error {
	seen := make(map[uint64]bool)
	var errs []error
	unassigned := 0
	defer func() {
		if unassigned > 0 {
			log.Printf("[ASSIGN] ALERT %d paid accounts have no assignable node (node offline, or installed without feed_url/feed_key)", unassigned)
		}
	}()
	for page := 1; ; page++ {
		users, _, err := f.users.ListUsers(page, feedScanPageSize)
		if err != nil {
			return err
		}
		for i := range users {
			seen[users[i].ID] = true
			err := f.reconcileUser(&users[i])
			if errors.Is(err, errNoAssignableNode) {
				unassigned++
			} else if err != nil {
				errs = append(errs, fmt.Errorf("user %d: %w", users[i].ID, err))
			}
		}
		if len(users) < feedScanPageSize { // 不依赖 total（计数失败时为 0）；未列出的账户下面逐个核实，不会误删
			break
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...) // 有用户读失败时不写删除标记，避免把读错当成删除
	}
	ids, err := f.liveIDs()
	if err != nil {
		return err
	}
	for _, id := range ids {
		if !seen[id] {
			if err := f.reconcile(id); err != nil && !errors.Is(err, errNoAssignableNode) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func (f *FeedService) liveIDs() ([]uint64, error) {
	rows, err := f.db.Query(`SELECT user_id FROM feed_state WHERE deleted = 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uint64
	for rows.Next() {
		var id uint64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// reconcile 重读用户并更新指纹；用户不存在时写删除标记，读库出错时不动（不能把读错当删除）。
func (f *FeedService) reconcile(id uint64) error {
	u, err := f.users.GetUser(id)
	if errors.Is(err, ErrUserNotFound) {
		return f.tombstone(id)
	}
	if err != nil {
		return err
	}
	return f.reconcileUser(u)
}

// feedFingerprint 是决定是否前进 rev 的内容（不含随时间变化的“是否已到期”：edge 按 expire_at 自己执行）。
type feedFingerprint struct {
	Status   bool     `json:"s"`
	Staff    bool     `json:"st"`
	Expire   int64    `json:"e"`
	Tokens   []string `json:"t"`
	Start    int64    `json:"ps"`
	Limit    int64    `json:"l"`
	Exceeded bool     `json:"x"`
	Bucket   int64    `json:"b"`
	Seed     string   `json:"sd,omitempty"` // 只有种子没有 token 的账户：种子摘要（种子变则各节点派生 token 变）
	// 节点分配与设备数决定各节点拿到的内容：只改分配也要前进 rev
	Mode       string   `json:"am,omitempty"`
	Node       uint64   `json:"an,omitempty"`
	Nodes      []string `json:"al,omitempty"`
	MaxDevices int      `json:"md"`
	AllOff     bool     `json:"off,omitempty"` // 链接全部关闭：token 不变、状态变
}

// accountMaxDevices 是账户在节点上的并发设备数上限（与签名 token 载荷一致）。
func accountMaxDevices(u *User) int {
	if u.IsStaff {
		return staffMaxDevices
	}
	return defaultMaxDevices
}

// usedBucket 把已用量分档：变化跨过 max(限额 1%, 64 MiB) 才前进 rev（多节点时下发新的 used_elsewhere）。
func usedBucket(p TrafficPeriod) int64 {
	if p.LimitBytes <= 0 {
		return 0
	}
	return p.UsedBytes / max(p.LimitBytes/100, feedUsedBucketMin)
}

func (f *FeedService) fingerprint(u *User) (string, error) {
	p, err := f.usage.TrafficPeriod(u)
	if err != nil {
		return "", err
	}
	tokens, allOff, err := f.tokenHashes(u, "")
	if err != nil {
		return "", err
	}
	var seed string
	if u.SubToken == "" && u.SubTicketSeed != "" {
		seed = sha256Hex(u.SubTicketSeed)
	}
	b, err := json.Marshal(feedFingerprint{Status: u.Status, Staff: u.IsStaff, Expire: accountExpireUnix(u), Tokens: tokens,
		Start: p.PeriodStart.Unix(), Limit: p.LimitBytes, Exceeded: p.Exceeded(), Bucket: usedBucket(p), Seed: seed,
		Mode: u.AssignMode, Node: u.NodeID, Nodes: u.AssignedNodes, MaxDevices: accountMaxDevices(u), AllOff: allOff})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// tokenHashes 返回要下发的 token 哈希。账户有效时只含启用中的链接（被单独关闭的订阅连账户 token 一起去掉）；
// 账户停用、到期，或链接全部关闭时保留全部：节点才能按“已知 token”回应，而不是当未知 token 计入封禁。
// allOff = 账户有效但链接全部关闭，下发状态须为 disabled。
func (f *FeedService) tokenHashes(u *User, nodeHost string) (hashes []string, allOff bool, err error) {
	subs, err := f.users.ListSubscriptions(u.ID)
	if err != nil {
		return nil, false, err
	}
	sort.SliceStable(subs, func(i, j int) bool { return subs[i].CreatedAt.After(subs[j].CreatedAt) })
	if !u.Status || (!u.IsStaff && !u.ExpireAt.After(f.now())) {
		return collectTokenHashes(u, subs, nodeHost, true), false, nil
	}
	if live := collectTokenHashes(u, subs, nodeHost, false); len(live) > 0 {
		return live, false, nil
	}
	all := collectTokenHashes(u, subs, nodeHost, true)
	return all, len(all) > 0, nil
}

// collectTokenHashes 收集账户 token 与订阅 token 的 SHA-256，排序去重，至多 64 个（超出时保留最新创建的订阅并告警）。
// includeOff 为假时跳过关闭的订阅（与账户 token 同值时连账户 token 一起跳过）。
// nodeHost 非空时，只有种子没有 token 的账户再加上该节点的派生 token。
func collectTokenHashes(u *User, subs []*Subscription, nodeHost string, includeOff bool) []string {
	set := make(map[string]bool)
	add := func(tok string) {
		if tok != "" && len(set) < feedTokensMax {
			set[sha256Hex(tok)] = true
		}
	}
	switchedOff := !includeOff && slices.ContainsFunc(subs, func(s *Subscription) bool {
		return s.SubToken == u.SubToken && s.SwitchStatus == "off"
	})
	if !switchedOff {
		add(u.SubToken)
	}
	if u.SubToken == "" && u.SubTicketSeed != "" && nodeHost != "" {
		add(DeriveNodeToken(u.SubTicketSeed, nodeHost))
	}
	for _, s := range subs {
		if includeOff || (s.Status && s.SwitchStatus != "off") {
			if len(set) >= feedTokensMax {
				log.Printf("[FEED] ALERT user %d has more than %d tokens; oldest omitted", u.ID, feedTokensMax)
				break
			}
			add(s.SubToken)
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// reconcileUser 补节点分配后更新指纹。没有可分配节点时照常更新（账户状态不能因此滞后），并返回 errNoAssignableNode。
func (f *FeedService) reconcileUser(u *User) error {
	u, assignErr := f.assign.Ensure(u)
	if assignErr != nil && !errors.Is(assignErr, errNoAssignableNode) {
		return assignErr
	}
	h, err := f.fingerprint(u)
	if err != nil {
		return err
	}
	if err := f.writeState(u.ID, tokenUID(u), h, false); err != nil {
		return err
	}
	return assignErr
}

func (f *FeedService) tombstone(id uint64) error {
	var uid string
	var deleted bool
	err := f.db.QueryRow(`SELECT uid, deleted FROM feed_state WHERE user_id = ?`, id).Scan(&uid, &deleted)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && deleted) {
		return nil // 从未下发或已标记
	}
	if err != nil {
		return err
	}
	if err := f.writeState(id, uid, "", true); err != nil {
		return err
	}
	return f.usage.DeletePeriod(id)
}

// writeState 在指纹或删除状态变化时取下一个全局 rev（与状态同一事务），并唤醒挂起的长轮询。
func (f *FeedService) writeState(id uint64, uid, hash string, deleted bool) error {
	tx, err := f.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var oldHash string
	var oldDeleted bool
	err = tx.QueryRow(`SELECT hash, deleted FROM feed_state WHERE user_id = ?`, id).Scan(&oldHash, &oldDeleted)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	case oldHash == hash && oldDeleted == deleted:
		return nil
	}
	if _, err := tx.Exec(`INSERT INTO feed_meta (k, v) VALUES ('seq', 1) ON CONFLICT (k) DO UPDATE SET v = v + 1`); err != nil {
		return err
	}
	var rev int64
	if err := tx.QueryRow(`SELECT v FROM feed_meta WHERE k = 'seq'`).Scan(&rev); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO feed_state (user_id, uid, hash, rev, deleted, updated_at) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (user_id) DO UPDATE SET uid = excluded.uid, hash = excluded.hash, rev = excluded.rev, deleted = excluded.deleted, updated_at = excluded.updated_at`,
		id, uid, hash, rev, deleted, f.now().Unix()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	f.mu.Lock()
	close(f.changed)
	f.changed = make(chan struct{})
	f.mu.Unlock()
	return nil
}

// compact 清除超过保留期的删除标记，并记下压缩点（since 早于它的 edge 改拿全量快照）。
func (f *FeedService) compact() error {
	tx, err := f.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	cut := f.now().Add(-feedTombstoneKeep).Unix()
	var maxRev sql.NullInt64
	if err := tx.QueryRow(`SELECT MAX(rev) FROM feed_state WHERE deleted = 1 AND updated_at < ?`, cut).Scan(&maxRev); err != nil {
		return err
	}
	if !maxRev.Valid {
		return nil
	}
	if _, err := tx.Exec(`DELETE FROM feed_state WHERE deleted = 1 AND updated_at < ?`, cut); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO feed_meta (k, v) VALUES ('compact', ?) ON CONFLICT (k) DO UPDATE SET v = MAX(v, excluded.v)`, maxRev.Int64); err != nil {
		return err
	}
	return tx.Commit()
}

func (f *FeedService) meta(k string) (int64, error) {
	var v int64
	err := f.db.QueryRow(`SELECT v FROM feed_meta WHERE k = ?`, k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return v, err
}

// ---- 响应 ----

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

type feedRow struct {
	userID  uint64
	uid     string
	rev     int64
	deleted bool
}

// page 读取一页：full 时只取存活条目。返回条目与是否还有更多。
func (f *FeedService) page(since int64, limit int, full bool) ([]feedRow, bool, error) {
	q := `SELECT user_id, uid, rev, deleted FROM feed_state WHERE rev > ? ORDER BY rev LIMIT ?`
	if full {
		q = `SELECT user_id, uid, rev, deleted FROM feed_state WHERE rev > ? AND deleted = 0 ORDER BY rev LIMIT ?`
	}
	rows, err := f.db.Query(q, since, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []feedRow
	for rows.Next() {
		var r feedRow
		if err := rows.Scan(&r.userID, &r.uid, &r.rev, &r.deleted); err != nil {
			return nil, false, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// render 按请求节点渲染一个条目；用户在下发之后被删除时渲染为 disabled。
func (f *FeedService) render(r feedRow, node feedNode, now time.Time) (feedEntry, error) {
	disabled := feedEntry{UID: r.uid, Rev: r.rev, State: accountDisabled, ExpireAt: 1,
		Quota: feedQuota{LimitBytes: 0}, TokenSHA256: []string{}}
	if r.deleted {
		return disabled, nil
	}
	u, err := f.users.GetUser(r.userID)
	if errors.Is(err, ErrUserNotFound) {
		return disabled, nil
	}
	if err != nil {
		return feedEntry{}, err
	}
	p, err := f.usage.TrafficPeriod(u)
	if err != nil {
		return feedEntry{}, err
	}
	var elsewhere int64
	if p.LimitBytes >= 0 {
		if elsewhere, err = f.usage.UsedElsewhere(u, p, node.usageID); err != nil {
			return feedEntry{}, err
		}
	}
	tokens, allOff, err := f.tokenHashes(u, node.host)
	if err != nil {
		return feedEntry{}, err
	}
	state := accountState(u, p, now)
	if allOff || !nodeAllowed(u, node.ep) { // 链接全关或没分到这个节点：disabled 但保留 token 哈希（C4：节点按已知 token 拒绝，不计封禁）
		state = accountDisabled
	}
	return feedEntry{UID: tokenUID(u), Rev: r.rev, State: state, ExpireAt: accountExpireUnix(u),
		Quota:       feedQuota{WindowStart: p.PeriodStart.Unix(), LimitBytes: p.LimitBytes, UsedElsewhereBytes: elsewhere},
		TokenSHA256: tokens, MaxDevices: accountMaxDevices(u)}, nil
}

// build 生成一页载荷（未签名）。snapshot 表示全量快照的后续页：不按压缩点判全量
// （否则存活条目 rev 低于压缩点时续拉页又从 0 开始，快照永远完成不了）。
func (f *FeedService) build(since int64, limit int, snapshot bool, node feedNode) (*feedPayload, error) {
	maxRev, err := f.meta("seq")
	if err != nil {
		return nil, err
	}
	compactRev, err := f.meta("compact")
	if err != nil {
		return nil, err
	}
	full := since == 0 || since > maxRev || (!snapshot && since < compactRev)
	from := since
	if full {
		from = 0
	}
	rows, more, err := f.page(from, limit, full)
	if err != nil {
		return nil, err
	}
	now := f.now()
	p := &feedPayload{V: 1, NodeID: node.id, Since: since, Next: from, HasMore: more, Full: full,
		Entries: make([]feedEntry, 0, len(rows)), JTIRevoked: []feedJTI{}}
	for _, r := range rows {
		e, err := f.render(r, node, now)
		if err != nil {
			return nil, err
		}
		p.Entries = append(p.Entries, e)
		p.Next = r.rev
	}
	if full && len(rows) == 0 {
		p.Next = maxRev // 空库：游标直接到当前位置
	}
	return p, nil
}

// sign 签名并编码信封；issued_at_ms 在本进程内单调。
func (f *FeedService) sign(p *feedPayload) ([]byte, error) {
	f.mu.Lock()
	ms := max(f.now().UnixMilli(), f.lastIssued)
	if ms > f.issuedHW { // 先持久化高水位再签发：进程崩溃重启后也不会签出更小的 issued_at
		hw := ms + feedIssuedReserve
		if _, err := f.db.Exec(`INSERT INTO feed_meta (k, v) VALUES ('issued_hw', ?) ON CONFLICT (k) DO UPDATE SET v = MAX(v, excluded.v)`, hw); err != nil {
			f.mu.Unlock()
			return nil, fmt.Errorf("persist feed issued_at: %w", err)
		}
		f.issuedHW = hw
	}
	f.lastIssued = ms
	f.mu.Unlock()
	p.IssuedAtMs = ms
	return encodeFeed(f.issuer, p)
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

// feedNode 是请求节点：C4 node_id、C6 计量 node_id、订阅下发用的主机名（派生 token 用）、登记信息（判分配用）。
type feedNode struct {
	id, usageID, host string
	ep                EndpointInfo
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

// authenticate 按 feed_key 的哈希找节点（常量时间比较）。
func (f *FeedService) authenticate(r *http.Request) (EndpointInfo, bool) {
	key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(key) < 32 || f.eps == nil {
		return EndpointInfo{}, false
	}
	h := sha256Hex(key)
	var found EndpointInfo
	hit := false
	for _, ep := range f.eps.List() {
		if len(ep.FeedKeyHash) == len(h) && subtle.ConstantTimeCompare([]byte(ep.FeedKeyHash), []byte(h)) == 1 {
			found, hit = ep, true
		}
	}
	return found, hit
}

func (f *FeedService) waiterCap() int {
	n := 0
	if f.eps != nil {
		for _, ep := range f.eps.List() {
			if ep.FeedKeyHash != "" {
				n++
			}
		}
	}
	return max(4, 2*n)
}

// nodeUsageID 返回该节点在 C6 中的 node_id（中台拉取过计量才有）。
func (f *FeedService) nodeUsageID(vpsID uint64) (string, error) {
	var id string
	err := f.db.QueryRow(`SELECT node_id FROM node_cursor WHERE vps_id = ?`, vpsID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// ServeHTTP 实现 GET /v1/edge/feed。
func (f *FeedService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || f.issuer == nil {
		http.NotFound(w, r)
		return
	}
	ep, ok := f.authenticate(r)
	if !ok {
		rejectFeed(w, r)
		return
	}
	q := r.URL.Query()
	since, _ := strconv.ParseInt(q.Get("since"), 10, 64)
	since = max(since, 0)
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit <= 0 {
		limit = feedPageDefault
	}
	limit = min(limit, feedPageMax)
	waitSec, _ := strconv.Atoi(q.Get("wait"))
	wait := min(time.Duration(max(waitSec, 0))*time.Second, feedWaitMax)

	usageID, err := f.nodeUsageID(ep.VPSID)
	if err != nil {
		f.fail(w, err)
		return
	}
	nodeID := feedNodeID(ep.FeedKeyHash)
	f.mu.Lock()
	f.pulled[ep.VPSID] = f.now()
	changed := f.changed // 先取通知通道再读库：读库之后的变化一定会唤醒
	f.mu.Unlock()
	snapshot := q.Get("snapshot") == "1"
	node := feedNode{id: nodeID, usageID: usageID, host: feedNodeHost(ep.Host), ep: ep}
	p, err := f.build(since, limit, snapshot, node)
	if err != nil {
		f.fail(w, err)
		return
	}
	if len(p.Entries) == 0 && !p.Full && wait > 0 && !snapshot {
		f.mu.Lock()
		if f.waiting >= f.waiterCap() {
			f.mu.Unlock()
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		f.waiting++
		f.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-changed:
		case <-timer.C:
		case <-f.stop:
		case <-r.Context().Done():
		}
		timer.Stop()
		f.mu.Lock()
		f.waiting--
		f.mu.Unlock()
		if r.Context().Err() != nil {
			return
		}
		if p, err = f.build(since, limit, snapshot, node); err != nil {
			f.fail(w, err)
			return
		}
	}
	body, err := f.sign(p)
	if err != nil {
		f.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}

func (f *FeedService) fail(w http.ResponseWriter, err error) {
	log.Printf("[FEED] %v", err)
	w.WriteHeader(http.StatusInternalServerError)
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

// SetFeedKeyHash 登记节点 feed_key 的 SHA-256（中台只存哈希：安装时生成并写入节点，之后只需校验）。
func (s *EndpointStore) SetFeedKeyHash(vpsID uint64, hash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.items[vpsID]
	if !ok || ep.FeedKeyHash == hash {
		return nil
	}
	ep.FeedKeyHash = hash
	s.items[vpsID] = ep
	return s.persistLocked()
}
