// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// C4 账户状态表（api/sub-revocation.yaml，ADR-0022）。
// 由 FeedPuller 写入（只接受验签通过、rev 更新的条目），由鉴权与执行器读取。中台不可达时沿用最后一次
// 校验通过的表（持久化于数据目录，0600 原子写，重启后先加载）。
//
// 拒绝的分类（均为本中台签发的已知 token，不计入失败封禁）：
//   - 到期（state=expired 或本地时间 ≥ expire_at）→ ErrTokenExpired
//   - 流量用尽（state=quota_exceeded 或单节点硬限）→ ErrQuotaExceeded
//   - 停用（state=disabled）或 jti 被吊销 → ErrTokenRevoked

var (
	// ErrTokenRevoked 对应 EDGE_AUTH_TOKEN_REVOKED（账户停用或 jti 吊销）。
	ErrTokenRevoked = errors.New("EDGE_AUTH_TOKEN_REVOKED")
	// ErrQuotaExceeded 对应 EDGE_QUOTA_EXCEEDED（本周期流量用尽）。
	ErrQuotaExceeded = errors.New("EDGE_QUOTA_EXCEEDED")
)

const (
	acctActive        = "active"
	acctExpired       = "expired"
	acctQuotaExceeded = "quota_exceeded"
	acctDisabled      = "disabled"

	acctTokensMax = 64 // 契约 AccountEntry.token_sha256 maxItems
)

// accountEntry 是一条账户状态（字段名与契约 AccountEntry 一致）。
type accountEntry struct {
	UID      string `json:"uid"`
	Rev      int64  `json:"rev"`
	State    string `json:"state"`
	ExpireAt int64  `json:"expire_at"`
	Quota    struct {
		WindowStart        int64 `json:"window_start"`
		LimitBytes         int64 `json:"limit_bytes"`
		UsedElsewhereBytes int64 `json:"used_elsewhere_bytes"`
	} `json:"quota"`
	TokenSHA256 []string `json:"token_sha256"`
	// MaxDevices 是设备数上限：C4 条目可选字段 max_devices（1.1.0），本地用户取用户行；0 = 节点缺省 defaultLocalMaxDevices
	MaxDevices int `json:"max_devices,omitempty"`
	// Slug、Token、Hosts：本节点代中台回订阅所需（C4 可选字段）；Hosts 是该账户的节点域名，主节点在前。
	Slug  string   `json:"slug,omitempty"`
	Token string   `json:"token,omitempty"`
	Hosts []string `json:"hosts,omitempty"`
	// PaidUntil 是给用户看的已付到期日（0 = 同 ExpireAt）；放行与否只看 ExpireAt。
	PaidUntil int64 `json:"paid_until,omitempty"`

	iss     string   // 计量签发方：C4 条目为 sub，本地用户为 edge（不持久化）
	classes []string // 仅本地用户：授权的场景类别（与签名 token 的 classes 同一语义）；空 = 不限制（与旧版本一致）
	tier    string   // 仅本地用户：档位（与签名 token 的 tier 同一语义：admin 不受带宽公平分配约束）
}

func (e *accountEntry) valid() bool {
	// edge_ 前缀保留给本节点的本地用户（C3 §2、C4）：中台条目带这个前缀会与本地 uid 撞号（计量串号、踢错人），一律忽略
	if strings.HasPrefix(e.UID, localUIDPrefix) {
		return false
	}
	if !uidPattern.MatchString(e.UID) || e.Rev <= 0 || len(e.TokenSHA256) > acctTokensMax || e.Quota.LimitBytes < -1 || e.Quota.UsedElsewhereBytes < 0 || e.MaxDevices < 0 {
		return false
	}
	switch e.State {
	case acctActive, acctExpired, acctQuotaExceeded, acctDisabled:
	default:
		return false
	}
	for _, h := range e.TokenSHA256 {
		if len(h) != 64 {
			return false
		}
		if _, err := hex.DecodeString(h); err != nil {
			return false
		}
	}
	return true
}

// accountFileVersion 在账户条目增加字段时递增。
const accountFileVersion = 2

// accountFile 是持久化格式。
type accountFile struct {
	V          int              `json:"v"` // 条目字段版本；旧版本写的文件没有，加载时全量重拉
	Rev        int64            `json:"rev"`
	IssuedAtMs int64            `json:"issued_at_ms"`
	LastOK     int64            `json:"last_ok"`
	Entries    []*accountEntry  `json:"entries"`
	JTI        map[string]int64 `json:"jti_revoked"`
}

// AccountTable 是内存表 + 持久化文件。
type AccountTable struct {
	path string
	now  func() time.Time

	mu         sync.RWMutex
	entries    map[string]*accountEntry // uid →
	byToken    map[string]string        // sha256(token) hex → uid
	jti        map[string]int64         // jti → exp
	local      map[string]*accountEntry // 本地用户（iss=edge，不持久化，每个 tick 由订阅库重建）
	localTok   map[string]string        // sha256(token) hex → 本地 uid
	overQuota  map[string]bool          // uid → 单节点硬限已触发（执行器每个 tick 重算）
	rev        int64
	issuedAtMs int64
	lastOK     int64
	staging    *accountFile // 全量快照分页拉取中（只在内存）
	persisted  time.Time    // 最后一次落盘时刻（内容无变化时按 accountPersistEvery 降频）
}

// accountPersistEvery：长轮询空返回（只推进签发时间与 lastOK）时的最长落盘间隔。
// 重启后防回滚水位与 lastOK 最多回退这么久；条目或 jti 有变化时总是立即落盘。
const accountPersistEvery = 5 * time.Minute

// NewAccountTable 打开（或新建）path 处的状态表；文件损坏时返回错误，不静默当空表。
func NewAccountTable(path string) (*AccountTable, error) {
	t := &AccountTable{path: path, now: time.Now}
	t.reset(nil)
	if path == "" { // 只在内存：未开启 C4 时只承载本地用户
		return t, nil
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return t, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read account state: %w", err)
	}
	var f accountFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("parse account state %s: %w", path, err)
	}
	t.reset(&f)
	return t, nil
}

// reset 用 f 重建内存索引（调用方持锁或在构造期）。
func (t *AccountTable) reset(f *accountFile) {
	t.entries, t.byToken, t.jti = map[string]*accountEntry{}, map[string]string{}, map[string]int64{}
	if t.overQuota == nil {
		t.overQuota = map[string]bool{}
	}
	if t.local == nil {
		t.local, t.localTok = map[string]*accountEntry{}, map[string]string{}
	}
	if f == nil {
		return
	}
	t.rev, t.issuedAtMs, t.lastOK = f.Rev, f.IssuedAtMs, f.LastOK
	if f.V < accountFileVersion {
		t.rev = 0 // 旧版本落盘时丢掉了新字段；旧条目照常生效，下次拉取补全
	}
	for _, e := range f.Entries {
		if e != nil && e.valid() {
			t.putLocked(e)
		}
	}
	for k, v := range f.JTI {
		t.jti[k] = v
	}
}

func (t *AccountTable) putLocked(e *accountEntry) {
	if old, ok := t.entries[e.UID]; ok {
		// 新周期（续费/重置）或限额放宽：立即撤销硬限标记，不等下一个 tick（仍超额时下一个 tick 重新标记）
		if old.Quota.WindowStart != e.Quota.WindowStart || e.Quota.LimitBytes < 0 || e.Quota.LimitBytes > old.Quota.LimitBytes {
			delete(t.overQuota, e.UID)
		}
		for _, h := range old.TokenSHA256 {
			if t.byToken[h] == e.UID {
				delete(t.byToken, h)
			}
		}
	}
	t.entries[e.UID] = e
	for _, h := range e.TokenSHA256 {
		t.byToken[h] = e.UID
	}
}

func (t *AccountTable) snapshotLocked() *accountFile {
	f := &accountFile{V: accountFileVersion, Rev: t.rev, IssuedAtMs: t.issuedAtMs, LastOK: t.lastOK, JTI: t.jti,
		Entries: make([]*accountEntry, 0, len(t.entries))}
	for _, e := range t.entries {
		f.Entries = append(f.Entries, e)
	}
	return f
}

// feedPage 是验签后的一页载荷中 AccountTable 关心的部分。
type feedPage struct {
	IssuedAtMs int64
	Next       int64
	HasMore    bool
	Full       bool
	Entries    []*accountEntry
	JTIRevoked []struct {
		JTI string `json:"jti"`
		Exp int64  `json:"exp"`
	}
}

// errFeedRollback：响应的签发时间早于已接受的最大值（重放或回滚），整页丢弃。
var errFeedRollback = errors.New("feed response older than accepted state")

// Apply 应用一页（已验签、node_id 已核对）。增量页按 rev 覆盖（丢弃 rev ≤ 已存值的条目）；
// 全量快照先暂存，最后一页到达时整体替换。持久化失败时内存回滚，返回错误。
func (t *AccountTable) Apply(p *feedPage) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if p.IssuedAtMs < t.issuedAtMs {
		return errFeedRollback
	}
	prev := t.snapshotLocked()
	prevStaging := t.staging
	changed := false
	if p.Full { // full=true 总是从 rev 0 开始的新快照的第一页：重新暂存
		t.staging = &accountFile{V: accountFileVersion, JTI: map[string]int64{}}
	}
	if t.staging != nil {
		t.mergeStaging(p)
		if !p.HasMore {
			st := t.staging
			st.IssuedAtMs, st.LastOK = p.IssuedAtMs, t.now().Unix()
			t.staging = nil
			t.reset(st)
			changed = true
		} else {
			t.issuedAtMs = p.IssuedAtMs // 暂存中：只推进防回滚水位，不动生效表
			return nil
		}
	} else {
		for _, e := range p.Entries {
			if e != nil && strings.HasPrefix(e.UID, localUIDPrefix) {
				log.Printf("[FEED] [WARN] ignoring C4 entry with reserved uid prefix %q (reserved for local users)", localUIDPrefix)
				continue
			}
			if e == nil || !e.valid() {
				continue
			}
			if old, ok := t.entries[e.UID]; ok && old.Rev >= e.Rev {
				continue
			}
			t.putLocked(e)
			changed = true
		}
		for _, j := range p.JTIRevoked {
			if j.JTI != "" {
				if old, ok := t.jti[j.JTI]; !ok || old != j.Exp {
					changed = true
				}
				t.jti[j.JTI] = j.Exp
			}
		}
		changed = changed || p.Next > t.rev
		t.rev = max(t.rev, p.Next)
		t.issuedAtMs, t.lastOK = p.IssuedAtMs, t.now().Unix()
	}
	if t.pruneJTILocked() {
		changed = true
	}
	if !changed && t.now().Sub(t.persisted) < accountPersistEvery {
		return nil
	}
	if err := t.persistLocked(); err != nil {
		t.reset(prev)
		t.staging = prevStaging
		return err
	}
	t.persisted = t.now()
	return nil
}

// mergeStaging 把一页并入暂存表（删除标记 = 从暂存表移除）。
func (t *AccountTable) mergeStaging(p *feedPage) {
	byUID := make(map[string]int, len(t.staging.Entries))
	for i, e := range t.staging.Entries {
		byUID[e.UID] = i
	}
	for _, e := range p.Entries {
		if e == nil || !e.valid() {
			continue
		}
		if i, ok := byUID[e.UID]; ok {
			if t.staging.Entries[i].Rev < e.Rev {
				t.staging.Entries[i] = e
			}
			continue
		}
		byUID[e.UID] = len(t.staging.Entries)
		t.staging.Entries = append(t.staging.Entries, e)
	}
	for _, j := range p.JTIRevoked {
		if j.JTI != "" {
			t.staging.JTI[j.JTI] = j.Exp
		}
	}
	t.staging.Rev = max(t.staging.Rev, p.Next)
}

// pruneJTILocked 删除已过期的 jti 吊销记录，返回是否删除了任何记录。
func (t *AccountTable) pruneJTILocked() bool {
	now := t.now().Unix()
	pruned := false
	for k, exp := range t.jti {
		if exp > 0 && exp < now {
			delete(t.jti, k)
			pruned = true
		}
	}
	return pruned
}

func (t *AccountTable) persistLocked() error {
	if t.path == "" {
		return nil
	}
	b, err := json.Marshal(t.snapshotLocked())
	if err != nil {
		return err
	}
	return writeFileAtomic(t.path, b, 0o600)
}

// Rev 返回下次拉取用的游标（暂存全量快照时返回暂存游标）。
func (t *AccountTable) Rev() int64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.staging != nil {
		return t.staging.Rev
	}
	return t.rev
}

// IssuedAtMs 返回已接受的最大签发时间。
func (t *AccountTable) IssuedAtMs() int64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.issuedAtMs
}

// Staging 返回是否正在暂存全量快照（后续页须带 snapshot=1）。
func (t *AccountTable) Staging() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.staging != nil
}

// LastOK 返回最后一次应用成功的 Unix 秒。
func (t *AccountTable) LastOK() int64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.lastOK
}

// UIDForToken 返回不透明 token 所属账户（按 SHA-256 查表）。
func (t *AccountTable) UIDForToken(token string) (string, bool) {
	if t == nil || token == "" {
		return "", false
	}
	sum := sha256.Sum256([]byte(token))
	h := hex.EncodeToString(sum[:])
	t.mu.RLock()
	defer t.mu.RUnlock()
	uid, ok := t.byToken[h]
	return uid, ok
}

// FeedDeviceLimit 返回中台（C4）不透明 token 所属账户与其设备数上限（0 = 条目没给，用节点缺省）。
func (t *AccountTable) FeedDeviceLimit(token string) (uid string, maxDevices int, ok bool) {
	if t == nil || token == "" {
		return "", 0, false
	}
	sum := sha256.Sum256([]byte(token))
	t.mu.RLock()
	defer t.mu.RUnlock()
	uid, ok = t.byToken[hex.EncodeToString(sum[:])]
	if !ok {
		return "", 0, false
	}
	if e := t.entries[uid]; e != nil {
		maxDevices = e.MaxDevices
	}
	return uid, maxDevices, true
}

// localProfile 是本地用户在数据面执行时用到的参数（本地用户的 token 不是签名 token，没有载荷，参数来自用户行；语义与签名 token 载荷一致）。
type localProfile struct {
	uid        string
	maxDevices int      // 0 = 节点缺省，由调用方换算
	classes    []string // 空 = 不限制
	tier       string
}

// ClearOverQuota 撤销 uid 的单节点硬限标记（重置流量后立即生效，不等执行器下一个 tick；仍超额时下一个 tick 会重新标记）。
func (t *AccountTable) ClearOverQuota(uid string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	delete(t.overQuota, uid)
	t.mu.Unlock()
}

// bySlug 按订阅码找中台账户。停用的、token 与下发哈希对不上的一律视为没有。
// 线性查找：/sub 请求按来源 IP 限速，账户数有限，不另建索引。
func (t *AccountTable) bySlug(slug string) (accountEntry, bool) {
	if t == nil || slug == "" {
		return accountEntry{}, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, e := range t.entries {
		if e.Slug != slug || e.State == acctDisabled || e.Token == "" {
			continue
		}
		sum := sha256.Sum256([]byte(e.Token))
		if slices.Contains(e.TokenSHA256, hex.EncodeToString(sum[:])) {
			return *e, true
		}
	}
	return accountEntry{}, false
}

// subEntry 是 C4 账户条目的只读视图（用户列表用；不含 token 哈希）。
type subEntry struct {
	UID                string
	Rev                int64
	ExpireAt           int64 // 显示用：有已付到期日时取它
	WindowStart        int64
	LimitBytes         int64
	UsedElsewhereBytes int64
}

// SubEntries 返回全部 C4（iss=sub）账户条目的快照，按 uid 排序；表为 nil 返回空。
func (t *AccountTable) SubEntries() []subEntry {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	out := make([]subEntry, 0, len(t.entries))
	for _, e := range t.entries {
		out = append(out, subEntry{e.UID, e.Rev, cmp.Or(e.PaidUntil, e.ExpireAt), e.Quota.WindowStart, e.Quota.LimitBytes, e.Quota.UsedElsewhereBytes})
	}
	t.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out
}

// LocalProfileForToken 返回本地用户 token 对应的执行参数；不是本地用户的 token 返回 false。
func (t *AccountTable) LocalProfileForToken(token string) (localProfile, bool) {
	if t == nil {
		return localProfile{}, false
	}
	sum := sha256.Sum256([]byte(token))
	t.mu.RLock()
	defer t.mu.RUnlock()
	uid, ok := t.localTok[hex.EncodeToString(sum[:])]
	if !ok {
		return localProfile{}, false
	}
	p := localProfile{uid: uid}
	if e := t.local[uid]; e != nil {
		p.maxDevices, p.classes, p.tier = e.MaxDevices, e.classes, e.tier
	}
	return p, true
}

// SetLocal 替换本地用户条目（节点控制台创建、带流量上限的用户，ADR-0022 决定 6 的同一代码路径）。
func (t *AccountTable) SetLocal(entries []*accountEntry) {
	if t == nil {
		return
	}
	local, tok := make(map[string]*accountEntry, len(entries)), make(map[string]string, len(entries))
	for _, e := range entries {
		e.iss = "edge"
		local[e.UID] = e
		for _, h := range e.TokenSHA256 {
			tok[h] = e.UID
		}
	}
	t.mu.Lock()
	t.local, t.localTok = local, tok
	t.mu.Unlock()
}

// Check 返回账户是否允许连接：表中没有该 uid 时放行（未纳入 C4 的账户只受 token 自身约束）。
func (t *AccountTable) Check(uid, jti string) error {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if jti != "" {
		if _, revoked := t.jti[jti]; revoked {
			return ErrTokenRevoked
		}
	}
	e, ok := t.entries[uid]
	if !ok {
		if e, ok = t.local[uid]; !ok {
			return nil
		}
	}
	switch {
	case e.State == acctDisabled:
		return ErrTokenRevoked
	case e.State == acctExpired || (e.ExpireAt > 0 && t.now().Unix() >= e.ExpireAt):
		return ErrTokenExpired
	case e.State == acctQuotaExceeded || t.overQuota[uid]:
		return ErrQuotaExceeded
	}
	return nil
}

// LocalUsage 是本节点的周期计数来源（UsageMeter 实现）：按 uid 维护“当前周期起累计字节”，
// 不受计量记录 90 天保留期影响；周期（window）变化时重新开始累计。
type LocalUsage interface {
	SyncPeriods(want map[string]int64) error // uid → window_start；不在 want 中的计数删除
	PeriodUsage() (map[string]int64, error)  // 全部已同步 uid 的累计（含未落盘计数），一次读出
}

// RefreshQuota 重算单节点硬限（执行器每个 tick 调用）：本节点本周期累计 + used_elsewhere ≥ limit 即标记。
// C4 条目与本地用户走同一路径。计数读取失败的账户保留上次的标记，不放宽也不收紧。
func (t *AccountTable) RefreshQuota(u LocalUsage) error {
	if t == nil || u == nil {
		return nil
	}
	type item struct {
		uid                      string
		window, limit, elsewhere int64
	}
	t.mu.RLock()
	items := make([]item, 0, len(t.entries)+len(t.local))
	want := make(map[string]int64, cap(items))
	for _, m := range []map[string]*accountEntry{t.entries, t.local} {
		for uid, e := range m {
			// 本地用户不限量也计数（控制台显示真实用量）；C4 不限量账户不需要本地计数
			if _, dup := want[uid]; dup || (e.Quota.LimitBytes < 0 && e.iss != "edge" && e.Slug == "") {
				continue
			}
			// 非 active 的账户也保留计数：中台下发 quota_exceeded 后调高限额（不重开周期）时累计不丢
			want[uid] = e.Quota.WindowStart
			if e.State == acctActive && e.Quota.LimitBytes >= 0 {
				items = append(items, item{uid, e.Quota.WindowStart, e.Quota.LimitBytes, e.Quota.UsedElsewhereBytes})
			}
		}
	}
	prev := t.overQuota
	t.mu.RUnlock()

	if err := u.SyncPeriods(want); err != nil {
		return err // 沿用上次的标记
	}
	usage, err := u.PeriodUsage()
	if err != nil {
		return err // 沿用上次的标记
	}
	over := make(map[string]bool, len(items))
	for _, it := range items {
		used, ok := usage[it.uid]
		if !ok {
			over[it.uid] = prev[it.uid]
			continue
		}
		over[it.uid] = used+it.elsewhere >= it.limit
	}
	t.mu.Lock()
	for _, it := range items { // 计算期间条目已变化（续费/改限额）：本轮结果作废，下一个 tick 重算
		cur, ok := t.entries[it.uid]
		if !ok {
			cur, ok = t.local[it.uid]
		}
		if !ok || cur.Quota.WindowStart != it.window || cur.Quota.LimitBytes != it.limit {
			delete(over, it.uid)
		}
	}
	t.overQuota = over
	t.mu.Unlock()
	return nil
}

// localUID 是本地用户（控制台创建，iss=edge）的计量 uid：由 slug 派生，满足 uidPattern，不与中台 uid 冲突。
// localUIDPrefix 是本地用户 uid 的保留前缀。
const localUIDPrefix = "edge_"

func localUID(slug string) string {
	sum := sha256.Sum256([]byte(slug))
	return "edge_" + hex.EncodeToString(sum[:8])
}

// localAccountEntries 把本地订阅转换为账户条目：到期 = ExpireAt（0 不限期），限额 = TrafficLimitBytes（≤0 不限），
// 周期起点 = PeriodStart（重置流量时设置，0 则取创建时刻），停用 = Disabled（状态 disabled，执行器断开在线会话并拒绝新连接），
// 设备数 = MaxDevices（0 取节点缺省），场景 = Classes、档位 = Tier（与签名 token 载荷同一语义，不为本地用户另立一套规则）。
// BwBps 对谁都不执行（api/dataplane.md §9、ADR-0024：带宽按 bw_total_mbps 自动公平分配，不做每用户硬上限）。
func localAccountEntries(subs []UserSub) []*accountEntry {
	out := make([]*accountEntry, 0, len(subs))
	for _, u := range subs {
		if u.Slug == "" || u.Token == "" {
			continue
		}
		e := &accountEntry{UID: u.uid(), State: acctActive, ExpireAt: u.ExpireAt, MaxDevices: u.MaxDevices, classes: append([]string(nil), u.Classes...), tier: u.Tier}
		if u.Disabled {
			e.State = acctDisabled
		}
		e.Quota.LimitBytes, e.Quota.WindowStart = -1, u.periodStart()
		if u.TrafficLimitBytes > 0 {
			e.Quota.LimitBytes = u.TrafficLimitBytes
		}
		sum := sha256.Sum256([]byte(u.Token))
		e.TokenSHA256 = []string{hex.EncodeToString(sum[:])}
		out = append(out, e)
	}
	return out
}
