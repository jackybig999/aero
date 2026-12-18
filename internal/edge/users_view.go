// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// 用户只读业务层（ADR-0031 D3，第 3b-1 块）。控制台与中台调用同一批函数（C13 /admin/v1/users），只是鉴权不同；
// 本文件没有 HTTP，字段名与 api/edge-remote.yaml 的 User/UserList/UserSummary/UserDefaults 一致。

// UserDefaults 是新建本地用户的缺省值与“即将耗尽”阈值（用户裁决：不限期、不限量、3 台设备；80% 或 7 天）。
type UserDefaults struct {
	ExpireDays        int   `json:"expire_days"`         // 新用户有效期天数；0 不限期
	TrafficLimitBytes int64 `json:"traffic_limit_bytes"` // 0 不限
	MaxDevices        int   `json:"max_devices"`
	ExpiringDays      int   `json:"expiring_days"`      // “即将耗尽”：距到期不足这些天
	ExhaustingPercent int   `json:"exhausting_percent"` // “即将耗尽”：流量用量达到限额的这个百分比
}

// builtinUserDefaults 是没有配置时的缺省值。
func builtinUserDefaults() UserDefaults {
	return UserDefaults{ExpireDays: 0, TrafficLimitBytes: 0, MaxDevices: defaultLocalMaxDevices, ExpiringDays: 7, ExhaustingPercent: 80}
}

// withBuiltinFill 把配置里没写的（零值）阈值与设备数补成内置缺省：配置文件只写 expire_days 也合法。
func (d UserDefaults) withBuiltinFill() UserDefaults {
	b := builtinUserDefaults()
	if d.MaxDevices == 0 {
		d.MaxDevices = b.MaxDevices
	}
	if d.ExpiringDays == 0 {
		d.ExpiringDays = b.ExpiringDays
	}
	if d.ExhaustingPercent == 0 {
		d.ExhaustingPercent = b.ExhaustingPercent
	}
	return d
}

var errInvalidUserDefaults = errors.New("invalid user defaults")

// validate 检查范围（信任边界一次拒绝）；范围与契约 UserDefaults 一致。
func (d UserDefaults) validate() error {
	switch {
	case d.ExpireDays < 0 || d.ExpireDays > 3650:
		return fmt.Errorf("%w: expire_days %d out of range 0..3650", errInvalidUserDefaults, d.ExpireDays)
	case d.TrafficLimitBytes < 0:
		return fmt.Errorf("%w: traffic_limit_bytes must be >= 0", errInvalidUserDefaults)
	case d.MaxDevices < 1 || d.MaxDevices > 64:
		return fmt.Errorf("%w: max_devices %d out of range 1..64", errInvalidUserDefaults, d.MaxDevices)
	case d.ExpiringDays < 1 || d.ExpiringDays > 365:
		return fmt.Errorf("%w: expiring_days %d out of range 1..365", errInvalidUserDefaults, d.ExpiringDays)
	case d.ExhaustingPercent < 50 || d.ExhaustingPercent > 99:
		return fmt.Errorf("%w: exhausting_percent %d out of range 50..99", errInvalidUserDefaults, d.ExhaustingPercent)
	}
	return nil
}

// userDefaults 返回当前生效的缺省值（配置里的值补齐内置缺省；配置值非法时退回内置缺省，不让坏配置挡住列表）。
func (s *Server) userDefaults() UserDefaults {
	s.cfgMu.Lock()
	cfg := s.cfg.UserDefaults
	s.cfgMu.Unlock()
	if cfg == nil {
		return builtinUserDefaults()
	}
	d := cfg.withBuiltinFill()
	if d.validate() != nil {
		return builtinUserDefaults()
	}
	return d
}

const (
	ownerLocal = "local"
	ownerSub   = "sub"
)

// UserView 是 C13 的 User（字段名与契约一致）。sub 用户不含用户名等个人信息；列表里没有 slug 与订阅链接。
type UserView struct {
	UID                string   `json:"uid"`
	Owner              string   `json:"owner"`
	Username           string   `json:"username,omitempty"`
	Enabled            bool     `json:"enabled"`
	Status             string   `json:"status"`
	ExpiringSoon       bool     `json:"expiring_soon"`
	ExpireAt           int64    `json:"expire_at"`
	TrafficLimitBytes  int64    `json:"traffic_limit_bytes"`
	TrafficUsedBytes   *int64   `json:"traffic_used_bytes,omitempty"`   // 未计量时省略
	UsedElsewhereBytes *int64   `json:"used_elsewhere_bytes,omitempty"` // 仅 sub
	PeriodStart        int64    `json:"period_start,omitempty"`
	MaxDevices         int      `json:"max_devices,omitempty"`
	Tier               string   `json:"tier,omitempty"`
	Classes            []string `json:"classes,omitempty"`
	OnlineSessions     int      `json:"online_sessions"`
	RateUpBps          int64    `json:"rate_up_bps"`   // 近 5 秒窗口平均（字节/秒，payload 口径同 C6）；在内存里统计，不落盘
	RateDownBps        int64    `json:"rate_down_bps"` // 同上
	LastSeen           int64    `json:"last_seen"`     // 最近一次在线或有流量的 Unix 秒（5 秒粒度），落库跨重启保留；离线无流量超过 30 天清理，之后为 0
	CreatedAt          int64    `json:"created_at"`
	Rev                int64    `json:"rev"`
	CenterManaged      bool     `json:"center_managed,omitempty"` // 仅 local：被中台经旧 /admin/subs 推送维护；username/到期/限额以中台为准，不能在节点改，也不能换订阅码
	TokenConflict      bool     `json:"token_conflict,omitempty"` // 仅 local：用户 token 与节点主人 token 同一字符串（主人优先，用户连不上），需要运维处理
}

// UserSummary 与列表同一次快照（口径见契约 UserSummary）。
type UserSummary struct {
	Total        int `json:"total"`
	Online       int `json:"online"`
	Exhausted    int `json:"exhausted"`
	ExpiringSoon int `json:"expiring_soon"`
	Disabled     int `json:"disabled"`
	Enabled      int `json:"enabled"`
}

// UserList 是列表响应：汇总、当前页、符合筛选的总数。
type UserList struct {
	Summary UserSummary `json:"summary"`
	Items   []UserView  `json:"items"`
	Total   int         `json:"total"`
}

// UserListQuery 是列表的筛选、排序与分页参数（已由调用方解析）。
type UserListQuery struct {
	Q            string
	Owner        string // "" | local | sub
	Status       string // "" | active | expired | quota_exceeded | disabled
	Online       *bool
	ExpiringSoon *bool
	Exhausted    *bool  // status 为 expired 或 quota_exceeded（与汇总的 exhausted 同口径）
	Sort, Order  string // 缺省 created_at / asc
	Limit        int    // 缺省 50，最大 200
	Offset       int
}

var errInvalidUserQuery = errors.New("invalid user query")

var userSortKeys = map[string]bool{"created_at": true, "expire_at": true, "traffic_used_bytes": true, "online_sessions": true, "rate_down_bps": true, "username": true}

func (q *UserListQuery) normalize() error {
	if q.Sort == "" {
		q.Sort = "created_at"
	}
	if q.Order == "" {
		q.Order = "asc"
	}
	if q.Limit == 0 {
		q.Limit = 50
	}
	switch {
	case !userSortKeys[q.Sort]:
		return fmt.Errorf("%w: sort %q", errInvalidUserQuery, q.Sort)
	case q.Order != "asc" && q.Order != "desc":
		return fmt.Errorf("%w: order %q", errInvalidUserQuery, q.Order)
	case q.Limit < 1 || q.Limit > 200:
		return fmt.Errorf("%w: limit %d out of range 1..200", errInvalidUserQuery, q.Limit)
	case q.Offset < 0:
		return fmt.Errorf("%w: offset must be >= 0", errInvalidUserQuery)
	case q.Owner != "" && q.Owner != ownerLocal && q.Owner != ownerSub:
		return fmt.Errorf("%w: owner %q", errInvalidUserQuery, q.Owner)
	case len(q.Q) > 64:
		return fmt.Errorf("%w: q too long", errInvalidUserQuery)
	}
	switch q.Status {
	case "", acctActive, acctExpired, acctQuotaExceeded, acctDisabled:
	default:
		return fmt.Errorf("%w: status %q", errInvalidUserQuery, q.Status)
	}
	return nil
}

// userRow 是快照里的一行：视图 + 只在详情/创建/换码里才返回的 slug。
type userRow struct {
	view UserView
	slug string
}

// statusOf 返回账户状态，优先级 disabled > expired > quota_exceeded > active（与 AccountTable.Check 的判定顺序一致）。
func (s *Server) statusOf(uid string) string {
	switch s.accounts.Check(uid, "") {
	case ErrTokenRevoked:
		return acctDisabled
	case ErrTokenExpired:
		return acctExpired
	case ErrQuotaExceeded:
		return acctQuotaExceeded
	}
	return acctActive
}

func ptrInt64(v int64) *int64 { return &v }

// applyRate 填入实时速率与最近在线时间；没有记录（本进程没见过该 uid）时保持 0。
func (v *UserView) applyRate(r rateSnap) {
	v.RateUpBps, v.RateDownBps, v.LastSeen = r.UpBps, r.DownBps, r.LastSeen
}

// userSnapshot 在同一时刻取本地用户、C4 账户、计量与在线数，生成全部用户行（未过滤）。
func (s *Server) userSnapshot(now time.Time) []userRow {
	def := s.userDefaults()
	var usage map[string]int64
	if m := s.quicServer.usageMeter.Load(); m != nil {
		if u, err := m.PeriodUsage(); err == nil {
			usage = u
		}
	}
	online := s.quicServer.connTracker.CountByAccount(s.accounts.UIDForToken) // sub 签发的不透明 token 不按 uid 绑定，要经账户表解析
	rates := s.quicServer.rates.snapshot()
	soon := func(expireAt, limit int64, used *int64) bool {
		if expireAt > 0 && time.Unix(expireAt, 0).Sub(now) <= time.Duration(def.ExpiringDays)*24*time.Hour {
			return true
		}
		if limit <= 0 || used == nil {
			return false
		}
		// 用量 ≥ 限额 × percent%，拆开算避免溢出：limit/100*p < limit（p ≤ 99），余数部分 (limit%100)*p 远小于 int64 上限
		p := int64(def.ExhaustingPercent)
		return *used >= limit/100*p+(limit%100)*p/100
	}

	var rows []userRow
	for _, u := range s.subStore.ListUserSubs() {
		uid := u.uid()
		v := UserView{
			UID: uid, Owner: ownerLocal, Username: u.Username, Enabled: !u.Disabled, ExpireAt: u.ExpireAt,
			TrafficLimitBytes: max(u.TrafficLimitBytes, 0), PeriodStart: u.periodStart(), MaxDevices: u.MaxDevices,
			Tier: u.Tier, Classes: append([]string(nil), u.Classes...), OnlineSessions: online[uid], CreatedAt: u.CreatedAt, Rev: u.Rev,
			CenterManaged: u.PushedAt > 0,
		}
		if v.MaxDevices == 0 {
			v.MaxDevices = defaultLocalMaxDevices
		}
		v.applyRate(rates[uid])
		if n, ok := usage[uid]; ok {
			v.TrafficUsedBytes = ptrInt64(n)
		}
		// 状态：停用以用户行为准（账户表要等 onLocalUsersChange 同步，窗口内会读到旧值），其余取账户表（到期、流量用尽由执行器每个 tick 判定）
		if u.Disabled {
			v.Status = acctDisabled
		} else {
			v.Status = s.statusOf(uid)
		}
		v.ExpiringSoon = v.Status == acctActive && soon(v.ExpireAt, v.TrafficLimitBytes, v.TrafficUsedBytes)
		if s.tokenStore != nil && u.Token != "" && s.tokenStore.HasOwnerToken(u.Token) {
			v.TokenConflict = true
		}
		rows = append(rows, userRow{view: v, slug: u.Slug})
	}
	for _, e := range s.accounts.SubEntries() {
		v := UserView{
			UID: e.UID, Owner: ownerSub, ExpireAt: e.ExpireAt, PeriodStart: e.WindowStart, OnlineSessions: online[e.UID], Rev: e.Rev,
			UsedElsewhereBytes: ptrInt64(e.UsedElsewhereBytes),
		}
		v.applyRate(rates[e.UID])
		if e.LimitBytes > 0 {
			v.TrafficLimitBytes = e.LimitBytes
		}
		if n, ok := usage[e.UID]; ok {
			v.TrafficUsedBytes = ptrInt64(n)
		}
		v.Status = s.statusOf(e.UID)
		v.Enabled = v.Status != acctDisabled
		v.ExpiringSoon = v.Status == acctActive && soon(v.ExpireAt, v.TrafficLimitBytes, v.TrafficUsedBytes)
		rows = append(rows, userRow{view: v})
	}
	return rows
}

func summarize(rows []userRow) UserSummary {
	var sm UserSummary
	sm.Total = len(rows)
	for _, r := range rows {
		v := r.view
		if v.OnlineSessions > 0 {
			sm.Online++
		}
		if v.Status == acctExpired || v.Status == acctQuotaExceeded {
			sm.Exhausted++
		}
		if v.ExpiringSoon {
			sm.ExpiringSoon++
		}
		if v.Status == acctDisabled {
			sm.Disabled++
		}
	}
	sm.Enabled = sm.Total - sm.Disabled
	return sm
}

func (q UserListQuery) match(v UserView) bool {
	switch {
	case q.Owner != "" && v.Owner != q.Owner:
		return false
	case q.Status != "" && v.Status != q.Status:
		return false
	case q.Online != nil && (v.OnlineSessions > 0) != *q.Online:
		return false
	case q.ExpiringSoon != nil && v.ExpiringSoon != *q.ExpiringSoon:
		return false
	case q.Exhausted != nil && (v.Status == acctExpired || v.Status == acctQuotaExceeded) != *q.Exhausted:
		return false
	}
	if q.Q != "" { // 只匹配用户名与 uid；不匹配 slug（slug 含订阅码）
		needle := strings.ToLower(q.Q)
		if !strings.Contains(strings.ToLower(v.Username), needle) && !strings.Contains(strings.ToLower(v.UID), needle) {
			return false
		}
	}
	return true
}

func sortKey(v UserView, key string) (n int64, str string) {
	switch key {
	case "expire_at":
		return v.ExpireAt, ""
	case "traffic_used_bytes":
		if v.TrafficUsedBytes != nil {
			return *v.TrafficUsedBytes, ""
		}
		return 0, ""
	case "online_sessions":
		return int64(v.OnlineSessions), ""
	case "rate_down_bps":
		return v.RateDownBps, ""
	case "username":
		return 0, strings.ToLower(v.Username)
	}
	return v.CreatedAt, ""
}

// listUsers 返回汇总与当前页：汇总基于全部用户（不受筛选影响），Total 是筛选后、分页前的数量；同一次快照。
func (s *Server) listUsers(q UserListQuery) (UserList, error) {
	if err := q.normalize(); err != nil {
		return UserList{}, err
	}
	rows := s.userSnapshot(time.Now())
	out := UserList{Summary: summarize(rows), Items: []UserView{}}
	var picked []UserView
	for _, r := range rows {
		if q.match(r.view) {
			picked = append(picked, r.view)
		}
	}
	sort.SliceStable(picked, func(i, j int) bool {
		ni, si := sortKey(picked[i], q.Sort)
		nj, sj := sortKey(picked[j], q.Sort)
		var less, greater bool
		if q.Sort == "username" {
			less, greater = si < sj, si > sj
		} else {
			less, greater = ni < nj, ni > nj
		}
		if !less && !greater { // 并列：按 uid 固定顺序，翻页不重不漏
			return picked[i].UID < picked[j].UID
		}
		if q.Order == "desc" {
			return greater
		}
		return less
	})
	out.Total = len(picked)
	if q.Offset < len(picked) {
		end := min(q.Offset+q.Limit, len(picked))
		out.Items = picked[q.Offset:end]
	}
	return out, nil
}

// errUserNotFound 表示 uid 不存在（调用方映射为 404 EDGE_USER_NOT_FOUND）。
var errUserNotFound = errors.New("user not found")

// getUser 返回单个用户；local 用户同时返回 slug（调用方拼订阅链接——订阅码属于凭据，只在详情、创建、换码里返回）。
func (s *Server) getUser(uid string) (UserView, string, error) {
	for _, r := range s.userSnapshot(time.Now()) {
		if r.view.UID == uid {
			return r.view, r.slug, nil
		}
	}
	return UserView{}, "", errUserNotFound
}
