// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"time"
)

// 账户周期配额（ADR-0022，用户裁决 2026-12-03）：
//   - 周期起点 = 最近一次成功履约（新购或续费）或管理员“重置流量”的时刻；周期终点 = 账户到期（实时取 user.expire_at）。
//   - 本周期已用 = 该 uid 自起点所在 UTC 小时起在所有节点上的计量之和 − 起点小时内重置前已有的量（baseline，按节点记）。
//   - 续费：已用清零、限额 = 新套餐、提前续费剩余不结转；退款与管理员改期不重新计量。
//
// 周期数据与计量记录放在同一个 usage.db（单连接）：重置、汇总、保留期清理都在同一库的事务里完成，
// 不存在“汇总读旧周期、写回覆盖新周期”的跨库竞争。没有周期行的账户按默认周期计算（起点 = 注册时刻，
// 限额 = 注册默认额度；staff 不限），第一次汇总或重置时落盘。

// errPlanTrafficInvalid：套餐流量为 0 或小于 -1，属于配置错误；履约报错而不是猜一个默认值。
var errPlanTrafficInvalid = errors.New("plan traffic_bytes must be -1 (unlimited) or > 0")

// TrafficPeriod 是一个账户的当前计量周期。
type TrafficPeriod struct {
	UserID      uint64    `json:"user_id"`
	PeriodStart time.Time `json:"period_start"`
	Gen         int64     `json:"period_gen"`
	LimitBytes  int64     `json:"limit_bytes"` // -1 不限
	UsedBytes   int64     `json:"used_bytes"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Exceeded 报告本周期流量是否用尽（不限时恒 false）。
func (p TrafficPeriod) Exceeded() bool { return p.LimitBytes >= 0 && p.UsedBytes >= p.LimitBytes }

const trafficSchema = `
CREATE TABLE IF NOT EXISTS traffic_period (
	user_id      INTEGER PRIMARY KEY,
	period_start INTEGER NOT NULL,
	period_gen   INTEGER NOT NULL,
	limit_bytes  INTEGER NOT NULL,
	used_bytes   INTEGER NOT NULL DEFAULT 0,
	updated_at   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS traffic_baseline (
	user_id INTEGER NOT NULL,
	node_id TEXT NOT NULL,
	bytes   INTEGER NOT NULL,
	PRIMARY KEY (user_id, node_id)
);
CREATE TABLE IF NOT EXISTS traffic_reset_log (
	order_key  TEXT PRIMARY KEY,
	user_id    INTEGER NOT NULL,
	applied_at INTEGER NOT NULL
);`

// truncHour 返回 t 所在 UTC 小时的起点（与 C6 period_start 对齐）。
func truncHour(t time.Time) time.Time { return t.UTC().Truncate(time.Hour) }

// defaultPeriod 是没有周期行的账户的默认周期。
func defaultPeriod(u *User) TrafficPeriod {
	p := TrafficPeriod{UserID: u.ID, PeriodStart: u.CreatedAt.UTC(), LimitBytes: defaultPlanLimitBytes}
	if u.IsStaff {
		p.LimitBytes = -1
	}
	return p
}

type sqlQueryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

// loadPeriod 读周期行；没有时返回 (默认周期, false)。
func loadPeriod(q sqlQueryer, u *User) (TrafficPeriod, bool, error) {
	var start, updated int64
	p := TrafficPeriod{UserID: u.ID}
	err := q.QueryRow(`SELECT period_start, period_gen, limit_bytes, used_bytes, updated_at FROM traffic_period WHERE user_id = ?`, u.ID).
		Scan(&start, &p.Gen, &p.LimitBytes, &p.UsedBytes, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultPeriod(u), false, nil
	}
	if err != nil {
		return TrafficPeriod{}, false, err
	}
	p.PeriodStart, p.UpdatedAt = time.Unix(start, 0).UTC(), time.Unix(updated, 0).UTC()
	if u.IsStaff {
		p.LimitBytes = -1 // staff 恒不限
	}
	return p, true, nil
}

// periodUsedTx 计算 uid 在周期内的已用量：自起点所在小时起的累计 − 各节点 baseline（下限 0）。
func periodUsedTx(q sqlQueryer, u *User, start time.Time) (int64, error) {
	var total, base int64
	if err := q.QueryRow(`SELECT COALESCE(SUM(bytes_up + bytes_down), 0) FROM node_usage WHERE uid = ? AND period_start >= ?`,
		tokenUID(u), truncHour(start).Unix()).Scan(&total); err != nil {
		return 0, err
	}
	if err := q.QueryRow(`SELECT COALESCE(SUM(bytes), 0) FROM traffic_baseline WHERE user_id = ?`, u.ID).Scan(&base); err != nil {
		return 0, err
	}
	return max(total-base, 0), nil
}

// TrafficPeriod 返回账户的当前周期（含最新已用量）。数据库错误原样返回，不再回退为默认额度（§10）。
func (c *UsageCollector) TrafficPeriod(u *User) (TrafficPeriod, error) {
	if u == nil {
		return TrafficPeriod{}, errors.New("nil user")
	}
	tx, err := c.db.Begin()
	if err != nil {
		return TrafficPeriod{}, err
	}
	defer func() { _ = tx.Rollback() }()
	p, _, err := loadPeriod(tx, u)
	if err != nil {
		return TrafficPeriod{}, err
	}
	if p.UsedBytes, err = periodUsedTx(tx, u, p.PeriodStart); err != nil {
		return TrafficPeriod{}, err
	}
	return p, tx.Commit()
}

// ResetTrafficPeriod 开始一个新周期：已用清零、限额 = limitBytes、起点 = start、代次 +1。
// 按 orderKey 幂等（订单号或 "admin:<审计 ID>"）：同一 orderKey 再次调用返回 applied=false 且不改动任何数据，
// 不依赖调用方去重。baseline 取起点所在小时内各节点已有的计量，在同一事务里写入。
func (c *UsageCollector) ResetTrafficPeriod(u *User, orderKey string, start time.Time, limitBytes int64) (applied bool, err error) {
	if u == nil || u.ID == 0 || orderKey == "" {
		return false, errors.New("reset traffic: user and order key required")
	}
	if limitBytes == 0 || limitBytes < -1 {
		return false, errPlanTrafficInvalid
	}
	tx, err := c.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`INSERT OR IGNORE INTO traffic_reset_log (order_key, user_id, applied_at) VALUES (?, ?, ?)`, orderKey, u.ID, c.now().Unix())
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err // 已应用过（n==0）或读取失败
	}
	cur, _, err := loadPeriod(tx, u)
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(`DELETE FROM traffic_baseline WHERE user_id = ?`, u.ID); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`INSERT INTO traffic_baseline (user_id, node_id, bytes)
		SELECT ?, node_id, SUM(bytes_up + bytes_down) FROM node_usage WHERE uid = ? AND period_start = ? GROUP BY node_id`,
		u.ID, tokenUID(u), truncHour(start).Unix()); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`INSERT INTO traffic_period (user_id, period_start, period_gen, limit_bytes, used_bytes, updated_at)
		VALUES (?, ?, ?, ?, 0, ?)
		ON CONFLICT (user_id) DO UPDATE SET period_start = excluded.period_start, period_gen = excluded.period_gen,
			limit_bytes = excluded.limit_bytes, used_bytes = 0, updated_at = excluded.updated_at`,
		u.ID, start.Unix(), cur.Gen+1, limitBytes, c.now().Unix()); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	c.notifyAccount(u.ID)
	return true, nil
}

// SetTrafficLimit 只改本周期限额（不重新计量）；管理员改套餐时使用。
func (c *UsageCollector) SetTrafficLimit(u *User, limitBytes int64) error {
	if limitBytes == 0 || limitBytes < -1 {
		return errPlanTrafficInvalid
	}
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	cur, _, err := loadPeriod(tx, u)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO traffic_period (user_id, period_start, period_gen, limit_bytes, used_bytes, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (user_id) DO UPDATE SET limit_bytes = excluded.limit_bytes, updated_at = excluded.updated_at`,
		u.ID, cur.PeriodStart.Unix(), cur.Gen, limitBytes, cur.UsedBytes, c.now().Unix()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	c.notifyAccount(u.ID)
	return nil
}

// applyPeriodUID 重算一个账户的周期已用量并写回；读与写在同一事务内，重置不会被旧值覆盖。
// 返回已用量是否变化。
func (c *UsageCollector) applyPeriodUID(u *User) (changed bool, err error) {
	tx, err := c.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	p, exists, err := loadPeriod(tx, u)
	if err != nil {
		return false, err
	}
	used, err := periodUsedTx(tx, u, p.PeriodStart)
	if err != nil {
		return false, err
	}
	if exists && used == p.UsedBytes {
		return false, nil
	}
	if _, err := tx.Exec(`INSERT INTO traffic_period (user_id, period_start, period_gen, limit_bytes, used_bytes, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (user_id) DO UPDATE SET used_bytes = excluded.used_bytes, updated_at = excluded.updated_at
		WHERE traffic_period.period_gen = excluded.period_gen`,
		u.ID, p.PeriodStart.Unix(), p.Gen, p.LimitBytes, used, c.now().Unix()); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// ApplyPeriods 重算本轮有新计量的账户（uid_dirty）；失败的账户留待下一轮。
// uid 不对应任何现有用户（已删除或非本中台签发）时直接丢弃。
func (c *UsageCollector) ApplyPeriods() error {
	if c.users == nil {
		return nil
	}
	dirty, err := c.queryStrings(`SELECT uid FROM uid_dirty`)
	if err != nil {
		return err
	}
	var errs []error
	for _, uid := range dirty {
		if u := c.userForUID(uid); u != nil {
			changed, err := c.applyPeriodUID(u)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", uid, err))
				continue
			}
			if changed {
				c.notifyAccount(u.ID)
			}
		}
		if _, err := c.db.Exec(`DELETE FROM uid_dirty WHERE uid = ?`, uid); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// userForUID 把计量 uid 映射回中台用户（须 tokenUID(user) == uid）。
func (c *UsageCollector) userForUID(uid string) *User {
	id, ok := userIDFromTokenUID(uid)
	if !ok {
		return nil
	}
	u, err := c.users.GetUser(id)
	if err != nil || u == nil || tokenUID(u) != uid {
		return nil
	}
	return u
}

// UsedElsewhere 返回账户本周期在 nodeID 以外节点上的用量（扣除这些节点的 baseline，下限 0）。
// nodeID 为空（节点从未开启计量）时返回全部节点的用量：中台没有该节点的记录，全部都是“其他节点”。
func (c *UsageCollector) UsedElsewhere(u *User, p TrafficPeriod, nodeID string) (int64, error) {
	var total, base int64
	if err := c.db.QueryRow(`SELECT COALESCE(SUM(bytes_up + bytes_down), 0) FROM node_usage WHERE uid = ? AND period_start >= ? AND node_id <> ?`,
		tokenUID(u), truncHour(p.PeriodStart).Unix(), nodeID).Scan(&total); err != nil {
		return 0, err
	}
	if err := c.db.QueryRow(`SELECT COALESCE(SUM(bytes), 0) FROM traffic_baseline WHERE user_id = ? AND node_id <> ?`, u.ID, nodeID).Scan(&base); err != nil {
		return 0, err
	}
	return max(total-base, 0), nil
}

// DeletePeriod 删除已删除账户的周期数据（不再阻止保留期清理）。
func (c *UsageCollector) DeletePeriod(userID uint64) error {
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{`DELETE FROM traffic_period WHERE user_id = ?`, `DELETE FROM traffic_baseline WHERE user_id = ?`} {
		if _, err := tx.Exec(q, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// usagePruneExpiredGraceDays：账户到期后周期计量仍受保护的天数（期内手动延期不丢周期内计量）。
const usagePruneExpiredGraceDays = 30

// pruneUsage 删除早于保留期且不在任何受保护周期内的计量记录：
// 删除点 = min(now − usageKeepDays, 受保护的有限额周期起点所在小时)。周期可能长于保留期（续费叠加），不能删掉周期内的数据。
// 到期超过 usagePruneExpiredGraceDays 的账户不受保护（长期不续费的账户不让 node_usage 永远删不掉）；
// 之后再手动延期，周期内早于保留期的计量已删，已用量只会少算（不误判超额）。
func (c *UsageCollector) pruneUsage(now time.Time) error {
	keep := now.AddDate(0, 0, -usageKeepDays).Unix()
	rows, err := c.db.Query(`SELECT user_id, period_start FROM traffic_period WHERE limit_bytes >= 0 AND period_start < ?`, keep)
	if err != nil {
		return err
	}
	type period struct{ uid, start int64 }
	var old []period
	for rows.Next() {
		var p period
		if err := rows.Scan(&p.uid, &p.start); err != nil {
			_ = rows.Close()
			return err
		}
		old = append(old, p)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	cut := keep
	expiredBefore := now.AddDate(0, 0, -usagePruneExpiredGraceDays)
	for _, p := range old {
		if c.users != nil {
			u, err := c.users.GetUser(uint64(p.uid))
			if errors.Is(err, ErrUserNotFound) {
				continue
			}
			// 读取失败按受保护处理（宁可少删）
			if err == nil && !u.ExpireAt.IsZero() && u.ExpireAt.Before(expiredBefore) {
				continue
			}
		}
		cut = min(cut, truncHour(time.Unix(p.start, 0)).Unix())
	}
	if _, err := c.db.Exec(`DELETE FROM node_usage WHERE period_start < ?`, cut); err != nil {
		return err
	}
	_, err = c.db.Exec(`DELETE FROM traffic_reset_log WHERE applied_at < ?`, keep)
	return err
}

// SetAccountNotifier 设置账户内容变化时的通知（C4 下发）；须在 Run 之前调用。
func (c *UsageCollector) SetAccountNotifier(fn func(userID uint64)) { c.notify = fn }

func (c *UsageCollector) notifyAccount(id uint64) {
	if c.notify != nil {
		c.notify(id)
	}
}

// PlanTrafficLimit 把套餐流量换成周期限额：-1 不限；> 0 原值；0 或其他负数是配置错误。
func PlanTrafficLimit(trafficBytes int64) (int64, error) {
	if trafficBytes == -1 || trafficBytes > 0 {
		return trafficBytes, nil
	}
	return 0, fmt.Errorf("%w (got %d)", errPlanTrafficInvalid, trafficBytes)
}

// ResetTrafficForOrder 是支付履约成功后的唯一入口：按订单幂等地开始新周期
// （已用清零、限额 = 新套餐、起点 = 履约时刻）。套餐缺失或流量配置错误时返回错误并告警，不再猜 100 GiB。
// 调用方须在任何不可重放的履约写入之前调用：本函数可重放，失败后整单重试不会二次清零。
// 未接入计量库（s 或 s.traffic 为 nil，只在测试或裁剪部署中）时不做任何事。
func (s *UserService) ResetTrafficForOrder(userID uint64, orderNo string, plan *BillingPlan, now time.Time) error {
	if s == nil || s.traffic == nil {
		return nil
	}
	if plan == nil {
		log.Printf("[TRAFFIC] ALERT order %s: plan not found, fulfillment deferred", orderNo)
		return fmt.Errorf("reset traffic for order %s: plan not found", orderNo)
	}
	limit, err := PlanTrafficLimit(plan.TrafficBytes)
	if err != nil {
		log.Printf("[TRAFFIC] ALERT order %s plan %q: %v", orderNo, plan.Name, err)
		return err
	}
	u, err := s.store.GetUser(userID)
	if err != nil {
		return fmt.Errorf("reset traffic: load user %d: %w", userID, err)
	}
	if _, err := s.traffic.ResetTrafficPeriod(u, "order:"+orderNo, now, limit); err != nil {
		return fmt.Errorf("reset traffic for order %s: %w", orderNo, err)
	}
	return nil
}

// errOrderNeedsReview：订单没有可用的套餐快照（缺失或流量/时长非法），自动履约无法进行，须人工处理。
var errOrderNeedsReview = errors.New("order needs manual review")

// orderStatusManualReview 是转人工的订单状态（aero.db order_record）：对账循环跳过它，不再自动重试。
const orderStatusManualReview = "manual_review"

// orderPlanSnapshot 取下单时的套餐快照（流量、时长、名称），供履约、续费与退款扣回使用；
// 续费入账记录（aero.db 没有订单行）取其首单的快照。
// 读库失败按临时错误返回（对账重试）；订单不存在或快照缺失/非法返回 errOrderNeedsReview。
func orderPlanSnapshot(store UserStore, income *IncomeRecord) (*BillingPlan, error) {
	orderNo := income.OrderNo
	if income.RenewalOf != "" {
		orderNo = income.RenewalOf
	}
	ord, err := store.GetOrderByOrderNo(orderNo)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && ord == nil) {
		return nil, fmt.Errorf("%w: order %s not found", errOrderNeedsReview, orderNo)
	}
	if err != nil {
		return nil, fmt.Errorf("load order %s: %w", orderNo, err)
	}
	if ord.PlanMonths <= 0 {
		return nil, fmt.Errorf("%w: order %s has no plan snapshot", errOrderNeedsReview, orderNo)
	}
	if _, err := PlanTrafficLimit(ord.PlanTrafficBytes); err != nil {
		return nil, fmt.Errorf("%w: order %s: %w", errOrderNeedsReview, orderNo, err)
	}
	name := ord.PlanName
	if name == "" {
		name = income.PlanName
	}
	return &BillingPlan{ID: int32(ord.PlanID), Name: name, DurationMonths: ord.PlanMonths, TrafficBytes: ord.PlanTrafficBytes}, nil
}

// markOrderNeedsReview 告警，并把首单订单置为 manual_review（对账不再重试）。
// 续费入账记录没有订单行、不改首单状态：由 webhook 把事件转人工；对账每轮只告警，不做任何写入。
func (h *PayWebhookHandler) markOrderNeedsReview(income *IncomeRecord, err error) {
	log.Printf("[PAY_EVENT_ALERT] order %s needs manual review (renewal_of=%q): %v", income.OrderNo, income.RenewalOf, err)
	if income.RenewalOf != "" || h.userStore == nil {
		return
	}
	if uerr := h.userStore.UpdateOrderStatus(income.OrderNo, orderStatusManualReview); uerr != nil {
		log.Printf("[PAY_EVENT_ALERT] mark order %s manual_review: %v", income.OrderNo, uerr)
	}
}

// 账户状态（C4 AccountEntry.state）。
const (
	accountActive        = "active"
	accountExpired       = "expired"
	accountQuotaExceeded = "quota_exceeded"
	accountDisabled      = "disabled"
)

// accountState 是账户状态的唯一计算处：停用 → disabled；非 staff 且到期（或从未开通）→ expired；
// 本周期用尽 → quota_exceeded；否则 active。
func accountState(u *User, p TrafficPeriod, now time.Time) string {
	switch {
	case !u.Status:
		return accountDisabled
	case !u.IsStaff && (u.ExpireAt.IsZero() || !now.Before(u.ExpireAt)):
		return accountExpired
	case p.Exceeded():
		return accountQuotaExceeded
	}
	return accountActive
}

// accountExpireUnix 是下发给节点的到期时间：staff 0（不限）；非 staff 从未开通时取 1（已过期），
// 不能用 0，否则节点会当作不限期。
func accountExpireUnix(u *User) int64 {
	switch {
	case u.IsStaff:
		return 0
	case u.ExpireAt.IsZero() || u.ExpireAt.Unix() <= 0:
		return 1
	}
	return u.ExpireAt.Unix()
}

// TrafficView 是用户/管理接口 GET /api/v1/users/{id}/traffic/ 的返回。
type TrafficView struct {
	UserID      uint64 `json:"user_id"`
	PeriodStart int64  `json:"period_start"` // Unix 秒
	PeriodEnd   int64  `json:"period_end"`   // Unix 秒，= 账户到期；0 = 不限（staff）或从未开通
	UsedBytes   int64  `json:"used_bytes"`
	LimitBytes  int64  `json:"limit_bytes"` // -1 不限
	State       string `json:"state"`
}

func newTrafficView(u *User, p TrafficPeriod, now time.Time) *TrafficView {
	end := accountExpireUnix(u)
	if end == 1 {
		end = 0
	}
	return &TrafficView{UserID: u.ID, PeriodStart: p.PeriodStart.Unix(), PeriodEnd: end,
		UsedBytes: p.UsedBytes, LimitBytes: p.LimitBytes, State: accountState(u, p, now)}
}
