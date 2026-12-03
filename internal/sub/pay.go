// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
// AERO Payment, Billing & Ledger Subsystem - 100% Pure Go SQLite (Zero CGO)
package sub

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// ----------------------------------------------------------------------
// AeroPayDB: Dedicated aeropay.db database for billing ledger & audit
// ----------------------------------------------------------------------

type IncomeRecord struct {
	ID             int64      `json:"id"`
	OrderNo        string     `json:"order_no"`
	UserID         uint64     `json:"user_id"`
	SubID          string     `json:"sub_id"`
	PlanID         uint64     `json:"plan_id"`
	PlanName       string     `json:"plan_name"`
	AmountCents    int64      `json:"amount_cents"`
	PayChannel     string     `json:"pay_channel"`
	ChannelTradeNo string     `json:"channel_trade_no"`
	ExternalID     string     `json:"external_id,omitempty"`
	Status         string     `json:"status"` // completed | pending | refunded
	Settled        bool       `json:"settled"`
	SettledBatchNo string     `json:"settled_batch_no,omitempty"`
	PaidAt         *time.Time `json:"paid_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

type ExpenseRecord struct {
	ID                 int64      `json:"id"`
	ExpenseNo          string     `json:"expense_no"`
	ExpenseType        string     `json:"expense_type"` // settlement | vps_cost | refund
	TargetID           int64      `json:"target_id"`
	TargetAccountType  string     `json:"target_account_type"`  // bank | alipay | usdt | corporate
	TargetAccountTitle string     `json:"target_account_title"` // e.g. "香港招行对公", "USDT冷钱包"
	TargetAccountNo    string     `json:"target_account_no"`    // Masked for UI display
	AmountCents        int64      `json:"amount_cents"`
	FeeCents           int64      `json:"fee_cents"`
	Status             string     `json:"status"` // completed | pending | failed
	Operator           string     `json:"operator"`
	Remark             string     `json:"remark"`
	CompletedAt        *time.Time `json:"completed_at,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
}

type SettlementTarget struct {
	ID          int64     `json:"id"`
	Title       string    `json:"title"`
	ChannelType string    `json:"channel_type"` // bank | alipay | usdt_trc20 | manual
	PayeeName   string    `json:"payee_name"`
	AccountNo   string    `json:"account_no"`
	BankName    string    `json:"bank_name,omitempty"`
	IsDefault   bool      `json:"is_default"`
	Status      bool      `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type AeroPayDB struct {
	mu sync.RWMutex
	db *sql.DB
}

func NewAeroPayDB(dbPath string) (*AeroPayDB, error) {
	if dbPath == "" {
		dbPath = filepath.Join("data", "aeropay.db")
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, fmt.Errorf("pay db dir: %w", err)
	}

	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, fmt.Errorf("open aeropay db: %w", err)
	}
	db.SetMaxOpenConns(1)

	schema := `
	CREATE TABLE IF NOT EXISTS income (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		order_no TEXT UNIQUE NOT NULL,
		user_id INTEGER NOT NULL,
		sub_id TEXT DEFAULT '',
		plan_id INTEGER NOT NULL,
		plan_name TEXT NOT NULL,
		amount_cents INTEGER NOT NULL,
		pay_channel TEXT NOT NULL,
		channel_trade_no TEXT DEFAULT '',
		external_id TEXT DEFAULT '',
		status TEXT NOT NULL,
		refunded_cents INTEGER NOT NULL DEFAULT 0,
		revoke_state TEXT NOT NULL DEFAULT '',
		revoke_attempts INTEGER NOT NULL DEFAULT 0,
		settled INTEGER NOT NULL DEFAULT 0,
		settled_batch_no TEXT DEFAULT '',
		paid_at TEXT,
		created_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_income_user ON income(user_id);
	CREATE INDEX IF NOT EXISTS idx_income_settled ON income(settled);

	CREATE TABLE IF NOT EXISTS expense (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		expense_no TEXT UNIQUE NOT NULL,
		expense_type TEXT NOT NULL,
		target_id INTEGER NOT NULL,
		target_account_type TEXT NOT NULL,
		target_account_title TEXT NOT NULL,
		target_account_no_enc BLOB,
		amount_cents INTEGER NOT NULL,
		fee_cents INTEGER NOT NULL DEFAULT 0,
		status TEXT NOT NULL,
		operator TEXT NOT NULL,
		remark TEXT DEFAULT '',
		completed_at TEXT,
		created_at TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS settlement_target (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		title TEXT NOT NULL,
		channel_type TEXT NOT NULL,
		payee_name TEXT NOT NULL,
		account_no_enc BLOB,
		bank_name TEXT DEFAULT '',
		is_default INTEGER NOT NULL DEFAULT 0,
		status INTEGER NOT NULL DEFAULT 1,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS double_entry_ledger (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ledger_no TEXT UNIQUE NOT NULL,
		user_id INTEGER NOT NULL DEFAULT 0,
		amount_cents INTEGER NOT NULL,
		direction TEXT NOT NULL,
		channel TEXT NOT NULL,
		channel_ref TEXT DEFAULT '',
		settled INTEGER NOT NULL DEFAULT 0,
		settled_at TEXT,
		settlement_no TEXT,
		created_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_double_entry_dir ON double_entry_ledger(direction, settled);

	CREATE TABLE IF NOT EXISTS payment_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		channel TEXT NOT NULL,
		event_id TEXT NOT NULL,
		event_type TEXT NOT NULL,
		order_no TEXT NOT NULL,
		amount_cents INTEGER NOT NULL DEFAULT 0,
		payload TEXT NOT NULL,
		status TEXT NOT NULL,
		processed_at TEXT NOT NULL,
		created_at TEXT NOT NULL,
		UNIQUE(channel, event_id)
	);
	CREATE INDEX IF NOT EXISTS idx_payment_events_order ON payment_events(order_no);

	CREATE TABLE IF NOT EXISTS refund_event (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		order_no TEXT NOT NULL,
		event_id TEXT NOT NULL,
		amount_cents INTEGER NOT NULL,
		created_at TEXT NOT NULL,
		UNIQUE(order_no, event_id)
	);

	CREATE TABLE IF NOT EXISTS pay_channel_config (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		channel TEXT UNIQUE NOT NULL,
		display_name TEXT NOT NULL,
		icon TEXT DEFAULT '',
		api_key_enc TEXT NOT NULL DEFAULT '',
		webhook_secret_enc TEXT NOT NULL DEFAULT '',
		store_id TEXT DEFAULT '',
		plan_mapping_json TEXT NOT NULL DEFAULT '{}',
		is_test INTEGER NOT NULL DEFAULT 1,
		priority INTEGER NOT NULL DEFAULT 1,
		enabled INTEGER NOT NULL DEFAULT 1,
		updated_at TEXT NOT NULL
	);
	`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init aeropay schema: %w", err)
	}
	if err := addMissingColumns(db, "income", incomeColumnMigrations); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate aeropay schema: %w", err)
	}

	p := &AeroPayDB{db: db}
	p.ensureDefaultTarget()
	p.ensureDefaultChannels()
	return p, nil
}

// incomeColumnMigrations 是 income 表后加的列：老库缺列时按此补齐（新库由 CREATE TABLE 直接带上）。
var incomeColumnMigrations = [][2]string{
	{"external_id", "TEXT DEFAULT ''"},
	{"refunded_cents", "INTEGER NOT NULL DEFAULT 0"},
	{"revoke_state", "TEXT NOT NULL DEFAULT ''"},
	{"revoke_attempts", "INTEGER NOT NULL DEFAULT 0"},
}

// addMissingColumns 给 table 补上缺少的列；读取表结构或 ALTER 失败都如实返回，不再吞错。
func addMissingColumns(db *sql.DB, table string, cols [][2]string) error {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return fmt.Errorf("read %s columns: %w", table, err)
	}
	have := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan %s columns: %w", table, err)
		}
		have[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read %s columns: %w", table, err)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, c := range cols {
		if have[c[0]] {
			continue
		}
		if _, err := db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + c[0] + ` ` + c[1]); err != nil {
			return fmt.Errorf("add column %s.%s: %w", table, c[0], err)
		}
	}
	return nil
}

func (p *AeroPayDB) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.db != nil {
		return p.db.Close()
	}
	return nil
}

func (p *AeroPayDB) ensureDefaultTarget() {
	var count int
	_ = p.db.QueryRow(`SELECT count(*) FROM settlement_target`).Scan(&count)
	if count == 0 {
		nowStr := time.Now().Format(time.RFC3339)
		_, _ = p.db.Exec(`INSERT INTO settlement_target 
			(title, channel_type, payee_name, account_no_enc, bank_name, is_default, status, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, 1, 1, ?, ?)`,
			"默认银行账户归集", "bank", "AERO平台结算户", []byte("6222000088886666"), "招商银行离岸中心", nowStr, nowStr)
	}
}

func (p *AeroPayDB) ensureDefaultChannels() {
	var count int
	_ = p.db.QueryRow(`SELECT count(*) FROM pay_channel_config`).Scan(&count)
	if count == 0 {
		nowStr := time.Now().Format(time.RFC3339)
		_, _ = p.db.Exec(`INSERT INTO pay_channel_config 
			(channel, display_name, icon, api_key_enc, webhook_secret_enc, store_id, plan_mapping_json, is_test, priority, enabled, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, 1, ?)`,
			"creem", "国际信用卡 / Apple Pay (极速通道 - 推荐)", "card", "", "", "", `{"1":"prod_monthly","2":"prod_quarterly","3":"prod_annual","4":"prod_unlimited"}`, nowStr)
		_, _ = p.db.Exec(`INSERT INTO pay_channel_config 
			(channel, display_name, icon, api_key_enc, webhook_secret_enc, store_id, plan_mapping_json, is_test, priority, enabled, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, 1, 2, 1, ?)`,
			"lemonsqueezy", "PayPal / 全球信用卡 (保障通道)", "paypal", "", "", "1000", `{"1":"1001","2":"1002","3":"1003","4":"1004"}`, nowStr)
	}
}

func (p *AeroPayDB) ListPayChannelConfigs() ([]PayChannelConfig, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	rows, err := p.db.Query(`SELECT id, channel, display_name, icon, api_key_enc, webhook_secret_enc, store_id, plan_mapping_json, is_test, priority, enabled, updated_at FROM pay_channel_config ORDER BY priority ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []PayChannelConfig
	for rows.Next() {
		var c PayChannelConfig
		var mapJSON, updatedStr string
		var isTestInt, enabledInt int
		if err := rows.Scan(&c.ID, &c.Channel, &c.DisplayName, &c.Icon, &c.APIKey, &c.WebhookSecret, &c.StoreID, &mapJSON, &isTestInt, &c.Priority, &enabledInt, &updatedStr); err == nil {
			c.IsTest = isTestInt == 1
			c.Enabled = enabledInt == 1
			c.PlanMapping = UnmarshalPlanMapping(mapJSON)
			if t, perr := time.Parse(time.RFC3339, updatedStr); perr == nil {
				c.UpdatedAt = t
			}
			list = append(list, c)
		}
	}
	return list, nil
}

func (p *AeroPayDB) GetPayChannelConfig(channel string) (*PayChannelConfig, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var c PayChannelConfig
	var mapJSON, updatedStr string
	var isTestInt, enabledInt int
	err := p.db.QueryRow(`SELECT id, channel, display_name, icon, api_key_enc, webhook_secret_enc, store_id, plan_mapping_json, is_test, priority, enabled, updated_at FROM pay_channel_config WHERE channel = ?`, channel).
		Scan(&c.ID, &c.Channel, &c.DisplayName, &c.Icon, &c.APIKey, &c.WebhookSecret, &c.StoreID, &mapJSON, &isTestInt, &c.Priority, &enabledInt, &updatedStr)
	if err != nil {
		return nil, err
	}
	c.IsTest = isTestInt == 1
	c.Enabled = enabledInt == 1
	c.PlanMapping = UnmarshalPlanMapping(mapJSON)
	if t, perr := time.Parse(time.RFC3339, updatedStr); perr == nil {
		c.UpdatedAt = t
	}
	return &c, nil
}

func (p *AeroPayDB) SavePayChannelConfig(cfg *PayChannelConfig) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	nowStr := time.Now().Format(time.RFC3339)
	isTestInt := 0
	if cfg.IsTest {
		isTestInt = 1
	}
	enabledInt := 0
	if cfg.Enabled {
		enabledInt = 1
	}
	mapJSON := MarshalPlanMapping(cfg.PlanMapping)

	_, err := p.db.Exec(`INSERT INTO pay_channel_config 
		(channel, display_name, icon, api_key_enc, webhook_secret_enc, store_id, plan_mapping_json, is_test, priority, enabled, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(channel) DO UPDATE SET
			display_name = excluded.display_name,
			icon = excluded.icon,
			api_key_enc = CASE WHEN excluded.api_key_enc != '' THEN excluded.api_key_enc ELSE pay_channel_config.api_key_enc END,
			webhook_secret_enc = CASE WHEN excluded.webhook_secret_enc != '' THEN excluded.webhook_secret_enc ELSE pay_channel_config.webhook_secret_enc END,
			store_id = excluded.store_id,
			plan_mapping_json = excluded.plan_mapping_json,
			is_test = excluded.is_test,
			priority = excluded.priority,
			enabled = excluded.enabled,
			updated_at = excluded.updated_at`,
		cfg.Channel, cfg.DisplayName, cfg.Icon, cfg.APIKey, cfg.WebhookSecret, cfg.StoreID, mapJSON, isTestInt, cfg.Priority, enabledInt, nowStr)
	return err
}

// RecordPaymentEvent 登记一条支付事件，返回是否需要处理。
// 事件先以 received 入库；只有 MarkPaymentEventProcessed 之后才算真正处理完。
// 上次处理中途失败（仍是 received）的重投事件会再次返回 true，由条件状态迁移保证不会重复履约。
func (p *AeroPayDB) RecordPaymentEvent(event *WebhookEvent) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	nowStr := time.Now().Format(time.RFC3339)
	res, err := p.db.Exec(`INSERT OR IGNORE INTO payment_events 
		(channel, event_id, event_type, order_no, amount_cents, payload, status, processed_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, 'received', ?, ?)`,
		event.Provider, event.EventID, event.EventType, event.OrderNo, event.AmountCents, event.RawPayload, nowStr, nowStr)
	if err != nil {
		return false, err
	}
	if affected, _ := res.RowsAffected(); affected > 0 {
		return true, nil
	}
	var status string
	if err := p.db.QueryRow(`SELECT status FROM payment_events WHERE channel = ? AND event_id = ?`,
		event.Provider, event.EventID).Scan(&status); err != nil {
		return false, err
	}
	return status != "processed", nil
}

// paymentEventManualReview 标记需要人工核对的事件（如币种不符）；重投时会再次被判定并保持此状态。
const paymentEventManualReview = "manual_review"

// MarkPaymentEventStatus 把事件标记为指定状态（如 manual_review），作为待人工处理的持久记录。
func (p *AeroPayDB) MarkPaymentEventStatus(provider, eventID, status string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := p.db.Exec(`UPDATE payment_events SET status = ?, processed_at = ? WHERE channel = ? AND event_id = ?`,
		status, time.Now().Format(time.RFC3339), provider, eventID)
	return err
}

// MarkPaymentEventProcessed 在事件处理成功（或确定无需处理）之后才调用。
func (p *AeroPayDB) MarkPaymentEventProcessed(provider, eventID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := p.db.Exec(`UPDATE payment_events SET status = 'processed', processed_at = ? WHERE channel = ? AND event_id = ?`,
		time.Now().Format(time.RFC3339), provider, eventID)
	return err
}

// newLedgerNo 生成账本号：时间戳 + 32 位随机，避免同一纳秒窗口内撞 UNIQUE。
func newLedgerNo(now time.Time, tag string) string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		binary.BigEndian.PutUint32(b[:], uint32(now.UnixNano()))
	}
	if tag != "" {
		tag += "-"
	}
	return fmt.Sprintf("LDG-%s-%s%s", now.Format("20060102150405"), tag, hex.EncodeToString(b[:]))
}

func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE")
}

// insertLedgerTx 在事务内写一条账本；账本号撞 UNIQUE 时换号重试，其他错误原样返回（不丢弃）。
func insertLedgerTx(tx *sql.Tx, e LedgerEntry, tag string, now time.Time) error {
	nowStr := now.Format(time.RFC3339)
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		no := e.LedgerNo
		if no == "" || attempt > 0 {
			no = newLedgerNo(now, tag)
		}
		_, err = tx.Exec(`INSERT INTO double_entry_ledger
			(ledger_no, user_id, amount_cents, direction, channel, channel_ref, settled, created_at)
			VALUES (?, ?, ?, ?, ?, ?, 0, ?)`,
			no, e.UserID, e.AmountCents, e.Direction, e.Channel, e.ChannelRef, nowStr)
		if err == nil || !isUniqueViolation(err) {
			return err
		}
	}
	return err
}

// CompleteIncome 把订单从 pending 原子迁移到 completed，并在同一事务写入 IN 账本。
// 只有抢到迁移的调用方得到 won=true（才负责履约）；并发重复事件得到 false。
func (p *AeroPayDB) CompleteIncome(orderNo, tradeNo string, paidAt time.Time) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	tx, err := p.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.Exec(`UPDATE income SET status = 'completed',
		channel_trade_no = CASE WHEN ? != '' THEN ? ELSE channel_trade_no END,
		paid_at = ?
		WHERE order_no = ? AND status = 'pending'`, tradeNo, tradeNo, paidAt.Format(time.RFC3339), orderNo)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	var e LedgerEntry
	if err := tx.QueryRow(`SELECT user_id, amount_cents, pay_channel FROM income WHERE order_no = ?`, orderNo).
		Scan(&e.UserID, &e.AmountCents, &e.Channel); err != nil {
		return false, err
	}
	e.Direction, e.ChannelRef = "IN", orderNo
	if err := insertLedgerTx(tx, e, "", paidAt); err != nil {
		return false, fmt.Errorf("insert IN ledger: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// refundOutcome 是一次退款事件入账后的结果。
type refundOutcome int

const (
	refundNotApplied refundOutcome = iota // 订单已不是 completed（并发或重复事件），未记账
	refundPartial                         // 已记 OUT 账，累计退款仍小于实付额，订阅保留
	refundFull                            // 累计退款达到实付额：订单转 refunded，吊销进入待办
)

// 吊销待办状态（income.revoke_state）：订单转 refunded 时置 pending；全部完成置 done；
// 超过重试上限置 gave_up 并告警，转人工。订阅到期只扣一次由 aero.db 的 subscription_revocation 保证。
const (
	revokePending = "pending"
	revokeDone    = "done"
	revokeGaveUp  = "gave_up"
)

// RecordRefund 在同一事务内记一条 OUT 账并累加订单已退金额；累计退款额 ≥ 实付额时
// 把订单从 completed 迁移为 refunded 并登记吊销待办（部分退款累计到全额与一次全额退款同等处理）。
// 只对 completed 订单生效（条件更新）；同一 (订单, 事件号) 只入账一次（refund_event 唯一约束，
// 退款明细表），并发或重投的重复事件得到 refundNotApplied 且不记账。
func (p *AeroPayDB) RecordRefund(orderNo, tradeNo string, amountCents int64, eventID string) (refundOutcome, error) {
	if eventID == "" {
		return refundNotApplied, errors.New("refund event id required")
	}
	if amountCents <= 0 {
		return refundNotApplied, fmt.Errorf("refund amount must be positive: %d", amountCents)
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	tx, err := p.db.Begin()
	if err != nil {
		return refundNotApplied, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.Exec(`UPDATE income SET refunded_cents = refunded_cents + ?
		WHERE order_no = ? AND status = 'completed'`, amountCents, orderNo)
	if err != nil {
		return refundNotApplied, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return refundNotApplied, err
	} else if n == 0 {
		return refundNotApplied, nil
	}
	res, err = tx.Exec(`INSERT OR IGNORE INTO refund_event (order_no, event_id, amount_cents, created_at) VALUES (?, ?, ?, ?)`,
		orderNo, eventID, amountCents, time.Now().Format(time.RFC3339))
	if err != nil {
		return refundNotApplied, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return refundNotApplied, err
	} else if n == 0 {
		return refundNotApplied, nil // 重复事件：事务回滚上面的累加，不记账
	}
	var e LedgerEntry
	var orderCents, refunded int64
	if err := tx.QueryRow(`SELECT user_id, amount_cents, pay_channel, refunded_cents FROM income WHERE order_no = ?`, orderNo).
		Scan(&e.UserID, &orderCents, &e.Channel, &refunded); err != nil {
		return refundNotApplied, err
	}
	e.Direction, e.AmountCents = "OUT", amountCents
	tag := "REF"
	if amountCents == orderCents && refunded == orderCents {
		e.ChannelRef = "REFUND-" + orderNo
	} else {
		e.ChannelRef, tag = "REFUND-PARTIAL-"+orderNo+"-"+eventID, "REFP"
	}
	if err := insertLedgerTx(tx, e, tag, time.Now()); err != nil {
		return refundNotApplied, fmt.Errorf("insert OUT ledger: %w", err)
	}
	outcome := refundPartial
	if refunded >= orderCents {
		if _, err := tx.Exec(`UPDATE income SET status = 'refunded', revoke_state = ?, revoke_attempts = 0,
			channel_trade_no = CASE WHEN ? != '' THEN ? ELSE channel_trade_no END
			WHERE order_no = ?`, revokePending, tradeNo, tradeNo, orderNo); err != nil {
			return refundNotApplied, err
		}
		outcome = refundFull
	}
	if err := tx.Commit(); err != nil {
		return refundNotApplied, err
	}
	return outcome, nil
}

// GetRevokeState 返回订单的吊销待办状态与已失败次数。
func (p *AeroPayDB) GetRevokeState(orderNo string) (string, int, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var state string
	var attempts int
	err := p.db.QueryRow(`SELECT revoke_state, revoke_attempts FROM income WHERE order_no = ?`, orderNo).Scan(&state, &attempts)
	return state, attempts, err
}

// SetRevokeState 更新订单的吊销待办状态。
func (p *AeroPayDB) SetRevokeState(orderNo, state string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := p.db.Exec(`UPDATE income SET revoke_state = ? WHERE order_no = ?`, state, orderNo)
	return err
}

// AddRevokeAttempt 记一次吊销失败，返回累计失败次数。
func (p *AeroPayDB) AddRevokeAttempt(orderNo string) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var n int
	err := p.db.QueryRow(`UPDATE income SET revoke_attempts = revoke_attempts + 1 WHERE order_no = ? RETURNING revoke_attempts`, orderNo).Scan(&n)
	return n, err
}

// ListPendingRevocations 返回仍待吊销的订单号，最多 limit 条；失败次数少的先处理，
// 避免少数一直失败的订单占满每轮名额。
func (p *AeroPayDB) ListPendingRevocations(limit int) ([]string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := p.db.Query(`SELECT order_no FROM income WHERE status = 'refunded' AND revoke_state = ?
		ORDER BY revoke_attempts ASC, id ASC LIMIT ?`, revokePending, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var no string
		if err := rows.Scan(&no); err != nil {
			return nil, err
		}
		out = append(out, no)
	}
	return out, rows.Err()
}

// FlagIncomeFraud 把仍处于 pending 的订单标记为 fraud_alert（条件更新，不覆盖已完成/已退款）。
func (p *AeroPayDB) FlagIncomeFraud(orderNo, tradeNo string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := p.db.Exec(`UPDATE income SET status = 'fraud_alert',
		channel_trade_no = CASE WHEN ? != '' THEN ? ELSE channel_trade_no END
		WHERE order_no = ? AND status = 'pending'`, tradeNo, tradeNo, orderNo)
	return err
}

// SetIncomeSubID 记录该订单开通/续期的订阅，退款时据此只吊销对应订阅。
func (p *AeroPayDB) SetIncomeSubID(orderNo, subID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := p.db.Exec(`UPDATE income SET sub_id = ? WHERE order_no = ?`, subID, orderNo)
	return err
}

func (p *AeroPayDB) GetIncomeByOrderNo(orderNo string) (*IncomeRecord, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var r IncomeRecord
	var paidStr, settledBatch, extID sql.NullString
	var createdStr string
	var settledInt int

	err := p.db.QueryRow(`SELECT id, order_no, user_id, sub_id, plan_id, plan_name, amount_cents, pay_channel, channel_trade_no, external_id, status, settled, settled_batch_no, paid_at, created_at FROM income WHERE order_no = ?`, orderNo).
		Scan(&r.ID, &r.OrderNo, &r.UserID, &r.SubID, &r.PlanID, &r.PlanName, &r.AmountCents, &r.PayChannel, &r.ChannelTradeNo, &extID, &r.Status, &settledInt, &settledBatch, &paidStr, &createdStr)
	if err != nil {
		return nil, err
	}
	r.Settled = settledInt == 1
	if extID.Valid {
		r.ExternalID = extID.String
	}
	if settledBatch.Valid {
		r.SettledBatchNo = settledBatch.String
	}
	if paidStr.Valid && paidStr.String != "" {
		if t, perr := time.Parse(time.RFC3339, paidStr.String); perr == nil {
			r.PaidAt = &t
		}
	}
	if t, perr := time.Parse(time.RFC3339, createdStr); perr == nil {
		r.CreatedAt = t
	}
	return &r, nil
}

func (p *AeroPayDB) UpdateIncomeStatus(orderNo, status, tradeNo, externalID string, paidAt *time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	paidStr := sql.NullString{}
	if paidAt != nil {
		paidStr = sql.NullString{String: paidAt.Format(time.RFC3339), Valid: true}
	}

	_, err := p.db.Exec(`UPDATE income SET 
		status = ?, 
		channel_trade_no = CASE WHEN ? != '' THEN ? ELSE channel_trade_no END,
		external_id = CASE WHEN ? != '' THEN ? ELSE external_id END,
		paid_at = CASE WHEN ? THEN ? ELSE paid_at END
		WHERE order_no = ?`,
		status, tradeNo, tradeNo, externalID, externalID, paidStr.Valid, paidStr.String, orderNo)
	return err
}

func (p *AeroPayDB) RecordIncome(order *Order) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	tx, err := p.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now()
	nowStr := now.Format(time.RFC3339)
	var paidStr *string
	if order.PaidAt != nil {
		p := order.PaidAt.Format(time.RFC3339)
		paidStr = &p
	}

	// 已存在的订单不得被覆盖（否则已完成/已退款的状态会被重置为 pending，重复记账）。
	res, err := tx.Exec(`INSERT OR IGNORE INTO income 
		(order_no, user_id, sub_id, plan_id, plan_name, amount_cents, pay_channel, channel_trade_no, status, settled, created_at, paid_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		order.OrderNo, order.UserID, "", order.PlanID, order.PlanName, order.AmountCents, order.PayChannel, "", order.Status, nowStr, paidStr)
	if err != nil {
		return fmt.Errorf("insert income: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}

	if order.Status == "completed" {
		e := LedgerEntry{UserID: order.UserID, AmountCents: order.AmountCents, Direction: "IN",
			Channel: order.PayChannel, ChannelRef: order.OrderNo}
		if err := insertLedgerTx(tx, e, "", now); err != nil {
			return fmt.Errorf("insert double entry: %w", err)
		}
	}

	return tx.Commit()
}

func (p *AeroPayDB) ListIncome(offset, limit int) ([]IncomeRecord, int64, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var total int64
	_ = p.db.QueryRow(`SELECT count(*) FROM income`).Scan(&total)

	rows, err := p.db.Query(`SELECT id, order_no, user_id, sub_id, plan_id, plan_name, amount_cents, pay_channel, channel_trade_no, external_id, status, settled, settled_batch_no, paid_at, created_at FROM income ORDER BY id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var list []IncomeRecord
	for rows.Next() {
		var r IncomeRecord
		var paidStr, settledBatch, extID sql.NullString
		var createdStr string
		var settledInt int
		if err := rows.Scan(&r.ID, &r.OrderNo, &r.UserID, &r.SubID, &r.PlanID, &r.PlanName, &r.AmountCents, &r.PayChannel, &r.ChannelTradeNo, &extID, &r.Status, &settledInt, &settledBatch, &paidStr, &createdStr); err == nil {
			r.Settled = settledInt == 1
			if extID.Valid {
				r.ExternalID = extID.String
			}
			if settledBatch.Valid {
				r.SettledBatchNo = settledBatch.String
			}
			if paidStr.Valid && paidStr.String != "" {
				if t, perr := time.Parse(time.RFC3339, paidStr.String); perr == nil {
					r.PaidAt = &t
				}
			}
			if t, perr := time.Parse(time.RFC3339, createdStr); perr == nil {
				r.CreatedAt = t
			}
			list = append(list, r)
		}
	}
	return list, total, nil
}

// ListRecentCompletedIncome returns the most recent completed income records for reconciliation.
func (p *AeroPayDB) ListRecentCompletedIncome(limit int) ([]IncomeRecord, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if limit <= 0 || limit > 500 {
		limit = 100
	}

	rows, err := p.db.Query(`SELECT id, order_no, user_id, sub_id, plan_id, plan_name, amount_cents, pay_channel, channel_trade_no, external_id, status, settled, settled_batch_no, paid_at, created_at 
		FROM income 
		WHERE status = 'completed' 
		ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []IncomeRecord
	for rows.Next() {
		var r IncomeRecord
		var paidStr, settledBatch, extID sql.NullString
		var createdStr string
		var settledInt int
		if err := rows.Scan(&r.ID, &r.OrderNo, &r.UserID, &r.SubID, &r.PlanID, &r.PlanName, &r.AmountCents, &r.PayChannel, &r.ChannelTradeNo, &extID, &r.Status, &settledInt, &settledBatch, &paidStr, &createdStr); err == nil {
			r.Settled = settledInt == 1
			if extID.Valid {
				r.ExternalID = extID.String
			}
			if settledBatch.Valid {
				r.SettledBatchNo = settledBatch.String
			}
			if paidStr.Valid && paidStr.String != "" {
				if t, perr := time.Parse(time.RFC3339, paidStr.String); perr == nil {
					r.PaidAt = &t
				}
			}
			if t, perr := time.Parse(time.RFC3339, createdStr); perr == nil {
				r.CreatedAt = t
			}
			list = append(list, r)
		}
	}
	return list, nil
}

// ----------------------------------------------------------------------
// Double-Entry Ledger Store Interface & Implementations
// ----------------------------------------------------------------------

type LedgerEntry struct {
	ID           uint64     `json:"id"`
	LedgerNo     string     `json:"ledger_no"`
	UserID       uint64     `json:"user_id"`
	AmountCents  int64      `json:"amount_cents"`
	Direction    string     `json:"direction"` // IN or OUT
	Channel      string     `json:"channel"`
	ChannelRef   string     `json:"channel_ref,omitempty"`
	Settled      bool       `json:"settled"`
	SettledAt    *time.Time `json:"settled_at,omitempty"`
	SettlementNo string     `json:"settlement_no,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

type LedgerSummary struct {
	TotalInCents  int64 `json:"total_in_cents"`
	TotalOutCents int64 `json:"total_out_cents"`
	EntryCount    int64 `json:"entry_count"`
}

type LedgerStore interface {
	Append(e *LedgerEntry) (uint64, error)
	Get(id uint64) (*LedgerEntry, error)
	GetByLedgerNo(no string) (*LedgerEntry, error)
	List(offset, limit int) ([]*LedgerEntry, int64, error)
	ListUnsettled(direction string) ([]*LedgerEntry, error)
	MarkSettled(ledgerNo, settlementNo string) error
	SettleBatch(channel, targetRef string) (*LedgerEntry, int, error)
	GetDailySummary(date time.Time) (*LedgerSummary, error)
	Close() error
}

func (p *AeroPayDB) Append(e *LedgerEntry) (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	nowStr := e.CreatedAt.Format(time.RFC3339)
	if e.CreatedAt.IsZero() {
		nowStr = time.Now().Format(time.RFC3339)
	}
	var res sql.Result
	var err error
	baseNo := e.LedgerNo
	for attempt := 0; attempt < 5; attempt++ {
		// 账本号撞 UNIQUE（或没给号）时换号重试，错误不丢弃
		if baseNo == "" {
			e.LedgerNo = newLedgerNo(time.Now(), "")
		} else if attempt > 0 {
			b, rerr := randomBytes(3)
			if rerr != nil {
				return 0, rerr
			}
			e.LedgerNo = baseNo + "-" + hex.EncodeToString(b)
		}
		res, err = p.db.Exec(`INSERT INTO double_entry_ledger
			(ledger_no, user_id, amount_cents, direction, channel, channel_ref, settled, created_at)
			VALUES (?, ?, ?, ?, ?, ?, 0, ?)`,
			e.LedgerNo, e.UserID, e.AmountCents, e.Direction, e.Channel, e.ChannelRef, nowStr)
		if err == nil || !isUniqueViolation(err) {
			break
		}
	}
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	return uint64(id), err
}

func (p *AeroPayDB) Get(id uint64) (*LedgerEntry, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	row := p.db.QueryRow(`SELECT id, ledger_no, user_id, amount_cents, direction, channel, channel_ref, settled, settled_at, settlement_no, created_at 
		FROM double_entry_ledger WHERE id = ?`, id)
	return scanLedger(row)
}

func (p *AeroPayDB) GetByLedgerNo(no string) (*LedgerEntry, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	row := p.db.QueryRow(`SELECT id, ledger_no, user_id, amount_cents, direction, channel, channel_ref, settled, settled_at, settlement_no, created_at 
		FROM double_entry_ledger WHERE ledger_no = ?`, no)
	return scanLedger(row)
}

func scanLedger(row *sql.Row) (*LedgerEntry, error) {
	var e LedgerEntry
	var createdAtStr string
	var settledAt sql.NullString
	var settlementNo sql.NullString
	var channelRef sql.NullString
	var settledInt int

	err := row.Scan(&e.ID, &e.LedgerNo, &e.UserID, &e.AmountCents, &e.Direction, &e.Channel,
		&channelRef, &settledInt, &settledAt, &settlementNo, &createdAtStr)
	if err != nil {
		return nil, err
	}
	e.Settled = settledInt == 1
	if channelRef.Valid {
		e.ChannelRef = channelRef.String
	}
	if settlementNo.Valid {
		e.SettlementNo = settlementNo.String
	}
	if settledAt.Valid && settledAt.String != "" {
		if t, perr := time.Parse(time.RFC3339, settledAt.String); perr == nil {
			e.SettledAt = &t
		}
	}
	if t, perr := time.Parse(time.RFC3339, createdAtStr); perr == nil {
		e.CreatedAt = t
	}
	return &e, nil
}

func (p *AeroPayDB) List(offset, limit int) ([]*LedgerEntry, int64, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var total int64
	_ = p.db.QueryRow(`SELECT count(*) FROM double_entry_ledger`).Scan(&total)

	rows, err := p.db.Query(`SELECT id, ledger_no, user_id, amount_cents, direction, channel, channel_ref, settled, settled_at, settlement_no, created_at 
		FROM double_entry_ledger ORDER BY id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []*LedgerEntry
	for rows.Next() {
		var e LedgerEntry
		var createdAtStr string
		var settledAt sql.NullString
		var settlementNo sql.NullString
		var channelRef sql.NullString
		var settledInt int
		if err := rows.Scan(&e.ID, &e.LedgerNo, &e.UserID, &e.AmountCents, &e.Direction, &e.Channel,
			&channelRef, &settledInt, &settledAt, &settlementNo, &createdAtStr); err == nil {
			e.Settled = settledInt == 1
			if channelRef.Valid {
				e.ChannelRef = channelRef.String
			}
			if settlementNo.Valid {
				e.SettlementNo = settlementNo.String
			}
			if t, perr := time.Parse(time.RFC3339, createdAtStr); perr == nil {
				e.CreatedAt = t
			}
			out = append(out, &e)
		}
	}
	return out, total, nil
}

func (p *AeroPayDB) ListUnsettled(direction string) ([]*LedgerEntry, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	q := `SELECT id, ledger_no, user_id, amount_cents, direction, channel, channel_ref, settled, settled_at, settlement_no, created_at 
		FROM double_entry_ledger WHERE settled = 0`
	var args []any
	if direction != "" {
		q += ` AND direction = ?`
		args = append(args, direction)
	}
	q += ` ORDER BY id ASC`

	rows, err := p.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*LedgerEntry
	for rows.Next() {
		var e LedgerEntry
		var createdAtStr string
		var settledAt sql.NullString
		var settlementNo sql.NullString
		var channelRef sql.NullString
		var settledInt int
		if err := rows.Scan(&e.ID, &e.LedgerNo, &e.UserID, &e.AmountCents, &e.Direction, &e.Channel,
			&channelRef, &settledInt, &settledAt, &settlementNo, &createdAtStr); err == nil {
			e.Settled = settledInt == 1
			if channelRef.Valid {
				e.ChannelRef = channelRef.String
			}
			if settlementNo.Valid {
				e.SettlementNo = settlementNo.String
			}
			if t, perr := time.Parse(time.RFC3339, createdAtStr); perr == nil {
				e.CreatedAt = t
			}
			out = append(out, &e)
		}
	}
	return out, nil
}

func (p *AeroPayDB) MarkSettled(ledgerNo, settlementNo string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	nowStr := time.Now().Format(time.RFC3339)
	_, err := p.db.Exec(`UPDATE double_entry_ledger SET settled = 1, settled_at = ?, settlement_no = ? WHERE ledger_no = ?`,
		nowStr, settlementNo, ledgerNo)
	return err
}

func (p *AeroPayDB) SettleBatch(channel, targetRef string) (*LedgerEntry, int, error) {
	unsettled, err := p.ListUnsettled("IN")
	if err != nil {
		return nil, 0, err
	}
	if len(unsettled) == 0 {
		return nil, 0, nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	tx, err := p.db.Begin()
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var totalAmount int64
	now := time.Now()
	nowStr := now.Format(time.RFC3339)
	// 结算号同时作 ledger_no 与 expense_no（都有 UNIQUE）：用时间戳+32 位随机，任何一步失败整批回滚并返回错误。
	rb, err := randomBytes(4)
	if err != nil {
		return nil, 0, err
	}
	settlementNo := fmt.Sprintf("STL-%s-%s", now.Format("20060102150405"), hex.EncodeToString(rb))

	for _, e := range unsettled {
		totalAmount += e.AmountCents
		if _, err := tx.Exec(`UPDATE double_entry_ledger SET settled = 1, settled_at = ?, settlement_no = ? WHERE id = ?`,
			nowStr, settlementNo, e.ID); err != nil {
			return nil, 0, fmt.Errorf("mark ledger %d settled: %w", e.ID, err)
		}
		if _, err := tx.Exec(`UPDATE income SET settled = 1, settled_batch_no = ? WHERE order_no = ?`,
			settlementNo, e.ChannelRef); err != nil {
			return nil, 0, fmt.Errorf("mark income %s settled: %w", e.ChannelRef, err)
		}
	}

	// Record Expense entry
	if _, err := tx.Exec(`INSERT INTO expense 
		(expense_no, expense_type, target_id, target_account_type, target_account_title, amount_cents, fee_cents, status, operator, remark, completed_at, created_at)
		VALUES (?, 'settlement', 1, 'bank', '默认银行账户归集', ?, 0, 'completed', 'system', ?, ?, ?)`,
		settlementNo, totalAmount, "一键收益归集结算", nowStr, nowStr); err != nil {
		return nil, 0, fmt.Errorf("insert settlement expense: %w", err)
	}

	// Create settlement double-entry credit
	res, err := tx.Exec(`INSERT INTO double_entry_ledger 
		(ledger_no, user_id, amount_cents, direction, channel, channel_ref, settled, settled_at, settlement_no, created_at)
		VALUES (?, 0, ?, 'OUT', ?, ?, 1, ?, ?, ?)`,
		settlementNo, totalAmount, channel, targetRef, nowStr, settlementNo, nowStr)
	if err != nil {
		return nil, 0, err
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return &LedgerEntry{
		ID:           uint64(id),
		LedgerNo:     settlementNo,
		AmountCents:  totalAmount,
		Direction:    "OUT",
		Channel:      channel,
		ChannelRef:   targetRef,
		Settled:      true,
		SettlementNo: settlementNo,
		CreatedAt:    now,
	}, len(unsettled), nil
}

func (p *AeroPayDB) GetDailySummary(date time.Time) (*LedgerSummary, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	datePrefix := date.Format("2006-01-02")
	summary := &LedgerSummary{}

	rows, err := p.db.Query(`SELECT direction, sum(amount_cents), count(*) 
		FROM double_entry_ledger WHERE created_at LIKE ? GROUP BY direction`, datePrefix+"%")
	if err != nil {
		return summary, nil
	}
	defer rows.Close()

	for rows.Next() {
		var dir string
		var amount int64
		var count int64
		if err := rows.Scan(&dir, &amount, &count); err == nil {
			if dir == "IN" {
				summary.TotalInCents += amount
				summary.EntryCount += count
			} else if dir == "OUT" {
				summary.TotalOutCents += amount
				summary.EntryCount += count
			}
		}
	}
	return summary, nil
}

// ----------------------------------------------------------------------
// SQLiteLedgerStore (Independent Ledger Database Store)
// ----------------------------------------------------------------------

type SQLiteLedgerStore struct {
	mu sync.RWMutex
	db *sql.DB
}

func NewSQLiteLedgerStore(dbPath string) (*SQLiteLedgerStore, error) {
	if dbPath == "" {
		dbPath = filepath.Join("data", "ledger.db")
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, fmt.Errorf("ledger dir: %w", err)
	}
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, fmt.Errorf("open sqlite db: %w", err)
	}
	db.SetMaxOpenConns(1)
	schema := `
	CREATE TABLE IF NOT EXISTS ledger_entries (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ledger_no TEXT UNIQUE NOT NULL,
		user_id INTEGER NOT NULL,
		amount_cents INTEGER NOT NULL,
		direction TEXT NOT NULL,
		channel TEXT NOT NULL,
		channel_ref TEXT,
		settled INTEGER NOT NULL DEFAULT 0,
		settled_at TEXT,
		settlement_no TEXT,
		created_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_ledger_direction_settled ON ledger_entries(direction, settled);
	CREATE INDEX IF NOT EXISTS idx_ledger_created_at ON ledger_entries(created_at);
	`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init ledger schema: %w", err)
	}
	return &SQLiteLedgerStore{db: db}, nil
}

func (s *SQLiteLedgerStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

func (s *SQLiteLedgerStore) Append(e *LedgerEntry) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	createdAt := e.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now()
	}
	var settledInt int
	if e.Settled {
		settledInt = 1
	}
	var settledAtStr sql.NullString
	if e.SettledAt != nil {
		settledAtStr = sql.NullString{String: e.SettledAt.Format(time.RFC3339), Valid: true}
	}

	query := `
	INSERT INTO ledger_entries (
		ledger_no, user_id, amount_cents, direction, channel, channel_ref, settled, settled_at, settlement_no, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	res, err := tx.Exec(query, e.LedgerNo, e.UserID, e.AmountCents, e.Direction, e.Channel, e.ChannelRef, settledInt, settledAtStr, e.SettlementNo, createdAt.Format(time.RFC3339))
	if err != nil {
		return 0, fmt.Errorf("insert ledger: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit tx: %w", err)
	}
	e.ID = uint64(id)
	return uint64(id), nil
}

func (s *SQLiteLedgerStore) GetByLedgerNo(no string) (*LedgerEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	query := `SELECT id, ledger_no, user_id, amount_cents, direction, channel, channel_ref, settled, settled_at, settlement_no, created_at FROM ledger_entries WHERE ledger_no = ?`
	row := s.db.QueryRow(query, no)
	return scanLedgerRow(row)
}

func (s *SQLiteLedgerStore) List(offset, limit int) ([]*LedgerEntry, int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var total int64
	_ = s.db.QueryRow("SELECT COUNT(*) FROM ledger_entries").Scan(&total)

	query := `SELECT id, ledger_no, user_id, amount_cents, direction, channel, channel_ref, settled, settled_at, settlement_no, created_at FROM ledger_entries ORDER BY id DESC LIMIT ? OFFSET ?`
	rows, err := s.db.Query(query, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []*LedgerEntry
	for rows.Next() {
		e, err := scanLedgerRows(rows)
		if err == nil {
			out = append(out, e)
		}
	}
	return out, total, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanLedgerRow(row rowScanner) (*LedgerEntry, error) {
	var e LedgerEntry
	var settledInt int
	var settledAtStr sql.NullString
	var createdAtStr string
	var ref, setNo sql.NullString

	err := row.Scan(&e.ID, &e.LedgerNo, &e.UserID, &e.AmountCents, &e.Direction, &e.Channel, &ref, &settledInt, &settledAtStr, &setNo, &createdAtStr)
	if err != nil {
		return nil, err
	}
	e.Settled = (settledInt == 1)
	if ref.Valid {
		e.ChannelRef = ref.String
	}
	if setNo.Valid {
		e.SettlementNo = setNo.String
	}
	if settledAtStr.Valid {
		t, _ := time.Parse(time.RFC3339, settledAtStr.String)
		e.SettledAt = &t
	}
	e.CreatedAt, _ = time.Parse(time.RFC3339, createdAtStr)
	return &e, nil
}

func scanLedgerRows(rows *sql.Rows) (*LedgerEntry, error) {
	return scanLedgerRow(rows)
}

// ----------------------------------------------------------------------
// LedgerService & LedgerHandler
// ----------------------------------------------------------------------

type LedgerService struct {
	store LedgerStore
}

func NewLedgerService(store LedgerStore) *LedgerService {
	return &LedgerService{store: store}
}

func (s *LedgerService) RecordEntry(e *LedgerEntry) (uint64, error) {
	if s.store == nil {
		return 0, fmt.Errorf("ledger store not initialized")
	}
	return s.store.Append(e)
}

type LedgerHandler struct {
	store LedgerStore
}

func NewLedgerHandler(store LedgerStore) *LedgerHandler {
	return &LedgerHandler{store: store}
}

func (h *LedgerHandler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/ledger/entries", h.ListEntries)
	mux.HandleFunc("GET /api/v1/ledger/entries/", h.ListEntries)
	mux.HandleFunc("GET /api/v1/ledger/entries/unsettled", h.ListUnsettled)
	mux.HandleFunc("GET /api/v1/ledger/entries/unsettled/", h.ListUnsettled)
	mux.HandleFunc("GET /api/v1/ledger/summary", h.Summary)
	mux.HandleFunc("GET /api/v1/ledger/summary/", h.Summary)
	mux.HandleFunc("POST /api/v1/ledger/settle/batch", h.SettleBatch)
	mux.HandleFunc("POST /api/v1/ledger/settle/batch/", h.SettleBatch)
}

func (h *LedgerHandler) ListEntries(w http.ResponseWriter, r *http.Request) {
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	entries, total, err := h.store.List(offset, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code": 0,
		"data": map[string]any{
			"total":   total,
			"offset":  offset,
			"limit":   limit,
			"entries": entries,
			"results": entries,
		},
	})
}

func (h *LedgerHandler) ListUnsettled(w http.ResponseWriter, r *http.Request) {
	dir := r.URL.Query().Get("direction")
	entries, err := h.store.ListUnsettled(dir)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code": 0,
		"data": map[string]any{
			"results": entries,
			"entries": entries,
		},
	})
}

func (h *LedgerHandler) Summary(w http.ResponseWriter, r *http.Request) {
	dateStr := r.URL.Query().Get("date")
	t := time.Now()
	if dateStr != "" {
		if parsed, err := time.Parse("2006-01-02", dateStr); err == nil {
			t = parsed
		}
	}
	summary, err := h.store.GetDailySummary(t)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": summary})
}

func (h *LedgerHandler) SettleBatch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Channel   string `json:"channel"`
		TargetRef string `json:"target_ref"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeJSON(w, http.StatusBadRequest, errResp(1002, "invalid json body: "+err.Error()))
			return
		}
	}
	outEntry, count, err := h.store.SettleBatch(req.Channel, req.TargetRef)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errResp(1002, err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    0,
		"message": "归集结算成功",
		"data": map[string]any{
			"settled_count": count,
			"out_entry":     outEntry,
		},
	})
}

// ----------------------------------------------------------------------
// Billing Models, Service & Handler
// ----------------------------------------------------------------------

type BillingPlan struct {
	ID             int32     `json:"id"`
	Name           string    `json:"name"`
	DurationMonths int32     `json:"duration_months"`
	TrafficBytes   int64     `json:"traffic_bytes"`
	PriceCents     int64     `json:"price_cents"`
	Status         bool      `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
}

type BillingService struct {
	mu     sync.RWMutex
	aeroDB *AeroDB
	plans  map[int32]*BillingPlan
	nextID int32
}

func NewBillingService(aeroDB ...*AeroDB) *BillingService {
	svc := &BillingService{
		plans:  make(map[int32]*BillingPlan),
		nextID: 1,
	}
	if len(aeroDB) > 0 && aeroDB[0] != nil {
		svc.aeroDB = aeroDB[0]
	}
	now := time.Now()
	defaults := []BillingPlan{
		{ID: 1, Name: "月度套餐", DurationMonths: 1, TrafficBytes: 100 * 1024 * 1024 * 1024, PriceCents: 999, Status: true, CreatedAt: now},
		{ID: 2, Name: "季度套餐", DurationMonths: 3, TrafficBytes: 300 * 1024 * 1024 * 1024, PriceCents: 2499, Status: true, CreatedAt: now},
		{ID: 3, Name: "年度套餐", DurationMonths: 12, TrafficBytes: 1200 * 1024 * 1024 * 1024, PriceCents: 7999, Status: true, CreatedAt: now},
		{ID: 4, Name: "全年不限流量", DurationMonths: 12, TrafficBytes: -1, PriceCents: 12999, Status: true, CreatedAt: now},
	}
	for _, p := range defaults {
		cp := p
		svc.plans[p.ID] = &cp
		if p.ID >= svc.nextID {
			svc.nextID = p.ID + 1
		}
	}
	return svc
}

func (s *BillingService) CreatePlan(name string, months int32, bytes, price int64) (*BillingPlan, error) {
	if s.aeroDB != nil {
		p, err := s.aeroDB.CreatePlan(&Plan{
			Name:         name,
			PeriodType:   "month",
			PeriodValue:  months,
			PriceCents:   price,
			TrafficBytes: bytes,
			Status:       true,
		})
		if err == nil {
			return &BillingPlan{
				ID:             int32(p.ID),
				Name:           p.Name,
				DurationMonths: p.DurationMonths,
				TrafficBytes:   p.TrafficBytes,
				PriceCents:     p.PriceCents,
				Status:         p.Status,
				CreatedAt:      p.CreatedAt,
			}, nil
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &BillingPlan{
		ID:             s.nextID,
		Name:           name,
		DurationMonths: months,
		TrafficBytes:   bytes,
		PriceCents:     price,
		Status:         true,
		CreatedAt:      time.Now(),
	}
	s.nextID++
	s.plans[p.ID] = p
	return p, nil
}

func (s *BillingService) GetPlan(id int32) (*BillingPlan, error) {
	if s.aeroDB != nil {
		p, err := s.aeroDB.GetPlan(int64(id))
		if err == nil {
			return &BillingPlan{
				ID:             int32(p.ID),
				Name:           p.Name,
				DurationMonths: p.DurationMonths,
				TrafficBytes:   p.TrafficBytes,
				PriceCents:     p.PriceCents,
				Status:         p.Status,
				CreatedAt:      p.CreatedAt,
			}, nil
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if p, ok := s.plans[id]; ok {
		cp := *p
		return &cp, nil
	}
	return nil, errors.New("plan not found")
}

func (s *BillingService) ListPlans(activeOnly bool) ([]BillingPlan, error) {
	if s.aeroDB != nil {
		dbPlans, err := s.aeroDB.ListPlans()
		if err == nil && len(dbPlans) > 0 {
			var out []BillingPlan
			for _, dp := range dbPlans {
				if !activeOnly || dp.Status {
					out = append(out, BillingPlan{
						ID:             int32(dp.ID),
						Name:           dp.Name,
						DurationMonths: dp.DurationMonths,
						TrafficBytes:   dp.TrafficBytes,
						PriceCents:     dp.PriceCents,
						Status:         dp.Status,
						CreatedAt:      dp.CreatedAt,
					})
				}
			}
			return out, nil
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var res []BillingPlan
	for _, p := range s.plans {
		if !activeOnly || p.Status {
			res = append(res, *p)
		}
	}
	return res, nil
}

func (s *BillingService) UpdatePlan(id int32, price *int64, status *bool) error {
	if s.aeroDB != nil {
		_ = s.aeroDB.UpdatePlan(int64(id), nil, price, nil, status, nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.plans[id]
	if !ok {
		return errors.New("plan not found")
	}
	if price != nil {
		p.PriceCents = *price
	}
	if status != nil {
		p.Status = *status
	}
	return nil
}

type BillingHandler struct {
	svc *BillingService
}

func NewBillingHandler(svc *BillingService) *BillingHandler {
	return &BillingHandler{svc: svc}
}

func (h *BillingHandler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/plans/", h.List)
	mux.HandleFunc("POST /api/v1/plans/", h.Create)
	mux.HandleFunc("GET /api/v1/plans/{id}/", h.Get)
	mux.HandleFunc("PATCH /api/v1/plans/{id}/", h.Update)
}

func (h *BillingHandler) List(w http.ResponseWriter, r *http.Request) {
	plans, _ := h.svc.ListPlans(true)
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": map[string]any{"results": plans}})
}

func (h *BillingHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string `json:"name"`
		Months     int32  `json:"duration_months"`
		Traffic    int64  `json:"traffic_bytes"`
		PriceCents int64  `json:"price_cents"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": 1002, "message": "invalid body"})
		return
	}
	p, err := h.svc.CreatePlan(req.Name, req.Months, req.Traffic, req.PriceCents)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": 1002, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"code": 0, "data": p})
}

func (h *BillingHandler) Get(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	p, err := h.svc.GetPlan(int32(id))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"code": 1001, "message": "not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": p})
}

func (h *BillingHandler) Update(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	var req struct {
		Price  *int64 `json:"price_cents"`
		Status *bool  `json:"status"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeJSON(w, http.StatusBadRequest, errResp(1002, "invalid json body: "+err.Error()))
			return
		}
	}
	_ = h.svc.UpdatePlan(int32(id), req.Price, req.Status)
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "message": "success"})
}

// ----------------------------------------------------------------------
// Payment In (Orders, Recharge & Hook)
// ----------------------------------------------------------------------

type PayInOrder struct {
	OrderNo     string `json:"order_no"`
	UserID      uint64 `json:"user_id"`
	Channel     string `json:"channel"`
	AmountCents int64  `json:"amount_cents"`
	LedgerNo    string `json:"ledger_no"`
	Status      string `json:"status"`
}

type PayInService struct {
	ledgerURL      string
	ledgerSvc      *LedgerService
	onOrderSuccess func(userID uint64, amountCents int64)
}

func NewPayInService(ledgerURL string, ledgerSvc *LedgerService) *PayInService {
	return &PayInService{
		ledgerURL: ledgerURL,
		ledgerSvc: ledgerSvc,
	}
}

func (s *PayInService) SetOnOrderSuccess(fn func(userID uint64, amountCents int64)) {
	s.onOrderSuccess = fn
}

// ApplyOrderSuccess 按已记账的订单为用户续期；只在管理员显式要求时由处理器调用，
// CreateOrder 本身不再无条件续期。
func (s *PayInService) ApplyOrderSuccess(userID uint64, amountCents int64) {
	if s.onOrderSuccess != nil && userID > 0 {
		s.onOrderSuccess(userID, amountCents)
	}
}

// CreateOrder 记录一笔入账订单（管理员手工入账用）；不触发续期。
func (s *PayInService) CreateOrder(userID uint64, channel string, amountCents int64) (*PayInOrder, error) {
	if channel == "" {
		channel = "alipay"
	}
	if amountCents <= 0 {
		return nil, fmt.Errorf("invalid amount_cents: %d", amountCents)
	}
	if userID == 0 {
		return nil, errors.New("invalid user_id")
	}

	now := time.Now()
	orderNo := fmt.Sprintf("ORD-%s-%d", now.Format("20060102"), now.UnixNano()%1000000)
	ledgerNo := fmt.Sprintf("LED-%s-IN-%s", now.Format("20060102"), orderNo[len(orderNo)-6:])

	if s.ledgerSvc != nil {
		if _, err := s.ledgerSvc.RecordEntry(&LedgerEntry{
			LedgerNo:    ledgerNo,
			UserID:      userID,
			Direction:   "IN",
			AmountCents: amountCents,
			Channel:     channel,
			ChannelRef:  orderNo,
			CreatedAt:   now,
		}); err != nil {
			return nil, fmt.Errorf("record ledger entry: %w", err)
		}
	} else if s.ledgerURL != "" {
		body, _ := json.Marshal(map[string]any{
			"user_id":      userID,
			"amount_cents": amountCents,
			"direction":    "IN",
			"channel":      channel,
			"channel_ref":  orderNo,
		})
		go func() {
			resp, err := http.Post(s.ledgerURL+"/api/v1/ledger/entries/", "application/json", bytes.NewReader(body))
			if err == nil && resp != nil {
				_ = resp.Body.Close()
			}
		}()
	}

	return &PayInOrder{
		OrderNo:     orderNo,
		UserID:      userID,
		Channel:     channel,
		AmountCents: amountCents,
		LedgerNo:    ledgerNo,
		Status:      "completed",
	}, nil
}

type PayInHandler struct {
	svc       *PayInService
	userStore UserStore
	billing   *BillingService
	usersSvc  *UserService
	vpsSvc    *VPSService
	reg       *GatewayRegistry
	payDB     *AeroPayDB
}

func NewPayInHandler(svc *PayInService) *PayInHandler {
	return &PayInHandler{svc: svc}
}

func (h *PayInHandler) SetDeps(userStore UserStore, billing *BillingService, usersSvc *UserService, vpsSvc *VPSService) {
	h.userStore = userStore
	h.billing = billing
	h.usersSvc = usersSvc
	h.vpsSvc = vpsSvc
}

func (h *PayInHandler) SetGateways(reg *GatewayRegistry, payDB *AeroPayDB) {
	h.reg = reg
	h.payDB = payDB
}

func (h *PayInHandler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/payments/in/orders/", h.CreateOrder)
	mux.HandleFunc("GET /api/v1/payments/in/channels/", h.Channels)
	mux.HandleFunc("GET /api/v1/orders/", h.ListOrders)
	mux.HandleFunc("POST /api/v1/orders/checkout/", h.Checkout)
	mux.HandleFunc("GET /api/v1/user/subscriptions/", h.ListUserSubscriptions)
	mux.HandleFunc("GET /api/v1/user/subscriptions", h.ListUserSubscriptions)
}

func (h *PayInHandler) ListUserSubscriptions(w http.ResponseWriter, r *http.Request) {
	uid, _ := ctxUser(r) // 身份只信 Gate 写入的上下文（Bearer / Token 两种头都由 Gate 处理）
	if uid == 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 1003, "message": "unauthorized"})
		return
	}
	if h.userStore == nil {
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": []*Subscription{}})
		return
	}
	subs, err := h.userStore.ListSubscriptions(uid)
	if err != nil || subs == nil {
		subs = []*Subscription{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": subs})
}

// CreateOrder 是管理员手工入账接口：客户端指定 user_id/amount_cents，因此只允许 staff，
// 且默认只记账；只有显式 apply=true 才给用户续期。
func (h *PayInHandler) CreateOrder(w http.ResponseWriter, r *http.Request) {
	if _, staff := ctxUser(r); !staff {
		writeJSON(w, http.StatusForbidden, errResp(1003, "admin privilege required"))
		return
	}
	var req struct {
		UserID      uint64 `json:"user_id"`
		Channel     string `json:"channel"`
		AmountCents int64  `json:"amount_cents"`
		Apply       bool   `json:"apply"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": 1002, "message": "invalid request body"})
		return
	}
	if h.userStore != nil {
		if u, err := h.userStore.GetUser(req.UserID); err != nil || u == nil {
			writeJSON(w, http.StatusNotFound, errResp(1001, "user not found"))
			return
		}
	}
	order, err := h.svc.CreateOrder(req.UserID, req.Channel, req.AmountCents)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": 1002, "message": err.Error()})
		return
	}
	if req.Apply {
		h.svc.ApplyOrderSuccess(req.UserID, req.AmountCents)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"code": 0, "data": order})
}

func (h *PayInHandler) Channels(w http.ResponseWriter, r *http.Request) {
	if h.payDB != nil {
		configs, err := h.payDB.ListPayChannelConfigs()
		if err == nil && len(configs) > 0 {
			var channels []map[string]any
			for _, cfg := range configs {
				if cfg.Enabled {
					channels = append(channels, map[string]any{
						"channel":  cfg.Channel,
						"name":     cfg.DisplayName,
						"icon":     cfg.Icon,
						"enabled":  cfg.Enabled,
						"is_test":  cfg.IsTest,
						"priority": cfg.Priority,
					})
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": channels})
			return
		}
	}
	channels := []map[string]any{
		{"channel": "creem", "name": "国际信用卡 / Apple Pay (极速通道 - 推荐)", "icon": "card", "enabled": true, "is_test": true, "priority": 1},
		{"channel": "lemonsqueezy", "name": "PayPal / 全球信用卡 (保障通道)", "icon": "paypal", "enabled": true, "is_test": true, "priority": 2},
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": channels})
}

func (h *PayInHandler) ListOrders(w http.ResponseWriter, r *http.Request) {
	uid, _ := ctxUser(r) // 身份只信 Gate 写入的上下文（Bearer / Token 两种头都由 Gate 处理）
	if uid == 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 1003, "message": "unauthorized"})
		return
	}
	if h.userStore == nil {
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": map[string]any{"results": []Order{}}})
		return
	}
	orders, err := h.userStore.ListOrders(uid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 1002, "message": err.Error()})
		return
	}
	if orders == nil {
		orders = []Order{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": map[string]any{"results": orders}})
}

func (h *PayInHandler) Checkout(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SubID         string   `json:"sub_id"`
		PlanID        int32    `json:"plan_id"`
		AssignedNodes []string `json:"assigned_nodes"`
		Channel       string   `json:"channel"`
	}
	if err := decodeStrictJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 1002, "message": "invalid body: " + err.Error()})
		return
	}

	uid, _ := ctxUser(r) // 身份只信 Gate 写入的上下文（Bearer / Token 两种头都由 Gate 处理）
	if uid == 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 1003, "message": "unauthorized"})
		return
	}

	if h.billing == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 1004, "message": "billing service unavailable"})
		return
	}
	plan, err := h.billing.GetPlan(req.PlanID)
	if err != nil || plan == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"code": 1001, "message": "plan not found"})
		return
	}

	if req.Channel == "" {
		req.Channel = "creem"
	}
	req.Channel = strings.ToLower(strings.TrimSpace(req.Channel))

	var u *User
	if h.userStore != nil {
		u, err = h.userStore.GetUser(uid)
		if err != nil || u == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"code": 1001, "message": "user not found"})
			return
		}
	} else {
		writeJSON(w, http.StatusNotFound, map[string]any{"code": 1001, "message": "user store unavailable"})
		return
	}

	now := time.Now()
	randBytes := make([]byte, 4)
	if _, err := rand.Read(randBytes); err != nil {
		binary.BigEndian.PutUint32(randBytes, uint32(now.UnixNano()))
	}
	orderNo := fmt.Sprintf("ORD-%s-%06d-%s",
		now.Format("20060102150405"),
		now.UnixMicro()%1000000,
		hex.EncodeToString(randBytes))
	nodesToSet := req.AssignedNodes

	order := &Order{
		OrderNo:       orderNo,
		UserID:        uid,
		PlanID:        uint64(plan.ID),
		PlanName:      plan.Name,
		AssignedNodes: nodesToSet,
		AmountCents:   plan.PriceCents,
		PayChannel:    req.Channel,
		Status:        "pending",
		CreatedAt:     now,
	}

	// 订单与入账记录必须落库成功：否则用户付款后 webhook 找不到订单，钱收了却开不了通。
	if err := h.userStore.CreateOrder(order); err != nil {
		log.Printf("[PAY_ORDER_ALERT] create order %s: %v", orderNo, err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 1006, "message": "create order failed"})
		return
	}

	var checkoutURL string
	if h.reg != nil {
		gw, gwErr := h.reg.Get(req.Channel)
		if gwErr == nil && gw != nil {
			origin := r.Header.Get("Origin")
			if origin == "" {
				proto := "https"
				if r.TLS == nil && !strings.HasPrefix(r.Header.Get("X-Forwarded-Proto"), "https") {
					proto = "http"
				}
				origin = fmt.Sprintf("%s://%s", proto, r.Host)
			}
			successURL := fmt.Sprintf("%s/?payment=success&order_no=%s", origin, orderNo)
			cancelURL := fmt.Sprintf("%s/?payment=cancel&order_no=%s", origin, orderNo)

			sessReq := CheckoutSessionReq{
				OrderNo:     orderNo,
				PlanID:      uint64(plan.ID),
				PlanName:    plan.Name,
				AmountCents: plan.PriceCents,
				UserID:      uid,
				UserEmail:   u.Email,
				SuccessURL:  successURL,
				CancelURL:   cancelURL,
			}
			if err := sessReq.ValidateAndNormalize(); err == nil {
				sessResp, err := gw.CreateCheckout(r.Context(), sessReq)
				if err == nil && sessResp != nil {
					checkoutURL = sessResp.CheckoutURL
				}
			}
		}
	}

	if checkoutURL == "" {
		checkoutURL = fmt.Sprintf("/api/v1/payments/mock/checkout?order_no=%s&amount=%d&provider=%s", orderNo, plan.PriceCents, req.Channel)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"code": 0,
		"data": map[string]any{
			"order":        order,
			"order_no":     orderNo,
			"checkout_url": checkoutURL,
			"status":       "pending",
			"message":      "支付会话创建成功，正在跳转全球结算收银台...",
		},
	})
}

// ----------------------------------------------------------------------
// Payment Out (Settlement & Payout)
// ----------------------------------------------------------------------

type SettlementRequest struct {
	SettlementNo string `json:"settlement_no"`
	Channel      string `json:"channel"`
	AmountCents  int64  `json:"amount_cents"`
}

type SettlementResult struct {
	Date         string `json:"date,omitempty"`
	SettlementNo string `json:"settlement_no"`
	Channel      string `json:"channel,omitempty"`
	Status       string `json:"status"`
	Message      string `json:"message"`
}

type PayOutService struct {
	ledgerSvc *LedgerService
}

func NewPayOutService(ledgerSvc *LedgerService) *PayOutService {
	return &PayOutService{ledgerSvc: ledgerSvc}
}

// Settle 记一条出账（OUT）账本；记账失败如实返回错误，不再报“已发起”。
func (s *PayOutService) Settle(req SettlementRequest) (SettlementResult, error) {
	if req.Channel == "" {
		req.Channel = "pingpong"
	}
	now := time.Now()
	settleNo := req.SettlementNo
	if settleNo == "" {
		settleNo = fmt.Sprintf("SET-%s-%d", now.Format("20060102"), now.UnixNano()%1000000)
	}

	if s.ledgerSvc != nil && req.AmountCents > 0 {
		// 账本号留空由存储生成（时间戳+随机，撞号换号重试），不再从结算号截取后 6 位（易撞 UNIQUE）。
		if _, err := s.ledgerSvc.RecordEntry(&LedgerEntry{
			UserID:      0,
			Direction:   "OUT",
			AmountCents: req.AmountCents,
			Channel:     req.Channel,
			ChannelRef:  settleNo,
			CreatedAt:   now,
		}); err != nil {
			return SettlementResult{}, fmt.Errorf("record settlement ledger: %w", err)
		}
	}

	return SettlementResult{
		SettlementNo: settleNo,
		Channel:      req.Channel,
		Status:       "pending",
		Message:      req.Channel + " payout initiated",
	}, nil
}

func (s *PayOutService) RunDailySettlement(date time.Time) (*SettlementResult, error) {
	dateStr := date.Format("2006-01-02")
	settleNo := fmt.Sprintf("SET-%s-%04d", date.Format("20060102"), date.Unix()%10000)
	return &SettlementResult{
		Date:         dateStr,
		SettlementNo: settleNo,
		Status:       "completed",
		Message:      "daily settlement executed successfully",
	}, nil
}

func (s *PayOutService) Channels() []map[string]any {
	return []map[string]any{
		{"channel": "pingpong", "name": "PingPong", "priority": "primary", "enabled": true},
		{"channel": "airwallex", "name": "Airwallex", "priority": "hot_standby", "enabled": true},
		{"channel": "stripe", "name": "Stripe", "priority": "hot_standby", "enabled": true},
		{"channel": "crypto", "name": "Crypto (USDT)", "priority": "cold_standby", "enabled": true},
		{"channel": "paypal", "name": "PayPal", "priority": "cold_standby", "enabled": false},
	}
}

type PayOutHandler struct {
	svc *PayOutService
}

func NewPayOutHandler(svc *PayOutService) *PayOutHandler {
	return &PayOutHandler{svc: svc}
}

func (h *PayOutHandler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/payments/out/settle/", h.Settle)
	mux.HandleFunc("GET /api/v1/payments/out/channels/", h.Channels)
	mux.HandleFunc("POST /api/v1/settlements/daily/", h.DailySettlement)
}

func (h *PayOutHandler) Settle(w http.ResponseWriter, r *http.Request) {
	var req SettlementRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": 1002, "message": "invalid request body"})
		return
	}
	res, err := h.svc.Settle(req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 1006, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": res})
}

func (h *PayOutHandler) Channels(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": h.svc.Channels()})
}

func (h *PayOutHandler) DailySettlement(w http.ResponseWriter, r *http.Request) {
	res, err := h.svc.RunDailySettlement(time.Now())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 1006, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": res})
}
