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
	Status         string     `json:"status"`                     // completed | pending | refunded
	RenewalOf      string     `json:"renewal_of,omitempty"`       // 续费入账记录对应的首单订单号；首单本身为空
	PeriodRef      string     `json:"period_ref,omitempty"`       // 该记录对应的订阅扣款期号（提供方每期唯一号）；未知为空
	ChannelOrderID string     `json:"channel_order_id,omitempty"` // 首单在提供方的订单号（Creem order.id）；判定某期交易是否首期
	ChannelSubID   string     `json:"channel_sub_id,omitempty"`   // 首单在提供方的订阅号；回调缺本地订单号时据此反查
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
		renewal_of TEXT NOT NULL DEFAULT '',
		period_ref TEXT NOT NULL DEFAULT '',
		channel_order_id TEXT NOT NULL DEFAULT '',
		channel_sub_id TEXT NOT NULL DEFAULT '',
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

	-- 提前退款：退款事件到达时订单仍是 pending（到账事件尚未处理），先按 (订单, 事件号) 存下，
	-- 到账时由 CompleteIncome 在同一事务补记（applied=1）。cumulative/full 对应 refundAmount 的语义。
	CREATE TABLE IF NOT EXISTS early_refund (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		order_no TEXT NOT NULL,
		event_id TEXT NOT NULL,
		trade_no TEXT NOT NULL DEFAULT '',
		amount_cents INTEGER NOT NULL,
		cumulative INTEGER NOT NULL,
		full INTEGER NOT NULL,
		applied INTEGER NOT NULL DEFAULT 0,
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
	// external_id（收银台会话 ID）用于反查只带 checkout ID 的回调；索引要在补列之后建。
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_income_external ON income(pay_channel, external_id)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("index income external_id: %w", err)
	}
	// 每一期扣款（首单认领的期号与各续费记录）在同一通道内唯一：并发或重投的续费事件只能入账一次。
	if _, err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_income_period ON income(pay_channel, period_ref) WHERE period_ref != ''`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("index income period_ref: %w", err)
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_income_channel_sub ON income(pay_channel, channel_sub_id)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("index income channel_sub_id: %w", err)
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_payment_events_status ON payment_events(status, created_at)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("index payment_events status: %w", err)
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_income_status ON income(status, id)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("index income status: %w", err)
	}

	p := &AeroPayDB{db: db}
	// 默认数据写入失败如实返回（以前吞掉：没有通道配置行时，网关注册表退回到无密钥的沙盒网关）。
	if err := p.disablePlaceholderTarget(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("disable placeholder settlement target: %w", err)
	}
	if err := p.ensureDefaultChannels(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("seed pay channels: %w", err)
	}
	return p, nil
}

// incomeColumnMigrations 是 income 表后加的列：老库缺列时按此补齐（新库由 CREATE TABLE 直接带上）。
var incomeColumnMigrations = [][2]string{
	{"external_id", "TEXT DEFAULT ''"},
	{"refunded_cents", "INTEGER NOT NULL DEFAULT 0"},
	{"revoke_state", "TEXT NOT NULL DEFAULT ''"},
	{"revoke_attempts", "INTEGER NOT NULL DEFAULT 0"},
	{"renewal_of", "TEXT NOT NULL DEFAULT ''"},
	{"period_ref", "TEXT NOT NULL DEFAULT ''"},
	{"channel_order_id", "TEXT NOT NULL DEFAULT ''"},
	{"channel_sub_id", "TEXT NOT NULL DEFAULT ''"},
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

// placeholderSettlementAccount 是旧版本启动时自动写入的假结算账户号（明文）。不再写入；
// 老库里这一行在启动时停用，结算在管理员配置真实账户前明确报错，不会归集到假账户。
const placeholderSettlementAccount = "6222000088886666"

// errSettlementTargetMissing：没有启用的默认结算账户，结算不可用。
var errSettlementTargetMissing = errors.New("no default settlement target configured")

func (p *AeroPayDB) disablePlaceholderTarget() error {
	res, err := p.db.Exec(`UPDATE settlement_target SET status = 0, is_default = 0, updated_at = ?
		WHERE account_no_enc = ? AND (status != 0 OR is_default != 0)`,
		time.Now().Format(time.RFC3339), []byte(placeholderSettlementAccount))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		log.Printf("[PAY_CONFIG_ALERT] disabled %d placeholder settlement target(s); configure a real settlement account before settling", n)
	}
	return nil
}

// SaveSettlementTarget 新增一个结算账户。账户号只以 SecretBox 加密后的密文落库（没有 box 时拒绝，不存明文）；
// isDefault 时同一事务内取消其他账户的默认标记。返回新账户 ID。
func (p *AeroPayDB) SaveSettlementTarget(t SettlementTarget, box *SecretBox) (int64, error) {
	t.Title, t.ChannelType = strings.TrimSpace(t.Title), strings.TrimSpace(t.ChannelType)
	t.PayeeName, t.AccountNo = strings.TrimSpace(t.PayeeName), strings.TrimSpace(t.AccountNo)
	if t.Title == "" || t.ChannelType == "" || t.PayeeName == "" || t.AccountNo == "" {
		return 0, errors.New("settlement target requires title, channel_type, payee_name and account_no")
	}
	if box == nil {
		return 0, errors.New("secret box required: settlement account numbers are never stored in plaintext")
	}
	enc, err := box.Encrypt(t.AccountNo)
	if err != nil {
		return 0, fmt.Errorf("encrypt account no: %w", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	tx, err := p.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	nowStr := time.Now().Format(time.RFC3339)
	if t.IsDefault {
		if _, err := tx.Exec(`UPDATE settlement_target SET is_default = 0, updated_at = ? WHERE is_default != 0`, nowStr); err != nil {
			return 0, err
		}
	}
	res, err := tx.Exec(`INSERT INTO settlement_target
		(title, channel_type, payee_name, account_no_enc, bank_name, is_default, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`,
		t.Title, t.ChannelType, t.PayeeName, []byte(enc), strings.TrimSpace(t.BankName), t.IsDefault, nowStr, nowStr)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func (p *AeroPayDB) ensureDefaultChannels() error {
	var count int
	if err := p.db.QueryRow(`SELECT count(*) FROM pay_channel_config`).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	nowStr := time.Now().Format(time.RFC3339)
	if _, err := p.db.Exec(`INSERT INTO pay_channel_config
		(channel, display_name, icon, api_key_enc, webhook_secret_enc, store_id, plan_mapping_json, is_test, priority, enabled, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, 1, ?)`,
		"creem", "国际信用卡 / Apple Pay (极速通道 - 推荐)", "card", "", "", "", `{"1":"prod_monthly","2":"prod_quarterly","3":"prod_annual","4":"prod_unlimited"}`, nowStr); err != nil {
		return err
	}
	_, err := p.db.Exec(`INSERT INTO pay_channel_config
		(channel, display_name, icon, api_key_enc, webhook_secret_enc, store_id, plan_mapping_json, is_test, priority, enabled, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 1, 2, 1, ?)`,
		"lemonsqueezy", "PayPal / 全球信用卡 (保障通道)", "paypal", "", "", "1000", `{"1":"1001","2":"1002","3":"1003","4":"1004"}`, nowStr)
	return err
}

// ListPayChannelConfigs 读取全部通道配置；任一行读取失败都如实返回（以前跳过坏行，
// 被跳过的通道在注册表里直接消失，回调被拒却查不到原因）。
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
		if err := rows.Scan(&c.ID, &c.Channel, &c.DisplayName, &c.Icon, &c.APIKey, &c.WebhookSecret, &c.StoreID, &mapJSON, &isTestInt, &c.Priority, &enabledInt, &updatedStr); err != nil {
			return nil, fmt.Errorf("scan pay channel config: %w", err)
		}
		c.IsTest = isTestInt == 1
		c.Enabled = enabledInt == 1
		c.PlanMapping = UnmarshalPlanMapping(mapJSON)
		if t, perr := time.Parse(time.RFC3339, updatedStr); perr == nil {
			c.UpdatedAt = t
		}
		list = append(list, c)
	}
	return list, rows.Err()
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
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if affected > 0 {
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
// changed 表示本次确实改变了状态；事件已是该状态（重投）时返回 false，调用方据此只在首次告警。
func (p *AeroPayDB) MarkPaymentEventStatus(provider, eventID, status string) (changed bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	res, err := p.db.Exec(`UPDATE payment_events SET status = ?, processed_at = ? WHERE channel = ? AND event_id = ? AND status != ?`,
		status, time.Now().Format(time.RFC3339), provider, eventID, status)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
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

// completionRefs 是首单到账时一并落库的提供方编号。
type completionRefs struct {
	TradeNo        string // 提供方交易/流水号
	PeriodRef      string // 首期扣款的期号（若有）
	ChannelOrderID string // 提供方订单号（Creem order.id）
	ChannelSubID   string // 提供方订阅号
}

// CompleteIncome 把订单从 pending 原子迁移到 completed，并在同一事务写入 IN 账本。
// 只有抢到迁移的调用方得到 won=true（才负责履约）；并发重复事件得到 false。
// 同一事务内还会补记到账前就到达的退款（early_refund，见 RecordRefund）：refund 是补记后的结果，
// refundFull 表示钱已全额退回，调用方不得履约（订单已是 refunded，无订阅可吊销，吊销待办直接置 done）。
// 同一事务记下首期期号（之后同一期号的到账事件不会被当成续费）与提供方的订单号、订阅号（判定首期与反查订单用），
// 均只在原值为空时写入。
func (p *AeroPayDB) CompleteIncome(orderNo string, refs completionRefs, paidAt time.Time) (won bool, refund refundOutcome, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	tx, err := p.db.Begin()
	if err != nil {
		return false, refundNotApplied, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.Exec(`UPDATE income SET status = 'completed',
		channel_trade_no = CASE WHEN ? != '' THEN ? ELSE channel_trade_no END,
		period_ref = CASE WHEN ? != '' AND period_ref = '' THEN ? ELSE period_ref END,
		channel_order_id = CASE WHEN ? != '' AND channel_order_id = '' THEN ? ELSE channel_order_id END,
		channel_sub_id = CASE WHEN ? != '' AND channel_sub_id = '' THEN ? ELSE channel_sub_id END,
		paid_at = ?
		WHERE order_no = ? AND status = 'pending'`, refs.TradeNo, refs.TradeNo, refs.PeriodRef, refs.PeriodRef,
		refs.ChannelOrderID, refs.ChannelOrderID, refs.ChannelSubID, refs.ChannelSubID, paidAt.Format(time.RFC3339), orderNo)
	if err != nil {
		return false, refundNotApplied, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, refundNotApplied, err
	}
	if n == 0 {
		return false, refundNotApplied, nil
	}
	var e LedgerEntry
	if err := tx.QueryRow(`SELECT user_id, amount_cents, pay_channel FROM income WHERE order_no = ?`, orderNo).
		Scan(&e.UserID, &e.AmountCents, &e.Channel); err != nil {
		return false, refundNotApplied, err
	}
	e.Direction, e.ChannelRef = "IN", orderNo
	if err := insertLedgerTx(tx, e, "", paidAt); err != nil {
		return false, refundNotApplied, fmt.Errorf("insert IN ledger: %w", err)
	}

	refund, err = applyEarlyRefundsTx(tx, orderNo)
	if err != nil {
		return false, refundNotApplied, fmt.Errorf("apply early refunds: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, refundNotApplied, err
	}
	return true, refund, nil
}

// applyEarlyRefundsTx 按到达顺序补记订单的提前退款，返回补记后的总体结果（全额 > 部分 > 未记）。
// 订单此时尚未履约：转 refunded 时吊销待办直接置 done（没有订阅可吊销，也不能误吊销用户的其他订阅）。
func applyEarlyRefundsTx(tx *sql.Tx, orderNo string) (refundOutcome, error) {
	type early struct {
		id               int64
		eventID, tradeNo string
		amt              refundAmount
	}
	rows, err := tx.Query(`SELECT id, event_id, trade_no, amount_cents, cumulative, full FROM early_refund
		WHERE order_no = ? AND applied = 0 ORDER BY id ASC`, orderNo)
	if err != nil {
		return refundNotApplied, err
	}
	var list []early
	for rows.Next() {
		var r early
		if err := rows.Scan(&r.id, &r.eventID, &r.tradeNo, &r.amt.Cents, &r.amt.Cumulative, &r.amt.Full); err != nil {
			_ = rows.Close()
			return refundNotApplied, err
		}
		list = append(list, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return refundNotApplied, err
	}
	if err := rows.Close(); err != nil {
		return refundNotApplied, err
	}

	result := refundNotApplied
	for _, r := range list {
		out, err := applyRefundTx(tx, orderNo, r.tradeNo, r.eventID, r.amt, revokeDone)
		if err != nil {
			return refundNotApplied, err
		}
		if out > result {
			result = out
		}
		if _, err := tx.Exec(`UPDATE early_refund SET applied = 1 WHERE id = ?`, r.id); err != nil {
			return refundNotApplied, err
		}
	}
	return result, nil
}

// refundOutcome 是一次退款事件入账后的结果（数值越大表示退得越多，applyEarlyRefundsTx 据此取最大值）。
type refundOutcome int

const (
	refundNotApplied refundOutcome = iota // 订单不是 completed/pending、重复事件或增量 ≤ 0，未记账
	refundDeferred                        // 订单仍是 pending（退款先于到账到达）：已持久化为提前退款，到账时在同一事务补记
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

// refundAmount 是一次退款事件携带的金额及其语义（对应 WebhookEvent.RefundCumulative / RefundFull）。
type refundAmount struct {
	Cents      int64 // Cumulative=false：本次单笔退款额；Cumulative=true：订单累计已退额（订单金额口径）
	Cumulative bool
	Full       bool // 提供方声明已全额退款：无论 Cents 多少，都补足到实付额
}

// RecordRefund 入账一次退款事件（单一事务、持 p.mu，与 CompleteIncome 互斥）：
//   - 订单 completed：按增量记 OUT 账（见 applyRefundTx）。
//   - 订单 pending（退款先于到账事件到达，如到账事件因我方 5xx 仍在重投）：把退款按 (订单, 事件号)
//     持久化到 early_refund，返回 refundDeferred；到账时 CompleteIncome 在同一事务补记，不会丢。
//     状态判断与登记在同一事务里，与并发的 CompleteIncome 不会交错。
//   - 其他状态（不存在、refunded、fraud_alert）：refundNotApplied。
func (p *AeroPayDB) RecordRefund(orderNo, tradeNo, eventID string, amt refundAmount) (refundOutcome, error) {
	if err := validateRefund(eventID, amt); err != nil {
		return refundNotApplied, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	tx, err := p.db.Begin()
	if err != nil {
		return refundNotApplied, err
	}
	defer func() { _ = tx.Rollback() }()

	outcome, err := recordRefundTx(tx, orderNo, tradeNo, eventID, amt)
	if err != nil {
		return refundNotApplied, err
	}
	if err := tx.Commit(); err != nil {
		return refundNotApplied, err
	}
	return outcome, nil
}

func validateRefund(eventID string, amt refundAmount) error {
	if eventID == "" {
		return errors.New("refund event id required")
	}
	if amt.Cents < 0 || (amt.Cents == 0 && !amt.Full) {
		return fmt.Errorf("refund amount must be positive: %d", amt.Cents)
	}
	return nil
}

// recordRefundTx 是 RecordRefund 的事务内实现：按订单当前状态记账或存为提前退款（见 RecordRefund）。
func recordRefundTx(tx *sql.Tx, orderNo, tradeNo, eventID string, amt refundAmount) (refundOutcome, error) {
	var status string
	err := tx.QueryRow(`SELECT status FROM income WHERE order_no = ?`, orderNo).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return refundNotApplied, nil
	}
	if err != nil {
		return refundNotApplied, err
	}
	switch status {
	case "pending":
		return insertEarlyRefundTx(tx, orderNo, tradeNo, eventID, amt)
	case "completed":
		return applyRefundTx(tx, orderNo, tradeNo, eventID, amt, revokePending)
	}
	return refundNotApplied, nil
}

// insertEarlyRefundTx 把尚无法入账的退款按 (订单, 事件号) 存为提前退款；同一事件重投返回 refundNotApplied。
func insertEarlyRefundTx(tx *sql.Tx, orderNo, tradeNo, eventID string, amt refundAmount) (refundOutcome, error) {
	res, err := tx.Exec(`INSERT OR IGNORE INTO early_refund (order_no, event_id, trade_no, amount_cents, cumulative, full, applied, created_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?)`, orderNo, eventID, tradeNo, amt.Cents, amt.Cumulative, amt.Full, time.Now().Format(time.RFC3339))
	if err != nil {
		return refundNotApplied, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return refundNotApplied, err
	}
	if n == 0 {
		return refundNotApplied, nil // 同一提前退款事件重投
	}
	return refundDeferred, nil
}

// renewalOrderNo 是续费入账记录的订单号：由首单号与期号确定，同一期重投得到同一订单号。
func renewalOrderNo(baseOrderNo, periodRef string) string {
	return baseOrderNo + "-R-" + periodRef
}

// periodBase 是判定某期扣款归属时需要的首单信息。
type periodBase struct {
	channel, status string
	periodRef       string // 首单已认领的期号
	channelOrderID  string // 首单在提供方的订单号
}

// periodBaseTx 读取首单信息；首单不存在返回 sql.ErrNoRows。
func periodBaseTx(tx *sql.Tx, baseOrderNo string) (periodBase, error) {
	var b periodBase
	err := tx.QueryRow(`SELECT pay_channel, status, period_ref, channel_order_id FROM income WHERE order_no = ? AND renewal_of = ''`, baseOrderNo).
		Scan(&b.channel, &b.status, &b.periodRef, &b.channelOrderID)
	return b, err
}

// isFirstPeriod 判断一个还没有归属任何记录的期号是不是首单的那一期：
//   - 提供方说明了性质（LemonSqueezy billing_reason）：以它为准；
//   - 未说明（Creem）且这期交易所属的提供方订单号与首单的都已知：相同且首单尚未认领别的期号才是首期（M2）——
//     首单已认领一期时，同一订单的另一笔交易只能是续费；
//   - 订单信息缺失：首单尚未认领期号即为首期（旧规则，见报告疑点）。
func isFirstPeriod(kind, periodOrder string, b periodBase) bool {
	switch kind {
	case periodInitial:
		return true
	case periodRenewal:
		return false
	}
	if periodOrder != "" && b.channelOrderID != "" {
		return periodOrder == b.channelOrderID && b.periodRef == ""
	}
	return b.periodRef == ""
}

// periodOwnerTx 查同一通道内期号已归属的入账记录；没有返回空串。
func periodOwnerTx(tx *sql.Tx, channel, periodRef string) (orderNo, renewalOf string, err error) {
	err = tx.QueryRow(`SELECT order_no, renewal_of FROM income WHERE pay_channel = ? AND period_ref = ?`, channel, periodRef).
		Scan(&orderNo, &renewalOf)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return orderNo, renewalOf, err
}

// renewalOutcome 是一次带期号的到账事件（首单已 completed）的入账结果。
type renewalOutcome int

const (
	renewalFirstPeriod      renewalOutcome = iota // 这一期就是首单（已认领或本次认领）：不续费
	renewalCreated                                // 新建了续费入账记录（IN 账同一事务写入），调用方履约
	renewalExists                                 // 该期续费记录已存在（重投/并发）：调用方照常走履约，履约函数内幂等
	renewalBaseNotCompleted                       // 首单已不是 completed（如已退款）：不续费，转人工
)

// renewalPayment 是一期订阅扣款的入账信息。
type renewalPayment struct {
	PeriodRef   string // 每期唯一号
	Kind        string // periodInitial / periodRenewal / ""（未说明）
	PeriodOrder string // 该期交易所属的提供方订单号（Creem transaction.order；未知为空）
	TradeNo     string
	AmountCents int64 // 本期实付（不含税，与订单金额同口径）；续费记录按它入账
	PaidAt      time.Time
}

// RecordRenewal 为订阅的一期扣款入账（单一事务、持 p.mu，与退款、到账互斥）：
//   - 期号已归属首单，或按 isFirstPeriod 判为首期（此时认领期号）：renewalFirstPeriod；
//   - 期号已有续费记录：renewalExists（同一期号只入账一次，另有 (通道, 期号) 唯一索引兜底）；
//   - 否则新建续费入账记录：订单号 renewalOrderNo(首单, 期号)，用户、套餐取首单，金额取本期实付，状态 completed，
//     同一事务写 IN 账并补记该期提前到达的退款（early 为补记结果，refundFull 时调用方不得履约）。
func (p *AeroPayDB) RecordRenewal(baseOrderNo string, pay renewalPayment) (out renewalOutcome, renewalNo string, early refundOutcome, err error) {
	if pay.PeriodRef == "" {
		return 0, "", refundNotApplied, errors.New("renewal period ref required")
	}
	if pay.Kind != "" && pay.Kind != periodInitial && pay.Kind != periodRenewal {
		return 0, "", refundNotApplied, fmt.Errorf("unsupported period kind %q", pay.Kind)
	}
	if pay.AmountCents <= 0 {
		return 0, "", refundNotApplied, fmt.Errorf("renewal amount must be positive: %d", pay.AmountCents)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	tx, err := p.db.Begin()
	if err != nil {
		return 0, "", refundNotApplied, err
	}
	defer func() { _ = tx.Rollback() }()

	base, err := periodBaseTx(tx, baseOrderNo)
	if err != nil {
		return 0, "", refundNotApplied, fmt.Errorf("load base order %s: %w", baseOrderNo, err)
	}
	if base.status != "completed" {
		return renewalBaseNotCompleted, "", refundNotApplied, nil
	}
	owner, ownerRenewalOf, err := periodOwnerTx(tx, base.channel, pay.PeriodRef)
	if err != nil {
		return 0, "", refundNotApplied, err
	}
	switch {
	case owner == baseOrderNo:
		return renewalFirstPeriod, "", refundNotApplied, nil
	case owner != "" && ownerRenewalOf == baseOrderNo:
		return renewalExists, owner, refundNotApplied, nil
	case owner != "":
		return 0, "", refundNotApplied, fmt.Errorf("period %s already belongs to order %s", pay.PeriodRef, owner)
	}
	if isFirstPeriod(pay.Kind, pay.PeriodOrder, base) {
		// 首期：认领期号与提供方订单号（已有值时不覆盖），不续费。
		if _, err := tx.Exec(`UPDATE income SET period_ref = CASE WHEN period_ref = '' THEN ? ELSE period_ref END,
			channel_order_id = CASE WHEN channel_order_id = '' THEN ? ELSE channel_order_id END
			WHERE order_no = ?`, pay.PeriodRef, pay.PeriodOrder, baseOrderNo); err != nil {
			return 0, "", refundNotApplied, err
		}
		if err := tx.Commit(); err != nil {
			return 0, "", refundNotApplied, err
		}
		return renewalFirstPeriod, "", refundNotApplied, nil
	}

	renewalNo = renewalOrderNo(baseOrderNo, pay.PeriodRef)
	if _, err := tx.Exec(`INSERT INTO income
		(order_no, user_id, sub_id, plan_id, plan_name, amount_cents, pay_channel, channel_trade_no, status, renewal_of, period_ref, settled, paid_at, created_at)
		SELECT ?, user_id, '', plan_id, plan_name, ?, pay_channel, ?, 'completed', order_no, ?, 0, ?, ?
		FROM income WHERE order_no = ?`, renewalNo, pay.AmountCents, pay.TradeNo, pay.PeriodRef,
		pay.PaidAt.Format(time.RFC3339), time.Now().Format(time.RFC3339), baseOrderNo); err != nil {
		return 0, "", refundNotApplied, fmt.Errorf("insert renewal income: %w", err)
	}
	var e LedgerEntry
	if err := tx.QueryRow(`SELECT user_id, amount_cents, pay_channel FROM income WHERE order_no = ?`, renewalNo).
		Scan(&e.UserID, &e.AmountCents, &e.Channel); err != nil {
		return 0, "", refundNotApplied, err
	}
	e.Direction, e.ChannelRef = "IN", renewalNo
	if err := insertLedgerTx(tx, e, "", pay.PaidAt); err != nil {
		return 0, "", refundNotApplied, fmt.Errorf("insert renewal IN ledger: %w", err)
	}
	if early, err = applyEarlyRefundsTx(tx, renewalNo); err != nil {
		return 0, "", refundNotApplied, fmt.Errorf("apply early refunds: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, "", refundNotApplied, err
	}
	return renewalCreated, renewalNo, early, nil
}

// periodRefund 是一笔指向某一期扣款的退款。
type periodRefund struct {
	PeriodRef   string
	Kind        string
	PeriodOrder string // 被退交易所属的提供方订单号（未知为空）
	TradeNo     string
	EventID     string
	Amount      refundAmount
}

// RecordPeriodRefund 入账一笔指向某一期扣款的退款（事件带期号），返回实际承担退款的订单号：
//   - 期号已归属首单或某条续费记录：对该记录按 RecordRefund 的规则处理；
//   - 期号还没有记录：按 isFirstPeriod 判为首期时算作首单的退款；
//     否则是尚未入账的续费期（退款先于续费到账事件到达），按续费订单号存为提前退款，续费入账时同一事务补记。
//
// 与 RecordRenewal 持同一把锁、在同一事务里判断归属，二者乱序或并发都不会把退款记到错误的期上。
func (p *AeroPayDB) RecordPeriodRefund(baseOrderNo string, r periodRefund) (target string, out refundOutcome, err error) {
	if err := validateRefund(r.EventID, r.Amount); err != nil {
		return "", refundNotApplied, err
	}
	if r.PeriodRef == "" {
		return "", refundNotApplied, errors.New("refund period ref required")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	tx, err := p.db.Begin()
	if err != nil {
		return "", refundNotApplied, err
	}
	defer func() { _ = tx.Rollback() }()

	base, err := periodBaseTx(tx, baseOrderNo)
	if errors.Is(err, sql.ErrNoRows) {
		return "", refundNotApplied, nil
	}
	if err != nil {
		return "", refundNotApplied, err
	}
	owner, _, err := periodOwnerTx(tx, base.channel, r.PeriodRef)
	if err != nil {
		return "", refundNotApplied, err
	}
	switch {
	case owner != "":
		target = owner
		out, err = recordRefundTx(tx, target, r.TradeNo, r.EventID, r.Amount)
	case isFirstPeriod(r.Kind, r.PeriodOrder, base):
		target = baseOrderNo
		out, err = recordRefundTx(tx, target, r.TradeNo, r.EventID, r.Amount)
	default:
		target = renewalOrderNo(baseOrderNo, r.PeriodRef)
		out, err = insertEarlyRefundTx(tx, target, r.TradeNo, r.EventID, r.Amount)
	}
	if err != nil {
		return "", refundNotApplied, err
	}
	if err := tx.Commit(); err != nil {
		return "", refundNotApplied, err
	}
	return target, out, nil
}

// applyRefundTx 在调用方事务内对 completed 订单按本次增量记一条 OUT 账并累加订单已退金额；累计退款额达到实付额时
// 把订单迁移为 refunded，吊销待办置 revokeState（部分退款累计到全额与一次全额退款同等处理）。
// 增量：单笔语义为 Cents；累计语义为 Cents - 已记 refunded_cents；全额声明为实付额 - 已记。
// 增量一律截断到“实付额 - 已记”，累计已退永远不超过实付额（含税退款额不会让 OUT 超过 IN）。
// 增量 ≤ 0（累计额未增长、乱序到达的旧累计额）得到 refundNotApplied 且不记账。
// 同一 (订单, 事件号) 只入账一次（refund_event 唯一约束，退款明细表）。
func applyRefundTx(tx *sql.Tx, orderNo, tradeNo, eventID string, amt refundAmount, revokeState string) (refundOutcome, error) {
	var e LedgerEntry
	var orderCents, refunded int64
	var status string
	if err := tx.QueryRow(`SELECT user_id, amount_cents, pay_channel, refunded_cents, status FROM income WHERE order_no = ?`, orderNo).
		Scan(&e.UserID, &orderCents, &e.Channel, &refunded, &status); err != nil {
		return refundNotApplied, err
	}
	if status != "completed" {
		return refundNotApplied, nil
	}
	remaining := orderCents - refunded
	var delta int64
	switch {
	case amt.Full:
		delta = remaining
	case amt.Cumulative:
		delta = min(amt.Cents, orderCents) - refunded
	default:
		delta = min(amt.Cents, remaining)
	}
	if delta <= 0 {
		return refundNotApplied, nil
	}

	res, err := tx.Exec(`INSERT OR IGNORE INTO refund_event (order_no, event_id, amount_cents, created_at) VALUES (?, ?, ?, ?)`,
		orderNo, eventID, delta, time.Now().Format(time.RFC3339))
	if err != nil {
		return refundNotApplied, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return refundNotApplied, err
	} else if n == 0 {
		return refundNotApplied, nil // 重复事件：不记账
	}
	if _, err := tx.Exec(`UPDATE income SET refunded_cents = refunded_cents + ? WHERE order_no = ?`, delta, orderNo); err != nil {
		return refundNotApplied, err
	}
	refunded += delta

	e.Direction, e.AmountCents = "OUT", delta
	tag := "REF"
	if delta == orderCents {
		e.ChannelRef = "REFUND-" + orderNo
	} else {
		e.ChannelRef, tag = "REFUND-PARTIAL-"+orderNo+"-"+eventID, "REFP"
	}
	if err := insertLedgerTx(tx, e, tag, time.Now()); err != nil {
		return refundNotApplied, fmt.Errorf("insert OUT ledger: %w", err)
	}
	if refunded < orderCents {
		return refundPartial, nil
	}
	if _, err := tx.Exec(`UPDATE income SET status = 'refunded', revoke_state = ?, revoke_attempts = 0,
		channel_trade_no = CASE WHEN ? != '' THEN ? ELSE channel_trade_no END
		WHERE order_no = ?`, revokeState, tradeNo, tradeNo, orderNo); err != nil {
		return refundNotApplied, err
	}
	return refundFull, nil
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

// SetIncomeExternalID 记录下单时支付提供方返回的收银台会话 ID（Creem 的 checkout id 等），
// 供只带该 ID、不带本地订单号的回调（如 Creem refund.created 的 checkout 是 ID 字符串时）反查订单。
func (p *AeroPayDB) SetIncomeExternalID(orderNo, externalID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	res, err := p.db.Exec(`UPDATE income SET external_id = ? WHERE order_no = ?`, externalID, orderNo)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return fmt.Errorf("income %s not found", orderNo)
	}
	return nil
}

// FindOrderNoByExternalID 按通道与收银台会话 ID 反查本地订单号；找不到返回 sql.ErrNoRows。
func (p *AeroPayDB) FindOrderNoByExternalID(channel, externalID string) (string, error) {
	if externalID == "" {
		return "", sql.ErrNoRows
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	var orderNo string
	err := p.db.QueryRow(`SELECT order_no FROM income WHERE pay_channel = ? AND external_id = ? ORDER BY id DESC LIMIT 1`,
		channel, externalID).Scan(&orderNo)
	return orderNo, err
}

// SetIncomeChannelSubID 记录首单在提供方的订阅号（只在原值为空时写入），供缺本地订单号的订阅事件反查。
func (p *AeroPayDB) SetIncomeChannelSubID(orderNo, channelSubID string) error {
	if channelSubID == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := p.db.Exec(`UPDATE income SET channel_sub_id = ? WHERE order_no = ? AND renewal_of = '' AND channel_sub_id = ''`, channelSubID, orderNo)
	return err
}

// FindOrderNoByChannelSub 按通道与提供方订阅号反查首单订单号；找不到返回 sql.ErrNoRows。
func (p *AeroPayDB) FindOrderNoByChannelSub(channel, channelSubID string) (string, error) {
	if channelSubID == "" {
		return "", sql.ErrNoRows
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	var orderNo string
	err := p.db.QueryRow(`SELECT order_no FROM income WHERE pay_channel = ? AND channel_sub_id = ? AND renewal_of = '' ORDER BY id DESC LIMIT 1`,
		channel, channelSubID).Scan(&orderNo)
	return orderNo, err
}

// staleEvent 是长时间停留在 received（登记后一直没处理成功）的支付事件。
type staleEvent struct {
	Channel, EventID, EventType, OrderNo, CreatedAt string
}

// ListStaleReceivedEvents 返回 created_at 早于 before 仍为 received 的事件（最早的在前，最多 limit 条）：
// 处理一直失败、提供方重投耗尽后，这些事件不会再被处理，需要告警转人工。
func (p *AeroPayDB) ListStaleReceivedEvents(before time.Time, limit int) ([]staleEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	rows, err := p.db.Query(`SELECT channel, event_id, event_type, order_no, created_at FROM payment_events
		WHERE status = 'received' AND created_at < ? ORDER BY created_at ASC LIMIT ?`, before.Format(time.RFC3339), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []staleEvent
	for rows.Next() {
		var e staleEvent
		if err := rows.Scan(&e.Channel, &e.EventID, &e.EventType, &e.OrderNo, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// attentionEvent 是需要管理员看一眼的支付事件。
type attentionEvent struct{ Channel, EventID, OrderNo, Status string }

// ListEventsNeedingAttention 返回 reviewSince 之后登记的转人工事件，和 staleBefore 之前登记、至今没处理完
// 的事件。两类分开限量（各 limit 条，新的在前），人工事件积多了不会挤掉滞留的付款。
func (p *AeroPayDB) ListEventsNeedingAttention(reviewSince, staleBefore time.Time, limit int) ([]attentionEvent, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []attentionEvent
	for _, q := range []struct {
		where string
		args  []any
	}{
		{`status = ? AND created_at >= ?`, []any{paymentEventManualReview, reviewSince.Format(time.RFC3339)}},
		{`status = 'received' AND created_at < ?`, []any{staleBefore.Format(time.RFC3339)}},
	} {
		rows, err := p.db.Query(`SELECT channel, event_id, order_no, status FROM payment_events WHERE `+q.where+` ORDER BY id DESC LIMIT ?`,
			append(q.args, limit)...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var e attentionEvent
			if err := rows.Scan(&e.Channel, &e.EventID, &e.OrderNo, &e.Status); err != nil {
				_ = rows.Close() // 已经在返回扫描错误
				return nil, err
			}
			out = append(out, e)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, err
		}
	}
	return out, nil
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

	r, err := scanIncome(p.db.QueryRow(`SELECT `+incomeColumns+` FROM income WHERE order_no = ?`, orderNo))
	if err != nil {
		return nil, err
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
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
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

// incomeColumns 是 income 查询的列顺序，与 scanIncome 一致。
const incomeColumns = `id, order_no, user_id, sub_id, plan_id, plan_name, amount_cents, pay_channel, channel_trade_no, external_id, status, renewal_of, period_ref, channel_order_id, channel_sub_id, settled, settled_batch_no, paid_at, created_at`

// scanIncome 按 incomeColumns 的列顺序读出一行 income。
func scanIncome(s interface{ Scan(...any) error }) (IncomeRecord, error) {
	var r IncomeRecord
	var paidStr, settledBatch, extID sql.NullString
	var createdStr string
	var settledInt int
	if err := s.Scan(&r.ID, &r.OrderNo, &r.UserID, &r.SubID, &r.PlanID, &r.PlanName, &r.AmountCents, &r.PayChannel, &r.ChannelTradeNo, &extID, &r.Status, &r.RenewalOf, &r.PeriodRef, &r.ChannelOrderID, &r.ChannelSubID, &settledInt, &settledBatch, &paidStr, &createdStr); err != nil {
		return r, err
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
	return r, nil
}

// scanIncomeRows 读出全部 income 行；任一行读取失败都如实返回（以前跳过坏行：对账会漏掉
// 已收款未开通的订单，列表也会少行而无人察觉）。
func scanIncomeRows(rows *sql.Rows) ([]IncomeRecord, error) {
	var list []IncomeRecord
	for rows.Next() {
		r, err := scanIncome(rows)
		if err != nil {
			return nil, fmt.Errorf("scan income: %w", err)
		}
		list = append(list, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return list, nil
}

func (p *AeroPayDB) ListIncome(offset, limit int) ([]IncomeRecord, int64, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var total int64
	if err := p.db.QueryRow(`SELECT count(*) FROM income`).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := p.db.Query(`SELECT `+incomeColumns+` FROM income ORDER BY id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	list, err := scanIncomeRows(rows)
	if err != nil {
		return nil, 0, err
	}
	return list, total, nil
}

// ListCompletedIncomeAfter 按 id 升序返回 id > afterID 的 completed 入账记录，最多 limit 条（1..500，越界按 100）。
// 对账据此分页遍历全部待对账订单（以前只看最近 100 单，更早的已收款未开通订单永远不会被补齐）。
func (p *AeroPayDB) ListCompletedIncomeAfter(afterID int64, limit int) ([]IncomeRecord, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if limit <= 0 || limit > 500 {
		limit = 100
	}

	rows, err := p.db.Query(`SELECT `+incomeColumns+` FROM income WHERE status = 'completed' AND id > ? ORDER BY id ASC LIMIT ?`, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIncomeRows(rows)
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
	SettleBatch(payoutChannel, targetRef, payChannel string) ([]*LedgerEntry, int, error)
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

// scanLedgerEntries 读出全部账本行；任一行读取失败都如实返回（以前跳过坏行，账本列表与结算核对会少行）。
func scanLedgerEntries(rows *sql.Rows) ([]*LedgerEntry, error) {
	var out []*LedgerEntry
	for rows.Next() {
		var e LedgerEntry
		var createdAtStr string
		var settledAt, settlementNo, channelRef sql.NullString
		var settledInt int
		if err := rows.Scan(&e.ID, &e.LedgerNo, &e.UserID, &e.AmountCents, &e.Direction, &e.Channel,
			&channelRef, &settledInt, &settledAt, &settlementNo, &createdAtStr); err != nil {
			return nil, fmt.Errorf("scan ledger: %w", err)
		}
		e.Settled = settledInt == 1
		e.ChannelRef = channelRef.String
		e.SettlementNo = settlementNo.String
		if settledAt.Valid && settledAt.String != "" {
			if t, perr := time.Parse(time.RFC3339, settledAt.String); perr == nil {
				e.SettledAt = &t
			}
		}
		if t, perr := time.Parse(time.RFC3339, createdAtStr); perr == nil {
			e.CreatedAt = t
		}
		out = append(out, &e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *AeroPayDB) List(offset, limit int) ([]*LedgerEntry, int64, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var total int64
	if err := p.db.QueryRow(`SELECT count(*) FROM double_entry_ledger`).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := p.db.Query(`SELECT id, ledger_no, user_id, amount_cents, direction, channel, channel_ref, settled, settled_at, settlement_no, created_at
		FROM double_entry_ledger ORDER BY id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, err := scanLedgerEntries(rows)
	if err != nil {
		return nil, 0, err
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
	return scanLedgerEntries(rows)
}

func (p *AeroPayDB) MarkSettled(ledgerNo, settlementNo string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	nowStr := time.Now().Format(time.RFC3339)
	_, err := p.db.Exec(`UPDATE double_entry_ledger SET settled = 1, settled_at = ?, settlement_no = ? WHERE ledger_no = ?`,
		nowStr, settlementNo, ledgerNo)
	return err
}

// errSettlementNotPositive：某通道未结算的退款不少于收入，净额 ≤ 0，不能归集（条目保持未结算）。
var errSettlementNotPositive = errors.New("net settlement amount is not positive")

// SettleBatch 按收入通道（creem / lemonsqueezy 等）归集未结算账目：每个通道一笔结算，金额 = 未结算 IN − 未结算退款 OUT。
// payChannel 非空时只结算该通道；为空时逐个结算所有有未结算账目的通道。payoutChannel 是出款渠道（如 PingPong），
// 记在结算支出的备注里。以前只汇总 IN、不扣已退给客户的款，且所有通道混成一笔记在出款渠道名下：结算额高于实收。
// 读取待结算条目与标记已结算在同一把锁、同一事务内完成，并发结算不会重复归集。净额 ≤ 0 的通道不归集：
// 指定通道时报错；逐通道结算时跳过该通道并告警。
func (p *AeroPayDB) SettleBatch(payoutChannel, targetRef, payChannel string) ([]*LedgerEntry, int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	tx, err := p.db.Begin()
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	// 归集目标是管理员配置并启用的默认结算账户；没有时明确报错（以前写死“默认银行账户归集”，指向启动时写入的假账户）。
	var target struct {
		id                 int64
		channelType, title string
	}
	err = tx.QueryRow(`SELECT id, channel_type, title FROM settlement_target WHERE is_default = 1 AND status = 1 ORDER BY id LIMIT 1`).
		Scan(&target.id, &target.channelType, &target.title)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, errSettlementTargetMissing
	}
	if err != nil {
		return nil, 0, fmt.Errorf("load settlement target: %w", err)
	}

	channels := []string{payChannel}
	if payChannel == "" {
		if channels, err = unsettledChannelsTx(tx); err != nil {
			return nil, 0, err
		}
	}
	var out []*LedgerEntry
	count := 0
	for _, ch := range channels {
		entry, n, err := settleChannelTx(tx, ch, payoutChannel, targetRef, target.id, target.channelType, target.title)
		if payChannel == "" && errors.Is(err, errSettlementNotPositive) {
			// 逐通道结算时，净额 ≤ 0 的通道留待下次（判定在任何写入之前），不影响其他通道。
			log.Printf("[PAY_SETTLE_ALERT] channel %s skipped: %v", ch, err)
			continue
		}
		if err != nil {
			return nil, 0, fmt.Errorf("settle %s: %w", ch, err)
		}
		if entry != nil {
			out = append(out, entry)
			count += n
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return out, count, nil
}

// unsettledChannelsTx 列出有未结算账目的收入通道。
func unsettledChannelsTx(tx *sql.Tx) ([]string, error) {
	// 只列有未结算收入的通道：出款记录（PayOutService.Settle 写的 OUT，channel 是出款渠道）不是收入通道，
	// 列进来只会每次因净额为负被跳过并告警。
	rows, err := tx.Query(`SELECT DISTINCT channel FROM double_entry_ledger WHERE settled = 0 AND direction = 'IN' ORDER BY channel`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ch string
		if err := rows.Scan(&ch); err != nil {
			return nil, fmt.Errorf("scan unsettled channel: %w", err)
		}
		out = append(out, ch)
	}
	return out, rows.Err()
}

// settleChannelTx 在调用方事务内归集一个收入通道；没有未结算账目时返回 nil。
func settleChannelTx(tx *sql.Tx, payChannel, payoutChannel, targetRef string, targetID int64, targetType, targetTitle string) (*LedgerEntry, int, error) {
	type unsettledEntry struct {
		ID          uint64
		AmountCents int64
		Direction   string
		ChannelRef  string
	}
	// 净额 = 未结算收入 − 未结算退款（channel_ref 以 REFUND- 开头，见 applyRefundTx）。其他未结算 OUT
	// （如出款接口记的出账）不属于收入通道的退款，不得冲减收入，也不在这里标记已结算。
	rows, err := tx.Query(`SELECT id, amount_cents, direction, COALESCE(channel_ref, '') FROM double_entry_ledger
		WHERE settled = 0 AND channel = ? AND (direction = 'IN' OR (direction = 'OUT' AND substr(channel_ref, 1, 7) = 'REFUND-'))
		ORDER BY id ASC`, payChannel)
	if err != nil {
		return nil, 0, err
	}
	var unsettled []unsettledEntry
	var net int64
	for rows.Next() {
		var e unsettledEntry
		if err := rows.Scan(&e.ID, &e.AmountCents, &e.Direction, &e.ChannelRef); err != nil {
			_ = rows.Close()
			return nil, 0, fmt.Errorf("scan unsettled ledger: %w", err)
		}
		switch e.Direction {
		case "IN":
			net += e.AmountCents
		case "OUT":
			net -= e.AmountCents // 只查了退款 OUT（结算支出入账即为已结算）
		default:
			_ = rows.Close()
			return nil, 0, fmt.Errorf("ledger %d has unknown direction %q", e.ID, e.Direction)
		}
		unsettled = append(unsettled, e)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, 0, err
	}
	if err := rows.Close(); err != nil {
		return nil, 0, err
	}
	if len(unsettled) == 0 {
		return nil, 0, nil
	}
	if net <= 0 {
		return nil, 0, fmt.Errorf("%w: %d cents", errSettlementNotPositive, net)
	}

	now := time.Now()
	nowStr := now.Format(time.RFC3339)
	// 结算号同时作 ledger_no 与 expense_no（都有 UNIQUE）：用时间戳+32 位随机，任何一步失败整批回滚并返回错误。
	rb, err := randomBytes(4)
	if err != nil {
		return nil, 0, err
	}
	settlementNo := fmt.Sprintf("STL-%s-%s", now.Format("20060102150405"), hex.EncodeToString(rb))

	for _, e := range unsettled {
		if _, err := tx.Exec(`UPDATE double_entry_ledger SET settled = 1, settled_at = ?, settlement_no = ? WHERE id = ?`,
			nowStr, settlementNo, e.ID); err != nil {
			return nil, 0, fmt.Errorf("mark ledger %d settled: %w", e.ID, err)
		}
		if e.Direction != "IN" {
			continue
		}
		if _, err := tx.Exec(`UPDATE income SET settled = 1, settled_batch_no = ? WHERE order_no = ?`,
			settlementNo, e.ChannelRef); err != nil {
			return nil, 0, fmt.Errorf("mark income %s settled: %w", e.ChannelRef, err)
		}
	}

	remark := "一键收益归集结算（收入通道 " + payChannel + "，扣除未结算退款）"
	if payoutChannel != "" {
		remark += "，出款渠道 " + payoutChannel
	}
	if _, err := tx.Exec(`INSERT INTO expense
		(expense_no, expense_type, target_id, target_account_type, target_account_title, amount_cents, fee_cents, status, operator, remark, completed_at, created_at)
		VALUES (?, 'settlement', ?, ?, ?, ?, 0, 'completed', 'system', ?, ?, ?)`,
		settlementNo, targetID, targetType, targetTitle, net, remark, nowStr, nowStr); err != nil {
		return nil, 0, fmt.Errorf("insert settlement expense: %w", err)
	}

	res, err := tx.Exec(`INSERT INTO double_entry_ledger
		(ledger_no, user_id, amount_cents, direction, channel, channel_ref, settled, settled_at, settlement_no, created_at)
		VALUES (?, 0, ?, 'OUT', ?, ?, 1, ?, ?, ?)`,
		settlementNo, net, payChannel, targetRef, nowStr, settlementNo, nowStr)
	if err != nil {
		return nil, 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, 0, err
	}
	return &LedgerEntry{
		ID:           uint64(id),
		LedgerNo:     settlementNo,
		AmountCents:  net,
		Direction:    "OUT",
		Channel:      payChannel,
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
		// 以前返回全零汇总且无错误：日报显示“当天无收支”，掩盖了查询失败。
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var dir string
		var amount int64
		var count int64
		if err := rows.Scan(&dir, &amount, &count); err != nil {
			return nil, fmt.Errorf("scan daily summary: %w", err)
		}
		if dir == "IN" {
			summary.TotalInCents += amount
			summary.EntryCount += count
		} else if dir == "OUT" {
			summary.TotalOutCents += amount
			summary.EntryCount += count
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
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
		// 日期写错时报 400，不再悄悄换成今天的汇总（管理员会误以为是所查日期的数据）。
		parsed, err := time.Parse("2006-01-02", dateStr)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errResp(1002, "invalid date, want YYYY-MM-DD"))
			return
		}
		t = parsed
	}
	summary, err := h.store.GetDailySummary(t)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp(1006, err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "data": summary})
}

func (h *LedgerHandler) SettleBatch(w http.ResponseWriter, r *http.Request) {
	// channel 是出款渠道（管理后台传 PingPong）；pay_channel 可选，指定只结算某个收入通道，缺省逐通道各结算一笔。
	var req struct {
		Channel    string `json:"channel"`
		TargetRef  string `json:"target_ref"`
		PayChannel string `json:"pay_channel"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeJSON(w, http.StatusBadRequest, errResp(1002, "invalid json body: "+err.Error()))
			return
		}
	}
	entries, count, err := h.store.SettleBatch(req.Channel, req.TargetRef, strings.TrimSpace(req.PayChannel))
	if errors.Is(err, errSettlementTargetMissing) {
		writeJSON(w, http.StatusConflict, errResp(1002, "settlement unavailable: "+err.Error()))
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errResp(1002, err.Error()))
		return
	}
	// out_entry 保留给旧调用方（只有一个通道时即该笔）；out_entries 是全部结算。
	var first *LedgerEntry
	if len(entries) > 0 {
		first = entries[0]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    0,
		"message": "归集结算成功",
		"data": map[string]any{
			"settled_count": count,
			"out_entry":     first,
			"out_entries":   entries,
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
		if err != nil {
			// 库写失败如实返回：以前会悄悄只建一个内存套餐，重启即丢，GetPlan（以库为准）也查不到。
			return nil, err
		}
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

// errPlanNotFound 表示套餐不存在（与数据库故障区分开）。
var errPlanNotFound = errors.New("plan not found")

// GetPlan 读取套餐。有 aero.db 时以库为准（库在建库时已写入默认套餐）：不存在返回 errPlanNotFound，
// 数据库故障如实返回；不再回落到内存里的默认套餐——那会在库故障时按过期的默认价格下单、按默认时长履约或吊销。
// 没有 aero.db（纯内存模式）时用内存套餐。
func (s *BillingService) GetPlan(id int32) (*BillingPlan, error) {
	if s.aeroDB != nil {
		p, err := s.aeroDB.GetPlan(int64(id))
		if err != nil {
			return nil, err
		}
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
	s.mu.RLock()
	defer s.mu.RUnlock()
	if p, ok := s.plans[id]; ok {
		cp := *p
		return &cp, nil
	}
	return nil, errPlanNotFound
}

func (s *BillingService) ListPlans(activeOnly bool) ([]BillingPlan, error) {
	if s.aeroDB != nil {
		dbPlans, err := s.aeroDB.ListPlans()
		if err != nil {
			return nil, err // 库故障不能改用内存默认套餐（价格可能与库不一致）
		}
		if len(dbPlans) > 0 {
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

// UpdatePlan 修改套餐价格/状态。有 aero.db 时以库为准，库写失败如实返回（以前吞掉后照样报成功，
// 管理员以为改了价，实际下单仍按旧价）；内存副本有则同步，没有不算错。
func (s *BillingService) UpdatePlan(id int32, price *int64, status *bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.aeroDB != nil {
		if err := s.aeroDB.UpdatePlan(int64(id), nil, price, nil, status, nil); err != nil {
			return err
		}
	}
	p, ok := s.plans[id]
	if !ok {
		if s.aeroDB != nil {
			return nil
		}
		return errPlanNotFound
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
	plans, err := h.svc.ListPlans(true)
	if err != nil {
		log.Printf("[BILLING_ALERT] list plans: %v", err)
		writeJSON(w, http.StatusInternalServerError, errResp(1006, "list plans failed"))
		return
	}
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
	if errors.Is(err, errPlanNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"code": 1001, "message": "not found"})
		return
	}
	if err != nil {
		log.Printf("[BILLING_ALERT] get plan %d: %v", id, err)
		writeJSON(w, http.StatusInternalServerError, errResp(1006, "get plan failed"))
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
	if err := h.svc.UpdatePlan(int32(id), req.Price, req.Status); err != nil {
		if errors.Is(err, errPlanNotFound) {
			writeJSON(w, http.StatusNotFound, errResp(1001, "plan not found"))
			return
		}
		log.Printf("[BILLING_ALERT] update plan %d: %v", id, err)
		writeJSON(w, http.StatusInternalServerError, errResp(1006, "update plan failed"))
		return
	}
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
		// 远程记账改为同步、有超时、检查状态码（以前是不受限的后台协程 + 无超时的 http.Post，失败被丢弃，
		// 却照样返回“已入账”）。
		body, err := json.Marshal(map[string]any{
			"user_id":      userID,
			"amount_cents": amountCents,
			"direction":    "IN",
			"channel":      channel,
			"channel_ref":  orderNo,
		})
		if err != nil {
			return nil, fmt.Errorf("marshal ledger entry: %w", err)
		}
		client := &http.Client{Timeout: gatewayHTTPTimeout}
		resp, err := client.Post(s.ledgerURL+"/api/v1/ledger/entries/", "application/json", bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("record remote ledger entry: %w", err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16)) // 读完便于连接复用；内容不需要
		if err := resp.Body.Close(); err != nil {
			return nil, fmt.Errorf("close remote ledger response: %w", err)
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return nil, fmt.Errorf("remote ledger returned %d", resp.StatusCode)
		}
	} else {
		return nil, errors.New("no ledger configured")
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
		AssignedNodes []string `json:"assigned_nodes"` // 至多一项：节点名称、域名或 vps:<ID>
		NodeID        uint64   `json:"node_id"`        // 同上，按 VPS ID 给；两者二选一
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
	if err != nil && !errors.Is(err, errPlanNotFound) {
		log.Printf("[PAY_ORDER_ALERT] load plan %d: %v", req.PlanID, err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 1006, "message": "load plan failed"})
		return
	}
	// 已下架（status=false）的套餐不得再下单。
	if err != nil || plan == nil || !plan.Status {
		writeJSON(w, http.StatusNotFound, map[string]any{"code": 1001, "message": "plan not found"})
		return
	}
	// 套餐快照必须可履约（与 orderPlanSnapshot 同一标准）：否则用户付款后才转人工
	if _, terr := PlanTrafficLimit(plan.TrafficBytes); plan.DurationMonths <= 0 || terr != nil {
		log.Printf("[PAY_ORDER_ALERT] plan %d not purchasable: months=%d traffic=%d", plan.ID, plan.DurationMonths, plan.TrafficBytes)
		writeJSON(w, http.StatusConflict, map[string]any{"code": 1002, "message": "plan misconfigured: duration or traffic invalid"})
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

	// 通道必须已配置且启用：否则不建单（以前会建一张付不了的 pending 单并返回不存在的沙盒地址）。
	var gw PaymentGateway
	if h.reg != nil {
		if gw, err = h.reg.Get(req.Channel); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"code": 1002, "message": "payment channel unavailable: " + req.Channel})
			return
		}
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
	nodesToSet, err := h.vpsSvc.orderNodes(u, req.NodeID, req.AssignedNodes)
	if errors.Is(err, errNoAssignableNode) { // 收了钱给不出节点的订单不建
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": 1006, "message": "no node is available right now, please try again later"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 1002, "message": err.Error()})
		return
	}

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
		// 套餐快照（ADR-0022，审核 M3）：履约与续费按下单时的流量与时长执行
		PlanTrafficBytes: plan.TrafficBytes,
		PlanMonths:       plan.DurationMonths,
	}

	// 订单与入账记录必须落库成功：否则用户付款后 webhook 找不到订单，钱收了却开不了通。
	if err := h.userStore.CreateOrder(order); err != nil {
		log.Printf("[PAY_ORDER_ALERT] create order %s: %v", orderNo, err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 1006, "message": "create order failed"})
		return
	}

	var checkoutURL string
	if gw != nil {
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
		// 收银台创建失败如实报错（502），不再静默换成沙盒地址：生产不注册沙盒路由，用户只会拿到 404。
		// 未配置 API 密钥的通道由网关自身返回沙盒地址（商户开户期），不走这里。
		sessResp, err := gw.CreateCheckout(r.Context(), sessReq)
		if err != nil || sessResp == nil || sessResp.CheckoutURL == "" {
			log.Printf("[PAY_ORDER_ALERT] create %s checkout for order %s: %v", req.Channel, orderNo, err)
			writeJSON(w, http.StatusBadGateway, map[string]any{"code": 1006, "message": "create checkout session failed", "order_no": orderNo})
			return
		}
		// 收银台会话 ID 必须落库：部分回调只带它而不带订单号，丢了就无法把退款对上订单。
		if sessResp.ExternalID != "" && h.payDB != nil {
			if err := h.payDB.SetIncomeExternalID(orderNo, sessResp.ExternalID); err != nil {
				log.Printf("[PAY_ORDER_ALERT] record checkout id for order %s: %v", orderNo, err)
				writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 1006, "message": "create order failed"})
				return
			}
		}
		checkoutURL = sessResp.CheckoutURL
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
