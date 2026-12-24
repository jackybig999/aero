// Package pay 管账号与钱：账号、套餐、订单、账本、收款渠道（ADR-0035）。只读写自己的 pay.db。
package pay

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaSQL string

const schemaVersion = 2

// 调用方按这些错误分类响应；细节用 %w 附加。
var (
	ErrInvalid  = errors.New("pay: invalid input")
	ErrConflict = errors.New("pay: already exists")
	ErrNotFound = errors.New("pay: not found")
	ErrAuth     = errors.New("pay: authentication failed")
	// ErrCancelPending：自动续费已在本地停止，渠道侧取消失败、稍后重试。
	ErrCancelPending = errors.New("pay: auto renewal not yet cancelled at the payment channel")
)

// Store 是 pay.db 的唯一写入者。单连接：写事务天然串行，事务内“先查再写”不会被插队。
type Store struct {
	db     *sql.DB
	keys   keys
	now    func() time.Time
	hashes chan struct{} // 限制同时进行的 argon2 计算数
}

// Open 打开（或创建）dir 下的 pay.db 与 pay.key。库版本不认识时拒绝打开。
func Open(ctx context.Context, dir string) (*Store, error) {
	path := filepath.Join(dir, "pay.db")
	// 库已存在时不许生成新密钥：新密钥解不开旧数据，还会让邮箱查重失效。
	info, err := os.Stat(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("open pay.db: %w", err)
	}
	fresh := info == nil || info.Size() == 0
	k, err := loadKeys(filepath.Join(dir, keyFile), fresh)
	if err != nil {
		return nil, err
	}
	if err := createPrivate(path); err != nil {
		return nil, fmt.Errorf("open pay.db: %w", err)
	}
	// synchronous=FULL：已确认的收款在断电后不能丢。
	dsn := "file:" + url.PathEscape(path) +
		"?_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open pay.db: %w", err)
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, keys: k, now: time.Now, hashes: make(chan struct{}, maxHashes)}
	if err := s.migrate(ctx); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return s, nil
}

// Close 关闭数据库。
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var v int
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
			return fmt.Errorf("read schema version: %w", err)
		}
		switch v {
		case schemaVersion:
			return s.checkKey(ctx, tx)
		case 1:
			if _, err := tx.ExecContext(ctx,
				"ALTER TABLE users ADD COLUMN admin INTEGER NOT NULL DEFAULT 0 CHECK (admin IN (0,1))"); err != nil {
				return fmt.Errorf("migrate schema to 2: %w", err)
			}
			if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)); err != nil {
				return err
			}
			return s.checkKey(ctx, tx)
		case 0:
			if _, err := tx.ExecContext(ctx, schemaSQL); err != nil {
				return fmt.Errorf("create schema: %w", err)
			}
			check, err := s.keys.encrypt(keyCheck, keyCheck)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO meta(name,value) VALUES(?,?)", keyCheck, check); err != nil {
				return fmt.Errorf("store key check: %w", err)
			}
			_, err = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", schemaVersion))
			return err
		default:
			return fmt.Errorf("pay.db schema version %d is not supported (want %d)", v, schemaVersion)
		}
	})
}

const keyCheck = "key_check"

// checkKey 确认 pay.key 就是建库时那一把。
func (s *Store) checkKey(ctx context.Context, tx *sql.Tx) error {
	var blob []byte
	if err := tx.QueryRowContext(ctx, "SELECT value FROM meta WHERE name=?", keyCheck).Scan(&blob); err != nil {
		return fmt.Errorf("read key check: %w", err)
	}
	if _, err := s.keys.decrypt(blob, keyCheck); err != nil {
		return fmt.Errorf("%s does not belong to this pay.db: %w", keyFile, err)
	}
	return nil
}

// createPrivate 以 0600 建空库文件（WAL、SHM 沿用库文件权限）；已存在则不动。
func createPrivate(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// tx 在一个写事务里执行 fn；fn 返回错误则整体回滚。
func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // Commit 之后 Rollback 返回 ErrTxDone，可忽略
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
