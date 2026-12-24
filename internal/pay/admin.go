package pay

// 管理员账号（ADR-0035）：pay 里的一个带管理员标记的账号，订阅靠赠送一个下架的长期不限量套餐。

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	adminPlan        = "admin"
	adminPlanMonths  = 120
	adminMaxDevices  = 10
	adminRenewBefore = 365 * day // 剩余不足一年时再赠一期
	systemActor      = "system"
)

// EnsureAdmin 保证管理员账号与它的套餐存在；可重复调用。password 只在新建账号时调用。
// 已有管理员（按标记找，它可能改过名）就沿用；username 只用于首次创建。
// 还没有管理员而同名账号已存在时报错，不提升它的权限。
func (v *Service) EnsureAdmin(ctx context.Context, username string, password func() (string, error)) error {
	var uid string
	var admin bool
	var expire int64
	err := v.db.QueryRowContext(ctx, "SELECT uid,admin,expire_at FROM users WHERE admin=1 OR username=? ORDER BY admin DESC, created_at LIMIT 1", username).Scan(&uid, &admin, &expire)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if uid, err = v.createAdmin(ctx, username, password); err != nil {
			return fmt.Errorf("create admin: %w", err)
		}
	case err != nil:
		return fmt.Errorf("ensure admin: %w", err)
	case !admin:
		return fmt.Errorf("%w: account %q exists and is not an administrator", ErrConflict, username)
	}
	if expire > v.now().Add(adminRenewBefore).Unix() {
		return nil
	}
	// 套餐不存在才建：后台改过的设备数等保持不变。
	if _, err := v.db.ExecContext(ctx,
		`INSERT INTO plans(plan_code,name,months,days,traffic_limit,max_devices,price_cents,currency,on_sale,sort)
		 VALUES(?,'管理员',?,0,?,?,0,'CNY',0,0) ON CONFLICT(plan_code) DO NOTHING`,
		adminPlan, adminPlanMonths, Unlimited, adminMaxDevices); err != nil {
		return fmt.Errorf("admin plan: %w", err)
	}
	return v.Grant(ctx, systemActor, uid, adminPlan)
}

// createAdmin 直接建账号：管理员没有邮箱，不走注册校验。
func (v *Service) createAdmin(ctx context.Context, username string, password func() (string, error)) (string, error) {
	if !rxUsername.MatchString(username) {
		return "", fmt.Errorf("%w: username", ErrInvalid)
	}
	secret, err := password()
	if err != nil {
		return "", err
	}
	if !strongEnough(secret) {
		return "", fmt.Errorf("%w: password", ErrInvalid)
	}
	hash, err := v.hashPassword(ctx, secret)
	if err != nil {
		return "", err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	uid := hex.EncodeToString(raw)
	err = v.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO users(uid,username,password_hash,status,admin,created_at) VALUES(?,?,?,'active',1,?)",
			uid, username, hash, v.now().Unix()); err != nil {
			return err
		}
		return v.audit(ctx, tx, systemActor, "create_admin", uid)
	})
	return uid, err
}
