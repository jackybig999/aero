package pay

// 登录会话与密码。会话令牌无状态：uid.过期时间.签名，签名含当前密码哈希，
// 所以改密码后旧令牌立即失效；停用、注销的账号同样立即失效。

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// SessionTTL 是会话有效期。
const SessionTTL = 7 * day

// Account 是登录身份。
type Account struct {
	UID, Username string
	Admin         bool
}

func (s *Store) sign(uid string, expires int64, passwordHash string) string {
	m := hmac.New(sha256.New, s.keys.session)
	m.Write([]byte(uid + "." + strconv.FormatInt(expires, 10) + "." + passwordHash))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// account 读在用账号及其密码哈希；停用、注销、不存在一律 ErrAuth。
func (s *Store) account(ctx context.Context, uid string) (Account, string, error) {
	a := Account{UID: uid}
	var hash string
	err := s.db.QueryRowContext(ctx, "SELECT username,admin,password_hash FROM users WHERE uid=? AND status='active'", uid).
		Scan(&a.Username, &a.Admin, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, "", ErrAuth
	} else if err != nil {
		return Account{}, "", fmt.Errorf("account: %w", err)
	}
	return a, hash, nil
}

// NewSession 给在用账号签发会话令牌。调用前须已验证身份（Authenticate 或注册成功）。
func (s *Store) NewSession(ctx context.Context, uid string) (string, Account, error) {
	a, hash, err := s.account(ctx, uid)
	if err != nil {
		return "", Account{}, err
	}
	return s.token(uid, hash), a, nil
}

func (s *Store) token(uid, passwordHash string) string {
	expires := s.now().Add(SessionTTL).Unix()
	return uid + "." + strconv.FormatInt(expires, 10) + "." + s.sign(uid, expires, passwordHash)
}

// Login 校验账号密码并签发会话。
func (s *Store) Login(ctx context.Context, login, password string) (string, Account, error) {
	uid, verified, err := s.authenticate(ctx, login, password)
	if err != nil {
		return "", Account{}, err
	}
	a, _, err := s.account(ctx, uid)
	if err != nil {
		return "", Account{}, err
	}
	return s.token(uid, verified), a, nil
}

// Session 校验令牌并返回当前身份（是否管理员以库里现值为准）。
func (s *Store) Session(ctx context.Context, token string) (Account, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(parts[0]) != 32 {
		return Account{}, ErrAuth
	}
	expires, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || !time.Unix(expires, 0).After(s.now()) {
		return Account{}, ErrAuth
	}
	a, hash, err := s.account(ctx, parts[0])
	if err != nil {
		return Account{}, err
	}
	if !hmac.Equal([]byte(parts[2]), []byte(s.sign(a.UID, expires, hash))) {
		return Account{}, ErrAuth
	}
	return a, nil
}

// ChangePassword 是用户改自己的密码：旧密码必须对。已签发的会话随之失效。
func (s *Store) ChangePassword(ctx context.Context, uid, old, next string) error {
	_, hash, err := s.account(ctx, uid)
	if err != nil {
		return err
	}
	if old == "" || len(old) > maxPassword {
		return ErrAuth
	}
	ok, err := s.checkPassword(ctx, hash, old)
	if err != nil {
		return err
	}
	if !ok {
		return ErrAuth
	}
	return s.setPassword(ctx, uid, uid, next, hash)
}

// ChangeUsername 是改自己的用户名：当前密码必须对。会话按 uid 签发，不受影响。
func (s *Store) ChangeUsername(ctx context.Context, uid, password, next string) error {
	a, hash, err := s.account(ctx, uid)
	if err != nil {
		return err
	}
	if password == "" || len(password) > maxPassword {
		return ErrAuth
	}
	ok, err := s.checkPassword(ctx, hash, password)
	if err != nil {
		return err
	}
	if !ok {
		return ErrAuth
	}
	name := strings.ToLower(strings.TrimSpace(next))
	if !rxUsername.MatchString(name) {
		return fmt.Errorf("%w: username", ErrInvalid)
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		var taken int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE username=? AND uid<>?", name, uid).Scan(&taken); err != nil {
			return fmt.Errorf("set username: %w", err)
		}
		if taken > 0 {
			return fmt.Errorf("%w: username", ErrConflict)
		}
		res, err := tx.ExecContext(ctx, "UPDATE users SET username=? WHERE uid=? AND status<>'closed' AND password_hash=?", name, uid, hash)
		if err != nil {
			return fmt.Errorf("set username: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errors.Join(err, ErrAuth)
		}
		return s.audit(ctx, tx, a.Username, "set_username", uid)
	})
}

// SetPassword 是管理员重置密码。
func (s *Store) SetPassword(ctx context.Context, actor, uid, next string) error {
	if actor == "" {
		return fmt.Errorf("%w: actor", ErrInvalid)
	}
	return s.setPassword(ctx, actor, uid, next, "")
}

// setPassword 写新密码；verified 非空时要求库里仍是那份哈希，否则说明期间已被别人改过。
func (s *Store) setPassword(ctx context.Context, actor, uid, next, verified string) error {
	if !strongEnough(next) {
		return fmt.Errorf("%w: password", ErrInvalid)
	}
	hash, err := s.hashPassword(ctx, next)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			"UPDATE users SET password_hash=?1 WHERE uid=?2 AND status<>'closed' AND (?3='' OR password_hash=?3)",
			hash, uid, verified)
		if err != nil {
			return fmt.Errorf("set password: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			missing := ErrNotFound
			if verified != "" {
				missing = ErrAuth
			}
			return errors.Join(err, missing)
		}
		return s.audit(ctx, tx, actor, "set_password", uid)
	})
}
