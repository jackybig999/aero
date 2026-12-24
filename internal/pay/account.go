package pay

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/crypto/argon2"
)

var (
	rxUsername = regexp.MustCompile(`^[a-z0-9_]{3,32}$`)
	rxEmail    = regexp.MustCompile(`^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$`)
	rxPhone    = regexp.MustCompile(`^[0-9]{6,20}$`)
)

// argon2id 取 OWASP 最低参数（19 MiB、2 轮、1 并行）；小机器上并发登录会放大内存，故限并发。
const (
	argonMemoryKiB = 19 * 1024
	argonTime      = 2
	argonKeyLen    = 32
	maxHashes      = 4
	minPassword    = 8
	maxPassword    = 128
	maxEmail       = 254
)

// NewAccount 是注册入参。用户名与邮箱不区分大小写；电话可空。
type NewAccount struct {
	Username, Email, Phone, Password string
}

// Register 校验、归一化并创建账号，返回 uid。
func (s *Store) Register(ctx context.Context, a NewAccount) (string, error) {
	name := strings.ToLower(strings.TrimSpace(a.Username))
	email := strings.ToLower(strings.TrimSpace(a.Email))
	// 只留数字：带不带 "+" 是同一个号码。
	phone := strings.TrimPrefix(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(a.Phone)), "+")
	switch {
	case !rxUsername.MatchString(name):
		return "", fmt.Errorf("%w: username", ErrInvalid)
	case len(email) > maxEmail || !rxEmail.MatchString(email):
		return "", fmt.Errorf("%w: email", ErrInvalid)
	case phone != "" && !rxPhone.MatchString(phone):
		return "", fmt.Errorf("%w: phone", ErrInvalid)
	case !strongEnough(a.Password):
		return "", fmt.Errorf("%w: password", ErrInvalid)
	}

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	uid := hex.EncodeToString(raw)
	emailEnc, err := s.keys.encrypt(email, "email:"+uid)
	if err != nil {
		return "", err
	}
	var phoneEnc []byte
	var phoneIdx sql.NullString
	if phone != "" {
		if phoneEnc, err = s.keys.encrypt(phone, "phone:"+uid); err != nil {
			return "", err
		}
		phoneIdx = sql.NullString{String: s.keys.fingerprint(phone), Valid: true}
	}
	hash, err := s.hashPassword(ctx, a.Password)
	if err != nil {
		return "", err
	}

	emailIdx := s.keys.fingerprint(email)
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var taken int
		if err := tx.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM users WHERE username=? OR email_idx=? OR phone_idx=?",
			name, emailIdx, phoneIdx).Scan(&taken); err != nil {
			return err
		}
		if taken > 0 {
			return fmt.Errorf("%w: username, email or phone", ErrConflict)
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO users(uid,username,email_enc,email_idx,phone_enc,phone_idx,password_hash,status,created_at)
			 VALUES(?,?,?,?,?,?,?,'active',?)`,
			uid, name, emailEnc, emailIdx, phoneEnc, phoneIdx, hash, s.now().Unix())
		return err
	})
	if err != nil {
		return "", fmt.Errorf("register: %w", err)
	}
	return uid, nil
}

// Authenticate 用用户名或邮箱加密码登录。账号不存在、已停用、密码错误一律返回 ErrAuth。
func (s *Store) Authenticate(ctx context.Context, login, password string) (string, error) {
	uid, _, err := s.authenticate(ctx, login, password)
	return uid, err
}

// authenticate 另返回通过校验的那份密码哈希：会话须用它签名，期间密码被重置时令牌即失效。
func (s *Store) authenticate(ctx context.Context, login, password string) (string, string, error) {
	login = strings.ToLower(strings.TrimSpace(login))
	if login == "" || len(login) > maxEmail || password == "" || len(password) > maxPassword {
		return "", "", ErrAuth
	}
	query, arg := "SELECT uid,password_hash FROM users WHERE username=? AND status='active'", login
	if strings.Contains(login, "@") {
		query, arg = "SELECT uid,password_hash FROM users WHERE email_idx=? AND status='active'", s.keys.fingerprint(login)
	}
	var uid, hash string
	err := s.db.QueryRowContext(ctx, query, arg).Scan(&uid, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		// 账号不存在也做一次同样开销的计算，避免靠耗时探测用户名。
		if _, err := s.hashPassword(ctx, password); err != nil {
			return "", "", err
		}
		return "", "", ErrAuth
	}
	if err != nil {
		return "", "", fmt.Errorf("authenticate: %w", err)
	}
	ok, err := s.checkPassword(ctx, hash, password)
	if err != nil {
		return "", "", err
	}
	if !ok {
		return "", "", ErrAuth
	}
	return uid, hash, nil
}

func strongEnough(p string) bool {
	if len(p) < minPassword || len(p) > maxPassword {
		return false
	}
	lower := strings.ToLower(p)
	return strings.ContainsAny(lower, "abcdefghijklmnopqrstuvwxyz") && strings.ContainsAny(p, "0123456789")
}

func (s *Store) argon(ctx context.Context, password string, salt []byte) ([]byte, error) {
	select {
	case s.hashes <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-s.hashes }()
	return argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKiB, 1, argonKeyLen), nil
}

// hashPassword 返回 "<salt>$<key>"（base64 无填充）。改参数时须加版本前缀。
func (s *Store) hashPassword(ctx context.Context, password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := s.argon(ctx, password, salt)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return enc.EncodeToString(salt) + "$" + enc.EncodeToString(key), nil
}

func (s *Store) checkPassword(ctx context.Context, hash, password string) (bool, error) {
	saltText, keyText, found := strings.Cut(hash, "$")
	salt, serr := base64.RawStdEncoding.DecodeString(saltText)
	want, kerr := base64.RawStdEncoding.DecodeString(keyText)
	if !found || serr != nil || kerr != nil {
		return false, errors.New("pay: stored password hash is malformed")
	}
	got, err := s.argon(ctx, password, salt)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
