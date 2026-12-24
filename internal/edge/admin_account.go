// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	adminAccountFile      = "admin_account.json"
	adminUsernameAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	adminPasswordAlphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	edgeArgonMemKiB       = 19 * 1024
	// adminAccountLockFile 是账号写操作的跨进程锁文件（与实例锁 edge.lock 分开：服务进程整个生命周期都持有实例锁）。
	adminAccountLockFile = "admin_account.lock"
	// defaultAdminAccountLockTimeout 是获取跨进程锁的最长等待；持锁区间只有读、改、写文件，正常远小于它。
	defaultAdminAccountLockTimeout = 10 * time.Second
)

var (
	// ErrAdminAccountNotFound 表示节点管理员账号尚未初始化。
	ErrAdminAccountNotFound = errors.New("admin account not initialized")
	// ErrAdminPasswordInvalid 表示新密码长度不合规（10..128 字节）。
	ErrAdminPasswordInvalid = errors.New("password length must be 10..128 bytes")
	// ErrAdminUsernameInvalid 表示新用户名不合规（它同时是管理员订阅链接的前缀，只收小写字母与数字）。
	ErrAdminUsernameInvalid = errors.New("username must be 3..32 lowercase letters or digits")
	// ErrAdminAccountExists 表示节点管理员账号已存在，拒绝覆盖。
	ErrAdminAccountExists = errors.New("admin account already exists")
	// ErrAdminAccountChanged 表示改密码期间账号文件被别的进程改动，已放弃写入。
	ErrAdminAccountChanged = errors.New("admin account changed concurrently")
	// ErrAdminAccountLockTimeout 表示在超时内没拿到账号文件的跨进程锁（另一个进程正在写）。
	ErrAdminAccountLockTimeout = errors.New("admin account lock timeout")
	adminUserRx                = regexp.MustCompile(`^[a-z0-9]{3,32}$`)
	edgeArgonParams            = fmt.Sprintf("v=%d$m=%d,t=2,p=1", argon2.Version, edgeArgonMemKiB)
	dummyAdminOnce             sync.Once
	dummyAdminHash             string
)

// AdminAccount 为不含口令哈希的只读管理员账号元数据。
type AdminAccount struct {
	Username  string `json:"username"`
	Epoch     int64  `json:"epoch"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

// String 返回脱敏摘要，永不含口令或哈希。
func (a AdminAccount) String() string {
	return fmt.Sprintf("AdminAccount{username=%s, epoch=%d}", a.Username, a.Epoch)
}

type adminAccountRecord struct {
	AdminAccount
	PasswordHash string `json:"password_hash"`
}

// AdminAccountStore 定义节点管理员账号的窄存储接口（便于后续迁移 SQLite）。
type AdminAccountStore interface {
	Load() (AdminAccount, error)
	Init() (username, password string, err error)
	SetPassword(password string) (epoch int64, err error)
	SetUsername(username string) (epoch int64, err error)
	Verify(username, password string) (ok bool, epoch int64, err error)
}

type fileAdminAccountStore struct {
	mu          sync.Mutex // 进程内串行；跨进程由 lockAdminAccountFile 的文件锁保证
	dir         string
	lockTimeout time.Duration
}

// OpenAdminAccountStore 打开基于数据目录文件的管理员账号库。
func OpenAdminAccountStore(dataDir string) AdminAccountStore {
	return &fileAdminAccountStore{dir: dataDir, lockTimeout: defaultAdminAccountLockTimeout}
}

// lock 先取进程内锁，再取跨进程文件锁；返回的 unlock 按相反顺序释放。
// 命令行 `aero-edge admin passwd` 与服务进程各自打开账号库，只有文件锁能让两者的读-改-写互斥。
func (s *fileAdminAccountStore) lock() (func(), error) {
	if s.dir == "" {
		return nil, errors.New("empty data dir")
	}
	s.mu.Lock()
	unlockFile, err := lockAdminAccountFile(filepath.Join(s.dir, adminAccountLockFile), s.lockTimeout)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	return func() {
		unlockFile()
		s.mu.Unlock()
	}, nil
}

func (s *fileAdminAccountStore) path() string { return filepath.Join(s.dir, adminAccountFile) }

// ValidAdminUsername 校验管理员用户名是否为 3~32 位小写字母或数字。
func ValidAdminUsername(s string) bool { return adminUserRx.MatchString(s) }

// GenerateAdminPassword 生成 20 位随机管理员密码（去除易混淆字符）。
func GenerateAdminPassword() (string, error) { return randomFromAlphabet(adminPasswordAlphabet, 20) }

func randomFromAlphabet(alphabet string, length int) (string, error) {
	limit, out, b := byte(256-(256%len(alphabet))), make([]byte, length), make([]byte, 1)
	for i := 0; i < length; {
		if _, err := rand.Read(b); err != nil {
			return "", fmt.Errorf("rand read: %w", err)
		}
		if b[0] < limit {
			out[i], i = alphabet[int(b[0])%len(alphabet)], i+1
		}
	}
	return string(out), nil
}

func hashEdgePassword(password string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt) // Go 1.24 起 crypto/rand.Read 不会返回错误（失败时进程终止），与 internal/pay 的账号口令同参数
	key := argon2.IDKey([]byte(password), salt, 2, edgeArgonMemKiB, 1, 32)
	enc := base64.RawStdEncoding
	return "argon2id$" + edgeArgonParams + "$" + enc.EncodeToString(salt) + "$" + enc.EncodeToString(key)
}

func getDummyAdminHash() string {
	dummyAdminOnce.Do(func() { dummyAdminHash = hashEdgePassword("aero-edge-dummy-admin-password") })
	return dummyAdminHash
}

func checkEdgeArgon2id(password, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 5 || parts[0] != "argon2id" || parts[1] != fmt.Sprintf("v=%d", argon2.Version) {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[2], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil ||
		fmt.Sprintf("m=%d,t=%d,p=%d", m, t, p) != parts[2] || m == 0 || m > 1<<20 || t == 0 || t > 16 || p == 0 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[3])
	key, err2 := base64.RawStdEncoding.DecodeString(parts[4])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(key) < 16 || len(key) > 64 {
		return false
	}
	return subtle.ConstantTimeCompare(argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(key))), key) == 1
}

// writeFileExclusive 用临时文件 + os.Link 排他发布（目标存在即返 os.ErrExist，绝不覆盖）。
func writeFileExclusive(target string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(target), ".excl-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err = f.Chmod(perm); err == nil {
		if _, err = f.Write(data); err == nil {
			err = f.Sync()
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		if err = os.Link(tmp, target); err == nil {
			if d, derr := os.Open(filepath.Dir(target)); derr == nil {
				_ = d.Sync()
				_ = d.Close()
			}
		}
	}
	return err
}

func (s *fileAdminAccountStore) readRecord() (adminAccountRecord, error) {
	if s.dir == "" {
		return adminAccountRecord{}, errors.New("empty data dir")
	}
	data, err := os.ReadFile(s.path())
	if err != nil {
		if os.IsNotExist(err) {
			return adminAccountRecord{}, ErrAdminAccountNotFound
		}
		return adminAccountRecord{}, fmt.Errorf("read admin account: %w", err)
	}
	var rec adminAccountRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return adminAccountRecord{}, fmt.Errorf("parse admin account: %w", err)
	}
	if !ValidAdminUsername(rec.Username) || rec.PasswordHash == "" || rec.Epoch < 1 {
		return adminAccountRecord{}, errors.New("invalid admin account record")
	}
	return rec, nil
}

func (s *fileAdminAccountStore) Load() (AdminAccount, error) {
	rec, err := s.readRecord()
	return rec.AdminAccount, err
}

func (s *fileAdminAccountStore) Init() (string, string, error) {
	if s.dir == "" {
		return "", "", errors.New("empty data dir")
	}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return "", "", err
	}
	user, err := randomFromAlphabet(adminUsernameAlphabet, 8)
	if err != nil {
		return "", "", err
	}
	pass, err := GenerateAdminPassword()
	if err != nil {
		return "", "", err
	}
	now := time.Now().Unix()
	data, err := json.MarshalIndent(adminAccountRecord{
		AdminAccount: AdminAccount{Username: user, Epoch: 1, CreatedAt: now, UpdatedAt: now},
		PasswordHash: hashEdgePassword(pass),
	}, "", "  ")
	if err != nil {
		return "", "", fmt.Errorf("marshal admin account: %w", err)
	}
	unlock, err := s.lock()
	if err != nil {
		return "", "", err
	}
	defer unlock()
	if err := writeFileExclusive(s.path(), data, 0o600); err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", "", ErrAdminAccountExists
		}
		return "", "", fmt.Errorf("create admin account: %w", err)
	}
	return user, pass, nil
}

func (s *fileAdminAccountStore) SetPassword(password string) (int64, error) {
	if len(password) < 10 || len(password) > 128 {
		return 0, ErrAdminPasswordInvalid
	}
	// 账号未初始化（或数据目录不存在）时直接返回原错误，不创建锁文件。
	if _, err := s.readRecord(); err != nil {
		return 0, err
	}
	// argon2 计算较慢且与账号记录无关，放在锁外，缩短持锁时间。
	hash := hashEdgePassword(password)
	return s.update(func(rec *adminAccountRecord) { rec.PasswordHash = hash })
}

// SetUsername 改管理员用户名；与改密码一样让已签发的会话失效，管理员订阅链接随之更换。
func (s *fileAdminAccountStore) SetUsername(username string) (int64, error) {
	if !ValidAdminUsername(username) {
		return 0, ErrAdminUsernameInvalid
	}
	if _, err := s.readRecord(); err != nil {
		return 0, err
	}
	return s.update(func(rec *adminAccountRecord) { rec.Username = username })
}

// update 改账号记录并让 epoch +1。
func (s *fileAdminAccountStore) update(change func(*adminAccountRecord)) (int64, error) {
	unlock, err := s.lock()
	if err != nil {
		return 0, err
	}
	defer unlock()
	// 读-改-写全程持跨进程文件锁（命令行 aero admin 与服务进程互斥）。没有文件锁的平台只剩进程内锁，
	// 仍保留写入前重读并比较 epoch 的兜底：不一致说明期间有别的写入者，基于最新记录重算一次；
	// 仍不一致则报错，不覆盖对方的修改。
	for attempt := 0; attempt < 2; attempt++ {
		rec, err := s.readRecord()
		if err != nil {
			return 0, err
		}
		base := rec.Epoch
		change(&rec)
		rec.Epoch, rec.UpdatedAt = base+1, time.Now().Unix()
		data, err := json.MarshalIndent(rec, "", "  ")
		if err != nil {
			return 0, fmt.Errorf("marshal admin account: %w", err)
		}
		cur, err := s.readRecord()
		if err != nil {
			return 0, err
		}
		if cur.Epoch != base {
			continue
		}
		if err := writeFileAtomic(s.path(), data, 0o600); err != nil {
			return 0, fmt.Errorf("write admin account: %w", err)
		}
		return rec.Epoch, nil
	}
	return 0, ErrAdminAccountChanged
}

func (s *fileAdminAccountStore) Verify(username, password string) (bool, int64, error) {
	rec, err := s.readRecord()
	if err != nil && !errors.Is(err, ErrAdminAccountNotFound) {
		return false, 0, err
	}
	if err != nil || subtle.ConstantTimeCompare([]byte(username), []byte(rec.Username)) != 1 {
		_ = checkEdgeArgon2id(password, getDummyAdminHash())
		return false, 0, nil
	}
	if checkEdgeArgon2id(password, rec.PasswordHash) {
		return true, rec.Epoch, nil
	}
	return false, 0, nil
}
