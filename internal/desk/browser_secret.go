// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 浏览器模块的凭据加密（ADR-0020 决定 6）：AES-256-GCM，密钥存放在数据目录的 browser_secret.key。
// Windows 上密钥文件内容由 DPAPI（当前用户）保护；其他平台是权限 0600 的随机 32 字节，
// 此时防护只来自文件权限，不能抵御同一用户的其他进程（与调试端口同一信任边界）。

const (
	browserSecretPrefix  = "enc:v1:"
	browserSecretKeyFile = "browser_secret.key"
)

var (
	browserKeyMu    sync.Mutex
	browserKeyCache = map[string][]byte{}
)

// browserLoadKey 读取（不存在则生成）数据目录里的密钥。
func browserLoadKey(dir string) ([]byte, error) {
	if dir == "" {
		return nil, errors.New("密钥目录为空")
	}
	browserKeyMu.Lock()
	defer browserKeyMu.Unlock()
	if k, ok := browserKeyCache[dir]; ok {
		return k, nil
	}
	path := filepath.Join(dir, browserSecretKeyFile)
	if blob, err := os.ReadFile(path); err == nil {
		key, err := browserUnprotect(blob)
		if err != nil {
			return nil, fmt.Errorf("解开密钥文件失败（换了系统用户或机器？）: %w", err)
		}
		if len(key) != 32 {
			return nil, fmt.Errorf("密钥文件长度异常 %d", len(key))
		}
		browserKeyCache[dir] = key
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	blob, err := browserProtect(key)
	if err != nil {
		return nil, fmt.Errorf("保护密钥失败: %w", err)
	}
	// 先写临时文件并 fsync，再用硬链接原子发布：读到的要么没有、要么是完整密钥（崩溃或并发都不会留下空文件），
	// 两个进程同时首次生成时后到者发现已存在就改读先到者的。
	tmp, err := os.CreateTemp(dir, ".browser_secret.tmp-*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // 无论成功与否都清理临时文件（发布用的是硬链接，不受影响）
	if _, err := tmp.Write(blob); err != nil {
		_ = tmp.Close() // 写失败，临时文件随后被清理
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close() // 同上
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil && runtime.GOOS != "windows" {
		return nil, err
	}
	if err := os.Link(tmpPath, path); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil, rerr
		}
		k2, uerr := browserUnprotect(b)
		if uerr != nil || len(k2) != 32 {
			return nil, fmt.Errorf("读取并发生成的密钥失败: %v", uerr)
		}
		browserKeyCache[dir] = k2
		return k2, nil
	}
	browserSyncDir(dir)
	browserKeyCache[dir] = key
	return key, nil
}

func browserSealSecret(dir, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if strings.HasPrefix(plain, browserSecretPrefix) {
		return plain, nil // 已是密文，避免二次加密
	}
	key, err := browserLoadKey(dir)
	if err != nil {
		return "", err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return browserSecretPrefix + hex.EncodeToString(gcm.Seal(nonce, nonce, []byte(plain), nil)), nil
}

func browserOpenSecret(dir, stored string) (string, error) {
	if !strings.HasPrefix(stored, browserSecretPrefix) {
		return stored, nil // 迁移前的明文
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(stored, browserSecretPrefix))
	if err != nil {
		return "", fmt.Errorf("密文格式错误: %w", err)
	}
	key, err := browserLoadKey(dir)
	if err != nil {
		return "", err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("密文过短")
	}
	pt, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", fmt.Errorf("解密失败（密钥不匹配或数据被改动）: %w", err)
	}
	return string(pt), nil
}

// browserMigrateProxySecrets 加密 proxies 表里的明文密码并去掉 raw_input 中的密码；幂等。
// 先备份再改：备份用 VACUUM INTO，对 WAL 模式的库是一致快照。
func browserMigrateProxySecrets(db *sql.DB, dataDir string) error {
	type row struct {
		id                int64
		proto, host, user string
		port              int
		pass, raw         string
	}
	rows, err := db.Query(`SELECT id, protocol, host, port, COALESCE(username,''), COALESCE(password,''), raw_input FROM proxies`)
	if err != nil {
		return fmt.Errorf("读取代理表失败: %w", err)
	}
	var todo []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.proto, &r.host, &r.port, &r.user, &r.pass, &r.raw); err != nil {
			_ = rows.Close() // 已在报错路径
			return err
		}
		plainPass := r.pass != "" && !strings.HasPrefix(r.pass, browserSecretPrefix)
		_, _, rawPass := browserRawCreds(r.raw)
		if plainPass || rawPass {
			todo = append(todo, r)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(todo) == 0 {
		return nil
	}

	// 先确认密钥可用：密钥坏掉时放弃迁移，不要每次启动都多留一份明文备份。
	if _, err := browserLoadKey(dataDir); err != nil {
		return fmt.Errorf("密钥不可用，已放弃迁移: %w", err)
	}
	bdir := filepath.Join(dataDir, "backups")
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		return fmt.Errorf("创建备份目录失败: %w", err)
	}
	_ = os.Chmod(bdir, 0o700) // 目录可能早已存在且权限更宽；备份里有迁移前的明文
	bpath := filepath.Join(bdir, "data.db.pre-proxy-encrypt-"+time.Now().Format("20060102-150405"))
	if _, err := db.Exec(`VACUUM INTO ?`, bpath); err != nil {
		return fmt.Errorf("迁移前备份数据库失败，已放弃迁移: %w", err)
	}
	_ = os.Chmod(bpath, 0o600) // 备份里有迁移前的明文，尽力收紧权限；失败时目录仍是 0700
	log.Printf("[BROWSER] 代理密码已加密；迁移前的数据库备份（含明文，确认无误后请自行删除）: %s", bpath)

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	for _, r := range todo {
		pass, user := r.pass, r.user
		if pass == "" {
			if u, p, ok := browserRawCreds(r.raw); ok {
				pass = p
				if user == "" {
					user = u
				}
			}
		}
		sealed, err := browserSealSecret(dataDir, pass)
		if err != nil {
			_ = tx.Rollback() // 已在报错路径
			return err
		}
		masked := browserMaskedRaw(r.proto, user, r.host, r.port)
		if _, err := tx.Exec(`UPDATE proxies SET password = ?, raw_input = ? WHERE id = ?`, sealed, masked, r.id); err != nil {
			_ = tx.Rollback() // 同上
			return err
		}
	}
	return tx.Commit()
}

// browserMaskedRaw 生成不含密码的展示用地址：protocol://user@host:port。
func browserMaskedRaw(proto, user, host string, port int) string {
	if proto == "" {
		proto = "http"
	}
	hp := fmt.Sprintf("%s:%d", host, port)
	if strings.Contains(host, ":") {
		hp = fmt.Sprintf("[%s]:%d", host, port)
	}
	if user != "" {
		return proto + "://" + user + "@" + hp
	}
	return proto + "://" + hp
}

// browserRawCreds 从 ://、user:pass@ 或 4 段代理串提取用户名与密码（因 ADR-0020 边界不直接调 proxy.go）。
func browserRawCreds(raw string) (user, pass string, has bool) {
	if i := strings.Index(raw, "://"); i >= 0 {
		if u, err := url.Parse(raw); err == nil {
			if u.User == nil {
				return "", "", false
			}
			p, set := u.User.Password()
			return u.User.Username(), p, set && p != ""
		}
		raw = raw[i+3:]
	}
	if at := strings.LastIndex(raw, "@"); at >= 0 {
		u, p, ok := strings.Cut(raw[:at], ":")
		return u, p, ok && p != ""
	}
	if strings.HasPrefix(raw, "[") {
		return "", "", false
	}
	parts := strings.Split(raw, ":")
	if len(parts) != 4 {
		return "", "", false
	}
	if n, err := strconv.Atoi(parts[1]); err == nil && n > 0 && n <= 65535 {
		return parts[2], parts[3], parts[3] != ""
	}
	if n, err := strconv.Atoi(parts[3]); err == nil && n > 0 && n <= 65535 {
		return parts[0], parts[1], parts[1] != ""
	}
	return "", "", false
}

// browserSyncDir 尽力把目录项落盘（Windows 不支持打开目录同步，直接跳过）。
func browserSyncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()  // 尽力而为，失败时最坏是断电后需重新生成并让旧密文失效，不会静默写错
		_ = d.Close() // 只读句柄
	}
}
