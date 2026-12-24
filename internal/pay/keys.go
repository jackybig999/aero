package pay

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// keyFile 与 pay.db 同目录；丢了它，邮箱、电话、渠道密钥都解不开，备份必须带上。
const keyFile = "pay.key"

// keys 由主密钥派生：seal 用于字段加密，index 用于唯一性查询指纹，session 用于签会话令牌，三者分开。
type keys struct {
	seal    cipher.AEAD
	index   []byte
	session []byte
}

// create 为 false 时密钥文件必须已经存在。
func loadKeys(path string, create bool) (keys, error) {
	master, err := readKey(path, create)
	if err != nil {
		return keys{}, fmt.Errorf("pay key: %w", err)
	}
	block, err := aes.NewCipher(derive(master, "seal"))
	if err != nil {
		return keys{}, err
	}
	seal, err := cipher.NewGCM(block)
	if err != nil {
		return keys{}, err
	}
	return keys{seal: seal, index: derive(master, "index"), session: derive(master, "session")}, nil
}

func derive(master []byte, label string) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte(label))
	return m.Sum(nil)
}

// readKey 读取 64 位十六进制主密钥；只有允许且文件不存在时才生成，内容无效时报错、绝不覆盖。
func readKey(path string, create bool) ([]byte, error) {
	b, err := os.ReadFile(path)
	if create && errors.Is(err, fs.ErrNotExist) {
		if err := createKey(path); err != nil {
			return nil, err
		}
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%s: want 64 hex chars", path)
	}
	return key, nil
}

// createKey 写临时文件（0600）并 fsync 后硬链接发布：已存在的密钥不会被覆盖。
func createKey(path string) (err error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), keyFile+".tmp-*") // 权限 0600
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, werr := tmp.WriteString(hex.EncodeToString(key))
	if err := errors.Join(werr, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), path); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, d.Close()) }()
	return d.Sync()
}

// encrypt 返回 nonce||密文；ad 绑定归属（字段名+uid），防止密文被挪到别的行。
func (k keys) encrypt(plain, ad string) ([]byte, error) {
	nonce := make([]byte, k.seal.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return k.seal.Seal(nonce, nonce, []byte(plain), []byte(ad)), nil
}

func (k keys) decrypt(blob []byte, ad string) (string, error) {
	n := k.seal.NonceSize()
	if len(blob) < n {
		return "", errors.New("pay: ciphertext too short")
	}
	plain, err := k.seal.Open(nil, blob[:n], blob[n:], []byte(ad))
	if err != nil {
		return "", fmt.Errorf("pay: decrypt: %w", err)
	}
	return string(plain), nil
}

// fingerprint 是归一化值的带密钥指纹，用于唯一约束与按值查找。
func (k keys) fingerprint(value string) string {
	return hex.EncodeToString(derive(k.index, value))
}
