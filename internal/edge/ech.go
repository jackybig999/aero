// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

// ECH（Encrypted Client Hello，RFC 9849）服务端密钥：生成、落盘、加载、轮换。
//
// 算法固定为 DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-128-GCM（Go 标准库服务端支持的组合）。
// 私钥只存在于数据目录下的 ech_keys.json（0600），不进配置文件、不进日志、不进订阅；订阅里只放公开的 ECHConfigList。
//
// 外层名（public_name）写在 ECHConfig 里，换外层名就要换一份 ECHConfig。换的时候新增一把密钥作为“当前”，
// 旧密钥保留用于解密（持旧订阅的客户端不被打回），但不再作为 retry 配置下发，并最多保留 echMaxOldKeys 把。

const (
	echKeysFileName = "ech_keys.json"
	echMaxOldKeys   = 3
	echMaxNameLen   = 64 // ECHConfig.maximum_name_length：内层节点名的最大长度（用于填充，隐藏名字长度）

	echConfigVersion = 0xfe0d
	echKEMX25519     = 0x0020
	echKDFSHA256     = 0x0001
	echAEADAES128GCM = 0x0001
)

type echKeyRecord struct {
	ID         uint8  `json:"id"`
	PublicName string `json:"public_name"`
	Config     string `json:"config"`  // Base64(ECHConfig)，公开信息
	Private    string `json:"private"` // Base64(X25519 私钥)，只在本文件里
	CreatedAt  int64  `json:"created_at"`
}

type echKeyFile struct {
	Keys []echKeyRecord `json:"keys"` // 最后一项是当前密钥
}

// ECHKeys 是已加载的密钥集合。
type ECHKeys struct {
	// Keys 直接赋给 tls.Config.EncryptedClientHelloKeys。只有当前密钥 SendAsRetry=true。
	Keys []tls.EncryptedClientHelloKey
	// configList 是订阅里下发的 ECHConfigList（只含当前配置）。
	configList []byte
}

// ConfigListBase64 返回订阅里 ech 字段的值（标准 Base64 的 ECHConfigList）。
func (k *ECHKeys) ConfigListBase64() string {
	if k == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(k.configList)
}

// normalizeECHPublicName 校验并归一化外层名：必须是至少两段的普通域名，不是 IP、不带端口与路径、不含通配符。
func normalizeECHPublicName(name string) (string, error) {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if n == "" {
		return "", errors.New("ech public name is empty")
	}
	if net.ParseIP(n) != nil || strings.ContainsAny(n, ":/*@ ") {
		return "", fmt.Errorf("ech public name %q must be a plain DNS name (no IP, port, path or wildcard)", name)
	}
	if len(n) > 253 {
		return "", fmt.Errorf("ech public name %q is too long", name)
	}
	labels := strings.Split(n, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("ech public name %q must have at least two labels", name)
	}
	// RFC 9849 §4：public_name 末标签全为数字（或 0x 开头的十六进制）时，客户端必须忽略该配置，这里直接拒绝
	if last := labels[len(labels)-1]; isAllDigits(last) || isHexLiteralLabel(last) {
		return "", fmt.Errorf("ech public name %q: the last label must not look like a number", name)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", fmt.Errorf("ech public name %q has an invalid label %q", name, l)
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("ech public name %q has an invalid character %q", name, c)
			}
		}
	}
	return n, nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isHexLiteralLabel(s string) bool {
	if len(s) < 3 || s[0] != '0' || s[1] != 'x' {
		return false
	}
	for _, c := range s[2:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func marshalECHConfig(id uint8, pub []byte, publicName string) []byte {
	b := cryptobyte.NewBuilder(nil)
	b.AddUint16(echConfigVersion)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(id)
		b.AddUint16(echKEMX25519)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(pub) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(echKDFSHA256)
			b.AddUint16(echAEADAES128GCM)
		})
		b.AddUint8(echMaxNameLen)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(publicName)) })
		b.AddUint16(0) // 无扩展
	})
	return b.BytesOrPanic()
}

// parseECHConfig 解析并校验一份 ECHConfig，返回 config_id、公钥与外层名。
func parseECHConfig(cfg []byte) (id uint8, pub []byte, publicName string, err error) {
	s := cryptobyte.String(cfg)
	var version uint16
	var contents cryptobyte.String
	if !s.ReadUint16(&version) || !s.ReadUint16LengthPrefixed(&contents) || !s.Empty() || version != echConfigVersion {
		return 0, nil, "", errors.New("malformed ECHConfig header")
	}
	var kem uint16
	var pubS, suites, nameS, exts cryptobyte.String
	var maxLen uint8
	if !contents.ReadUint8(&id) || !contents.ReadUint16(&kem) || !contents.ReadUint16LengthPrefixed(&pubS) ||
		!contents.ReadUint16LengthPrefixed(&suites) || !contents.ReadUint8(&maxLen) ||
		!contents.ReadUint8LengthPrefixed(&nameS) || !contents.ReadUint16LengthPrefixed(&exts) || !contents.Empty() {
		return 0, nil, "", errors.New("malformed ECHConfig contents")
	}
	var kdf, aead uint16
	if kem != echKEMX25519 || len(pubS) != 32 || !suites.ReadUint16(&kdf) || !suites.ReadUint16(&aead) ||
		kdf != echKDFSHA256 || aead != echAEADAES128GCM || !suites.Empty() || len(exts) != 0 {
		return 0, nil, "", errors.New("unsupported ECHConfig parameters")
	}
	return id, append([]byte(nil), pubS...), string(nameS), nil
}

func newECHKeyRecord(id uint8, publicName string, now time.Time) (echKeyRecord, error) {
	raw, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return echKeyRecord{}, fmt.Errorf("generate X25519 key: %w", err)
	}
	priv, err := hpke.NewDHKEMPrivateKey(raw)
	if err != nil {
		return echKeyRecord{}, fmt.Errorf("wrap HPKE private key: %w", err)
	}
	privBytes, err := priv.Bytes()
	if err != nil {
		return echKeyRecord{}, fmt.Errorf("serialize HPKE private key: %w", err)
	}
	cfg := marshalECHConfig(id, priv.PublicKey().Bytes(), publicName)
	return echKeyRecord{
		ID:         id,
		PublicName: publicName,
		Config:     base64.StdEncoding.EncodeToString(cfg),
		Private:    base64.StdEncoding.EncodeToString(privBytes),
		CreatedAt:  now.Unix(),
	}, nil
}

// validate 检查一条记录自洽：配置能解析、id 与外层名一致、私钥长度对且与配置里的公钥配对。
func (r echKeyRecord) validate() (config, private []byte, err error) {
	config, err = base64.StdEncoding.DecodeString(r.Config)
	if err != nil {
		return nil, nil, fmt.Errorf("config: %w", err)
	}
	private, err = base64.StdEncoding.DecodeString(r.Private)
	if err != nil {
		return nil, nil, errors.New("private key is not valid base64")
	}
	id, pub, name, err := parseECHConfig(config)
	if err != nil {
		return nil, nil, err
	}
	if id != r.ID || name != r.PublicName {
		return nil, nil, errors.New("record id or public name does not match its ECHConfig")
	}
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, nil, errors.New("private key is not a valid X25519 key")
	}
	if string(k.PublicKey().Bytes()) != string(pub) {
		return nil, nil, errors.New("private key does not match the public key in its ECHConfig")
	}
	return config, private, nil
}

// LoadOrCreateECHKeys 从 dir 加载 ECH 密钥；没有文件时生成。publicName 与当前密钥的外层名不同（含首次）时，
// 新增一把密钥作为当前，旧密钥保留（最多 echMaxOldKeys 把）。
// 文件损坏或不自洽时返回错误、不改写文件：悄悄重新生成会让所有已下发订阅里的 ECH 配置失效。
//
// 并发：本函数不自己加锁，调用者必须已持有数据目录的实例锁（NewServer 里的 acquireInstanceLock，flock 独占，ADR-0005），
// 这样同一数据目录同一时刻只有一个 edge 进程会读写 ech_keys.json。
func LoadOrCreateECHKeys(dir, publicName string, now time.Time) (*ECHKeys, error) {
	name, err := normalizeECHPublicName(publicName)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, echKeysFileName)
	var file echKeyFile
	raw, rerr := os.ReadFile(path)
	switch {
	case rerr == nil:
		if err := json.Unmarshal(raw, &file); err != nil {
			return nil, fmt.Errorf("%s is corrupt (not restoring automatically, fix or remove it): %w", path, err)
		}
		if len(file.Keys) == 0 {
			return nil, fmt.Errorf("%s has no keys (not restoring automatically, fix or remove it)", path)
		}
		seenID := map[uint8]bool{}
		for i, r := range file.Keys {
			if _, _, err := r.validate(); err != nil {
				return nil, fmt.Errorf("%s: key #%d is invalid (not restoring automatically): %w", path, i, err)
			}
			if seenID[r.ID] {
				return nil, fmt.Errorf("%s: key #%d reuses config id %d (not restoring automatically)", path, i, r.ID)
			}
			seenID[r.ID] = true
		}
		if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(path, 0o600); err != nil {
				return nil, fmt.Errorf("tighten permissions of %s: %w", path, err)
			}
		}
	case errors.Is(rerr, os.ErrNotExist):
	default:
		return nil, fmt.Errorf("read %s: %w", path, rerr)
	}

	if n := len(file.Keys); n == 0 || file.Keys[n-1].PublicName != name {
		used := map[uint8]bool{}
		for _, r := range file.Keys {
			used[r.ID] = true
		}
		var id uint8
		for {
			var b [1]byte
			if _, err := rand.Read(b[:]); err != nil {
				return nil, fmt.Errorf("random config id: %w", err)
			}
			if !used[b[0]] {
				id = b[0]
				break
			}
		}
		rec, err := newECHKeyRecord(id, name, now)
		if err != nil {
			return nil, err
		}
		file.Keys = append(file.Keys, rec)
		if len(file.Keys) > echMaxOldKeys+1 {
			file.Keys = file.Keys[len(file.Keys)-(echMaxOldKeys+1):]
		}
		data, err := json.MarshalIndent(file, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create %s: %w", dir, err)
		}
		if err := writeFileAtomic(path, data, 0o600); err != nil {
			return nil, fmt.Errorf("write %s: %w", path, err)
		}
	}

	out := &ECHKeys{}
	last := len(file.Keys) - 1
	for i, r := range file.Keys {
		cfg, priv, err := r.validate()
		if err != nil {
			return nil, fmt.Errorf("%s: key #%d is invalid: %w", path, i, err)
		}
		out.Keys = append(out.Keys, tls.EncryptedClientHelloKey{Config: cfg, PrivateKey: priv, SendAsRetry: i == last})
		if i == last {
			b := cryptobyte.NewBuilder(nil)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(cfg) })
			out.configList = b.BytesOrPanic()
		}
	}
	return out, nil
}
