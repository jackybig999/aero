// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// 中台签名密钥：C4 下发信封用它签名，节点以配置 token_issuers 中的公钥验签（ADR-0022）。私钥只在中台
// 数据目录（0600），不出现在订阅、日志或接口响应中。中台不再签发 C3 用户 token（ADR-0035：凭据只有随机 token）；
// 文件名与类型名沿用旧称，已部署节点信任的公钥不变。

const (
	tokenSigningKeyFile = "token-signing.key"
)

var issuerKidPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// TokenIssuer 持有中台签名私钥。
type TokenIssuer struct {
	kid  string
	priv ed25519.PrivateKey
	now  func() time.Time
}

type tokenSigningKeyFileFormat struct {
	Kid  string `json:"kid"`
	Seed string `json:"seed"` // base64 的 32 字节 Ed25519 种子
}

// LoadOrCreateTokenIssuer 读取数据目录中的签名密钥；不存在时生成并原子写入（0600）。
func LoadOrCreateTokenIssuer(dataDir string) (*TokenIssuer, error) {
	path := filepath.Join(dataDir, tokenSigningKeyFile)
	b, err := os.ReadFile(path)
	if err == nil {
		var f tokenSigningKeyFileFormat
		if err := json.Unmarshal(b, &f); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		seed, err := base64.StdEncoding.DecodeString(f.Seed)
		if err != nil || len(seed) != ed25519.SeedSize || !issuerKidPattern.MatchString(f.Kid) {
			return nil, fmt.Errorf("invalid token signing key in %s", path)
		}
		return &TokenIssuer{kid: f.Kid, priv: ed25519.NewKeyFromSeed(seed), now: time.Now}, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	suffix, err := randomHex(4)
	if err != nil {
		return nil, err
	}
	f := tokenSigningKeyFileFormat{Kid: "sub-" + suffix, Seed: base64.StdEncoding.EncodeToString(seed)}
	out, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic0600(path, out); err != nil {
		return nil, err
	}
	return &TokenIssuer{kid: f.Kid, priv: ed25519.NewKeyFromSeed(seed), now: time.Now}, nil
}

// Kid 返回签发密钥标识；PublicKeyBase64 返回 edge 配置 token_issuers 所需的公钥（base64）。
func (ti *TokenIssuer) Kid() string { return ti.kid }

func (ti *TokenIssuer) PublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(ti.priv.Public().(ed25519.PublicKey))
}

// randomHex 返回 n 个随机字节的十六进制。
func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// writeFileAtomic0600 以同目录临时文件原子写入（L0 §8.8）。
func writeFileAtomic0600(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(data)
	if werr == nil {
		werr = tmp.Chmod(0o600)
	}
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), path)
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
	}
	return werr
}
