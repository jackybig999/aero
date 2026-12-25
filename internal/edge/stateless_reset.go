// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/quic-go/quic-go"
)

// statelessResetKeyFile 保存 QUIC stateless reset 密钥（RFC 9000 §10.3）。
const statelessResetKeyFile = "stateless_reset.key"

// loadStatelessResetKey 读取数据目录里的 stateless reset 密钥，没有或长度不对就生成一个并写盘。
// 密钥跨重启不变：节点重启（含崩溃、断电、关闭通知丢包）后收到旧连接的包会立刻回 reset，客户端马上重连，
// 而不是等满 90 秒空闲超时。
func loadStatelessResetKey(dataDir string) (*quic.StatelessResetKey, error) {
	path := filepath.Join(dataDir, statelessResetKeyFile)
	var key quic.StatelessResetKey
	b, err := os.ReadFile(path)
	switch {
	case err == nil && len(b) == len(key):
		copy(key[:], b)
		return &key, nil
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("read stateless reset key: %w", err)
	}
	if _, err := rand.Read(key[:]); err != nil {
		return nil, fmt.Errorf("generate stateless reset key: %w", err)
	}
	if err := writeFileAtomic(path, key[:], 0o600); err != nil {
		return nil, fmt.Errorf("save stateless reset key: %w", err)
	}
	return &key, nil
}

// portResetKey 为每个监听端口派生独立的密钥。全部端口共用一个密钥时，旁观者把在用连接的 CID 发到另一个端口，
// 节点（该端口没有这条连接）就会回出对原连接有效的 reset，可借此切断别人的连接（RFC 9000 §21.11）。
func portResetKey(master *quic.StatelessResetKey, port int) *quic.StatelessResetKey {
	mac := hmac.New(sha256.New, master[:])
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	mac.Write([]byte("aero stateless reset port"))
	mac.Write(p[:])
	var key quic.StatelessResetKey
	copy(key[:], mac.Sum(nil))
	return &key
}
