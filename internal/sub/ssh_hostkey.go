// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"

	"golang.org/x/crypto/ssh"
)

// SSH 主机指纹：首次连接记录，之后严格校验（ADR-0011）。
// 中台经 SSH 用 root 口令登录节点安装/升级/卸载，并把管理密钥写进节点；不校验主机指纹等于把口令和密钥交给任何中间人。
// 记录在数据目录 ssh_known_hosts.json（0600，键为 host:port）；目标主机重装系统后指纹会变，需管理员显式重置。

type sshHostKeyStore struct {
	mu   sync.Mutex
	path string // 空表示只在内存里记录（测试与未配置数据目录时）
	keys map[string]string
}

var sshHostKeys = &sshHostKeyStore{keys: map[string]string{}}

// OpenSSHHostKeyStore 把全局指纹库切换为 path 指向的文件（不存在则新建空库）；文件损坏返回错误，不覆盖。
func OpenSSHHostKeyStore(path string) error {
	s := &sshHostKeyStore{path: path, keys: map[string]string{}}
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &s.keys); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		if s.keys == nil {
			s.keys = map[string]string{}
		}
	case !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("read %s: %w", path, err)
	}
	sshHostKeys = s
	return nil
}

func sshHostID(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }

func (s *sshHostKeyStore) callback() ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		id := hostname
		fp := key.Type() + " " + ssh.FingerprintSHA256(key)
		s.mu.Lock()
		defer s.mu.Unlock()
		want, ok := s.keys[id]
		if ok {
			if want == fp {
				return nil
			}
			return fmt.Errorf("SSH 主机指纹与首次记录不一致（%s：记录 %s，收到 %s）：可能遭遇中间人；若目标主机确实重装过系统，请先重置该主机的指纹记录再重试", id, want, fp)
		}
		s.keys[id] = fp
		return s.saveLocked()
	}
}

// Forget 删除某主机的指纹记录（管理员确认主机重装后调用）。
func (s *sshHostKeyStore) Forget(host string, port int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.keys, sshHostID(host, port))
	return s.saveLocked()
}

func (s *sshHostKeyStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	b, err := json.MarshalIndent(s.keys, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic0600(s.path, b)
}
