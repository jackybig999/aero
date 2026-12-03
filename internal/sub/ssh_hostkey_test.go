// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func testHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// 首次连接记录指纹，之后同一指纹放行、不同指纹拒绝；重置后可重新记录；记录持久化到文件（0600）。
func TestSSHHostKeyStore_TOFUMismatchForgetAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh_known_hosts.json")
	prev := sshHostKeys
	t.Cleanup(func() { sshHostKeys = prev })
	if err := OpenSSHHostKeyStore(path); err != nil {
		t.Fatal(err)
	}
	cb := sshHostKeys.callback()
	addr := &net.TCPAddr{IP: net.ParseIP("203.0.113.5"), Port: 22}
	k1, k2 := testHostKey(t), testHostKey(t)
	if err := cb("203.0.113.5:22", addr, k1); err != nil {
		t.Fatalf("first contact must be recorded: %v", err)
	}
	if err := cb("203.0.113.5:22", addr, k1); err != nil {
		t.Fatalf("same key must pass: %v", err)
	}
	if err := cb("203.0.113.5:22", addr, k2); err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("different key must be rejected: %v", err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("known hosts file perm: %v %v", st, err)
	}
	// 重新打开（模拟重启）后记录仍在
	if err := OpenSSHHostKeyStore(path); err != nil {
		t.Fatal(err)
	}
	if err := sshHostKeys.callback()("203.0.113.5:22", addr, k2); err == nil {
		t.Fatal("record must survive restart")
	}
	if err := sshHostKeys.Forget("203.0.113.5", 22); err != nil {
		t.Fatal(err)
	}
	if err := sshHostKeys.callback()("203.0.113.5:22", addr, k2); err != nil {
		t.Fatalf("after forget a new key is recorded: %v", err)
	}
}

func TestOpenSSHHostKeyStore_CorruptFileFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := sshHostKeys
	t.Cleanup(func() { sshHostKeys = prev })
	if err := OpenSSHHostKeyStore(path); err == nil {
		t.Fatal("corrupt known hosts file must not be treated as empty")
	}
}

// 同一台 VPS 同一时刻只允许一个安装/卸载任务（并发安装会让节点密钥与中台登记不一致）。
func TestVPSTaskLock(t *testing.T) {
	if !tryLockVPS(77) {
		t.Fatal("first lock must succeed")
	}
	if tryLockVPS(77) {
		t.Fatal("second lock on the same vps must fail")
	}
	if !tryLockVPS(78) {
		t.Fatal("other vps must not be blocked")
	}
	unlockVPS(77)
	unlockVPS(78)
	if !tryLockVPS(77) {
		t.Fatal("lock must be reusable after unlock")
	}
	unlockVPS(77)
}
