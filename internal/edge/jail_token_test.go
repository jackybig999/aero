// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"fmt"
	"testing"
)

// 重装节点后浏览器里的旧登录态反复重发不能把整个 IP 封掉；换着值猜仍然封；管理密钥照旧每次都计。
func TestStaleConsoleSessionIsCountedOnce(t *testing.T) {
	j := NewAuthFailureJail()
	defer j.Close()
	for i := 0; i < 50; i++ {
		j.RecordBearer("203.0.113.7", "v1.old.sig")
	}
	if j.IsBanned("203.0.113.7") {
		t.Fatal("同一个旧登录态反复出现不该封禁")
	}
	for i := 0; i < 4; i++ {
		j.RecordBearer("203.0.113.7", fmt.Sprintf("v1.guess%d.sig", i))
	}
	if !j.IsBanned("203.0.113.7") {
		t.Fatal("5 个不同的错误会话应当封禁")
	}
	for i := 0; i < 5; i++ {
		j.RecordBearer("203.0.113.8", "wrong-admin-key")
	}
	if !j.IsBanned("203.0.113.8") {
		t.Fatal("同一个错误管理密钥 5 次仍应封禁")
	}
}
