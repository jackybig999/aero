// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

//go:build !windows

package desk

// 非 Windows：密钥文件不再额外加密，保护来自文件权限 0600（见 browser_secret.go 的说明）。
func browserProtect(b []byte) ([]byte, error)   { return append([]byte(nil), b...), nil }
func browserUnprotect(b []byte) ([]byte, error) { return append([]byte(nil), b...), nil }
