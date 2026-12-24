// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	adminUsername     = "admin"
	adminPasswordFile = "initial_admin_password"
	// legacyAdminPassword 是旧版本的默认密码，不许再用。
	legacyAdminPassword = "admin123456"
)

// initialAdminPassword 返回新建管理员账号用的密码：ADMIN_INIT_PASSWORD；否则沿用已有的初始密码文件
// （旧版本升级上来时覆盖它，回退后旧中台的密码就无从查起）；都没有则随机生成并原子写入 0600 文件（不进日志）。
// 先写文件、后建账号，不会出现“账号已建但没人知道密码”。
func initialAdminPassword(dataDir string) (string, error) {
	if pwd := strings.TrimSpace(os.Getenv("ADMIN_INIT_PASSWORD")); pwd != "" {
		if pwd == legacyAdminPassword {
			return "", errors.New("ADMIN_INIT_PASSWORD must not be the legacy default password")
		}
		return pwd, nil // 长度与字符要求由账务层检查
	}
	path := filepath.Join(dataDir, adminPasswordFile)
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read initial admin password: %w", err)
	}
	if pwd := strings.TrimSpace(string(old)); pwd != "" && pwd != legacyAdminPassword {
		return pwd, nil
	}
	pwd := strings.ToLower(rand.Text()) + "7" // 末位保证含数字
	if err := writePrivate(path, pwd+"\n"); err != nil {
		return "", fmt.Errorf("write initial admin password: %w", err)
	}
	return pwd, nil
}

// writePrivate 原子写一个只给属主读写的文件（CreateTemp 建出来就是 0600）。
func writePrivate(path, content string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	_, err = tmp.WriteString(content)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	return nil
}
