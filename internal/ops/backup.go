// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package ops

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// backupStampLayout 是备份目录名的时间格式；字典序等于时间序，轮转按它排序。
const backupStampLayout = "20060102T150405Z"

// backupJSONFiles 是库之外必须一起备份的运维数据：VPS 资产、节点登记（含节点管理密钥）、SSH 主机指纹。
var backupJSONFiles = []string{"vps.json", "aero_endpoints.json", "ssh_known_hosts.json"}

// BackupDatabases 对 dataDir 下的每个 *.db 做在线一致性备份（VACUUM INTO），写到 outDir/<UTC 时间戳>/，
// 复制后立刻对副本做 integrity_check，任何一个库失败整个备份目录都会删除并返回错误。
// keep>0 时只保留最新的 keep 份。服务运行中可调用：WAL 模式下读连接不阻塞写入。
// 另复制 backupJSONFiles 里存在的文件。密钥文件（*.key）不进备份；但 aero_endpoints.json 里的节点管理密钥是明文，
// 备份须按凭据保管。
func BackupDatabases(dataDir, outDir string, keep int, now time.Time) (string, error) {
	dbs, err := filepath.Glob(filepath.Join(dataDir, "*.db"))
	if err != nil {
		return "", fmt.Errorf("backup: list databases: %w", err)
	}
	if len(dbs) == 0 {
		return "", fmt.Errorf("backup: no *.db files in %s", dataDir)
	}
	sort.Strings(dbs)
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return "", fmt.Errorf("backup: create %s: %w", outDir, err)
	}
	dest := filepath.Join(outDir, now.UTC().Format(backupStampLayout))
	if err := os.Mkdir(dest, 0o700); err != nil {
		return "", fmt.Errorf("backup: create %s: %w", dest, err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(dest) // 半成品备份不能留下，免得被当成可用备份
		}
	}()
	for _, src := range dbs {
		if err := backupOne(src, filepath.Join(dest, filepath.Base(src))); err != nil {
			return "", err
		}
	}
	for _, name := range backupJSONFiles {
		if err := copyJSON(filepath.Join(dataDir, name), filepath.Join(dest, name)); err != nil {
			return "", err
		}
	}
	ok = true
	if keep > 0 {
		// 备份已经成功：轮转失败只告警，不能让调用方误以为备份失败。
		if err := pruneBackups(outDir, keep); err != nil {
			fmt.Fprintf(os.Stderr, "warning: backup ok, but pruning old backups failed: %v\n", err)
		}
	}
	return dest, nil
}

// copyJSON 复制一个 JSON 数据文件（各存储都以改名方式整体替换，读到的是完整版本）；源文件不存在时跳过。
func copyJSON(src, dst string) error {
	b, err := os.ReadFile(src)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("backup: read %s: %w", src, err)
	}
	if !json.Valid(b) {
		return fmt.Errorf("backup: %s is not valid JSON", src)
	}
	if err := os.WriteFile(dst, b, 0o600); err != nil {
		return fmt.Errorf("backup: write %s: %w", dst, err)
	}
	return nil
}

// VerifyDatabases 检查备份文件：*.json 须能解析，其余按 SQLite 库做完整性检查（只读打开），供恢复前确认备份可用。
func VerifyDatabases(paths []string) error {
	if len(paths) == 0 {
		return errors.New("verify: no files given")
	}
	for _, p := range paths {
		if strings.HasSuffix(p, ".json") {
			b, err := os.ReadFile(p)
			if err != nil {
				return fmt.Errorf("verify: %w", err)
			}
			if !json.Valid(b) {
				return fmt.Errorf("verify: %s is not valid JSON", p)
			}
			continue
		}
		db, err := sql.Open("sqlite", "file:"+url.PathEscape(p)+"?mode=ro")
		if err != nil {
			return fmt.Errorf("verify: open %s: %w", p, err)
		}
		var res string
		qerr := db.QueryRow("PRAGMA integrity_check").Scan(&res)
		_ = db.Close() // 只读连接，关闭失败不影响判定
		if qerr != nil {
			return fmt.Errorf("verify: check %s: %w", p, qerr)
		}
		if res != "ok" {
			return fmt.Errorf("verify: %s failed integrity_check: %s", p, res)
		}
	}
	return nil
}

func backupOne(src, dst string) error {
	db, err := sql.Open("sqlite", "file:"+url.PathEscape(src)+"?_pragma=busy_timeout(10000)")
	if err != nil {
		return fmt.Errorf("backup: open %s: %w", src, err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	if _, err := db.Exec("VACUUM INTO ?", dst); err != nil {
		return fmt.Errorf("backup: copy %s: %w", src, err)
	}
	if err := os.Chmod(dst, 0o600); err != nil {
		return fmt.Errorf("backup: chmod %s: %w", dst, err)
	}
	cp, err := sql.Open("sqlite", "file:"+url.PathEscape(dst)+"?mode=ro")
	if err != nil {
		return fmt.Errorf("backup: open copy %s: %w", dst, err)
	}
	defer cp.Close()
	var res string
	if err := cp.QueryRow("PRAGMA integrity_check").Scan(&res); err != nil {
		return fmt.Errorf("backup: check copy %s: %w", dst, err)
	}
	if res != "ok" {
		return fmt.Errorf("backup: copy %s failed integrity_check: %s", dst, res)
	}
	return nil
}

// pruneBackups 只删除名字符合时间戳格式的目录，别的文件和目录一概不碰。
func pruneBackups(outDir string, keep int) error {
	ents, err := os.ReadDir(outDir)
	if err != nil {
		return err
	}
	var stamps []string
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		if _, perr := time.Parse(backupStampLayout, e.Name()); perr == nil {
			stamps = append(stamps, e.Name())
		}
	}
	sort.Strings(stamps)
	var errs []error
	for len(stamps) > keep {
		if err := os.RemoveAll(filepath.Join(outDir, stamps[0])); err != nil {
			errs = append(errs, err)
		}
		stamps = stamps[1:]
	}
	return errors.Join(errs...)
}

// RunBackupCommand 实现 `aero-mid backup -data DIR -out DIR [-keep N]`，供 systemd 定时器与升级脚本调用。
func RunBackupCommand(args []string, now time.Time) (string, error) {
	var data, out string
	keep := 14
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-data", "-out", "-keep":
			if i+1 >= len(args) {
				return "", fmt.Errorf("backup: %s needs a value", args[i])
			}
			v := args[i+1]
			i++
			switch args[i-1] {
			case "-data":
				data = v
			case "-out":
				out = v
			case "-keep":
				if _, err := fmt.Sscanf(v, "%d", &keep); err != nil || keep < 0 {
					return "", fmt.Errorf("backup: invalid -keep %q", v)
				}
			}
		default:
			return "", fmt.Errorf("backup: unknown argument %q", args[i])
		}
	}
	if strings.TrimSpace(data) == "" || strings.TrimSpace(out) == "" {
		return "", errors.New("usage: aero-mid backup -data DIR -out DIR [-keep N]")
	}
	return BackupDatabases(data, out, keep, now)
}
