//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// 配置文件（edge.json）的跨进程锁：`aero-edge config set`、中台安装流程、运行中的 edge（启动补全写回、WARP/计量开关）都是
// “读 → 改 → 原子替换”，没有锁时两个写入者交错会互相覆盖（真机升级 2.1.0 时，启动写回与中台写 admin_key 相差不到一毫秒）。
// 锁文件是 <配置文件>.lock（保留，不删除，避免删除与另一进程加锁之间的竞态）；flock 绑定在打开的文件描述上，同一进程里的两处调用也互斥。

const (
	configLockPoll    = 5 * time.Millisecond
	configLockTimeout = 5 * time.Second
)

var errConfigLockTimeout = errors.New("timed out waiting for the config file lock")

func lockConfigFile(path string) (func(), error) {
	f, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open config lock: %w", err)
	}
	deadline := time.Now().Add(configLockTimeout)
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("lock config: %w", err)
		}
		if !time.Now().Before(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("%w (%s)", errConfigLockTimeout, configLockTimeout)
		}
		time.Sleep(configLockPoll)
	}
}
