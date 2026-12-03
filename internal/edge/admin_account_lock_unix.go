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

// adminAccountLockPoll 是等待跨进程锁时的重试间隔。
const adminAccountLockPoll = 10 * time.Millisecond

// lockAdminAccountFile 以 flock 独占锁住 path（不存在则创建），超过 timeout 仍拿不到返回 ErrAdminAccountLockTimeout。
// flock 绑定在打开的文件描述上：同一进程里两个独立的账号库实例也互斥。返回的函数关闭文件即释放锁；
// 锁文件保留，避免删除与另一进程加锁之间的竞态。
func lockAdminAccountFile(path string, timeout time.Duration) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open admin account lock: %w", err)
	}
	deadline := time.Now().Add(timeout)
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("lock admin account: %w", err)
		}
		if !time.Now().Before(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("%w after %s", ErrAdminAccountLockTimeout, timeout)
		}
		time.Sleep(adminAccountLockPoll)
	}
}
