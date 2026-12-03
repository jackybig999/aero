//go:build darwin

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"log"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// darwinNetmonStopWait 是 Stop 等待读协程退出的上限：运行时轮询器接管失败时（极少见）
// 关闭文件唤不醒阻塞读，Stop 不能因此卡死，只记一条日志。
const darwinNetmonStopWait = 2 * time.Second

type darwinNetworkMonitor struct {
	watcher *debounceWatcher
	mu      sync.Mutex
	file    *os.File
	done    chan struct{}
}

func newPlatformNetworkMonitor() NetworkMonitor {
	return &darwinNetworkMonitor{
		watcher: newDebounceWatcher(),
	}
}

func (m *darwinNetworkMonitor) Start(onChange func(newGW, ifName string)) {
	m.watcher.start(onChange)

	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		log.Printf("[NETMON] Darwin PF_ROUTE socket open failed: %v", err)
		return
	}
	unix.CloseOnExec(fd)
	// 非阻塞 fd 交给 os.File 后由运行时轮询器读取：Stop 关闭文件即可唤醒阻塞中的 Read。
	// 直接 unix.Read 阻塞时 close(fd) 唤不醒读协程（与 netmon_linux.go 同法）。
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		log.Printf("[NETMON] Darwin PF_ROUTE socket set nonblock failed: %v", err)
		return
	}
	f := os.NewFile(uintptr(fd), "route")
	done := make(chan struct{})
	m.mu.Lock()
	m.file, m.done = f, done
	m.mu.Unlock()

	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, err := f.Read(buf)
			if err != nil {
				// Stop 会先在锁内清掉 m.file 再关闭；m.file 仍是本文件说明不是 Stop 引起的退出，之后不再监听网络变化
				m.mu.Lock()
				unexpected := m.file == f
				m.mu.Unlock()
				if unexpected {
					log.Printf("[NETMON] Darwin route reader exited unexpectedly, network change detection stopped: %v", err)
				}
				return
			}
			if n > 0 {
				m.watcher.trigger()
			}
		}
	}()
}

func (m *darwinNetworkMonitor) Stop() {
	m.mu.Lock()
	f, done := m.file, m.done
	m.file, m.done = nil, nil
	m.mu.Unlock()
	if f != nil {
		if err := f.Close(); err != nil {
			log.Printf("[NETMON] Darwin PF_ROUTE socket close failed: %v", err)
		}
		t := time.NewTimer(darwinNetmonStopWait)
		select {
		case <-done:
		case <-t.C:
			log.Printf("[NETMON] Darwin route reader did not exit within %v", darwinNetmonStopWait)
		}
		t.Stop()
	}
	m.watcher.stop()
}
