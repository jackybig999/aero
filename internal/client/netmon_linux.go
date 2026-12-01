//go:build linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"log"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

type linuxNetworkMonitor struct {
	watcher *debounceWatcher
	mu      sync.Mutex
	file    *os.File
	done    chan struct{}
}

func newPlatformNetworkMonitor() NetworkMonitor {
	return &linuxNetworkMonitor{
		watcher: newDebounceWatcher(),
	}
}

func (m *linuxNetworkMonitor) Start(onChange func(newGW, ifName string)) {
	m.watcher.start(onChange)

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		log.Printf("[NETMON] Linux netlink socket create failed: %v", err)
		return
	}
	sa := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_LINK | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV4_IFADDR,
	}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		log.Printf("[NETMON] Linux netlink socket bind failed: %v", err)
		return
	}
	f := os.NewFile(uintptr(fd), "netlink")
	done := make(chan struct{})
	m.mu.Lock()
	m.file, m.done = f, done
	m.mu.Unlock()

	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, err := f.Read(buf)
			if err != nil {
				return
			}
			if n > 0 {
				m.watcher.trigger()
			}
		}
	}()
}

func (m *linuxNetworkMonitor) Stop() {
	m.mu.Lock()
	f, done := m.file, m.done
	m.file, m.done = nil, nil
	m.mu.Unlock()
	if f != nil {
		_ = f.Close()
		<-done
	}
	m.watcher.stop()
}
