//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// 多个写入者并发改不同的键：读-改-写在锁内，谁也不丢（没有锁时后写的会覆盖先写的另一键）。
func TestConfigWritersDoNotLoseEachOthersKeys(t *testing.T) {
	p := writeConfigFile(t, map[string]any{"domain": "d.example.com"})
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			if _, err := ConfigSet(p, "bw_total_mbps", fmt.Sprint(10+i)); err != nil {
				errs <- err
			}
		}(i)
		go func(i int) {
			defer wg.Done()
			if err := persistServerConfig(p, map[string]any{fmt.Sprintf("extra_%d", i): i}); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	got := readCfg(t, p)
	for i := 0; i < 8; i++ {
		if _, ok := got[fmt.Sprintf("extra_%d", i)]; !ok {
			t.Fatalf("lost update: extra_%d missing from %v", i, got)
		}
	}
	if _, ok := got["bw_total_mbps"]; !ok || got["domain"] != "d.example.com" {
		t.Fatalf("lost update: %v", got)
	}
}

// 真机复现过的竞态：启动补全写回与外部 `config set admin_key` 相差不到一毫秒。无论怎样交错，最终必须是外部写入的新值。
func TestStartupPersistNeverRevertsConcurrentAdminKeySet(t *testing.T) {
	newKey := strings.Repeat("n", 64)
	for round := 0; round < 150; round++ {
		p := writeConfigFile(t, map[string]any{"admin_key": "OLD-KEY", "domain": "d.example.com"})
		base := readCfg(t, p)
		var wg sync.WaitGroup
		wg.Add(2)
		start := make(chan struct{})
		go func() {
			defer wg.Done()
			<-start
			if err := persistStartupConfig(p, map[string]any{"admin_key": "OLD-KEY", "domain": "d.example.com", "usage_api": false}, base); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			if _, err := ConfigSet(p, "admin_key", newKey); err != nil {
				t.Error(err)
			}
		}()
		close(start)
		wg.Wait()
		if got := readCfg(t, p); got["admin_key"] != newKey {
			t.Fatalf("round %d: startup persist reverted the new admin_key: %v", round, got["admin_key"])
		}
	}
}

// 锁被别的写入者持有时，ConfigSet 等它释放后再写（不是直接失败，也不是越过锁写）。
func TestConfigSetWaitsForTheLock(t *testing.T) {
	p := writeConfigFile(t, map[string]any{"domain": "d.example.com"})
	unlock, err := lockConfigFile(p)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	started := time.Now()
	go func() { _, err := ConfigSet(p, "bw_total_mbps", "30"); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("ConfigSet returned while the lock was held: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-done:
		if err != nil || time.Since(started) < 300*time.Millisecond {
			t.Fatalf("ConfigSet after release: err=%v elapsed=%v", err, time.Since(started))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ConfigSet did not proceed after the lock was released")
	}
	if got := readCfg(t, p); got["bw_total_mbps"] != float64(30) {
		t.Fatalf("value not written: %v", got)
	}
}
