// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System
package edge

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAcquireUDPSlotGlobalLimitConcurrent(t *testing.T) {
	qs := NewQUICServer(NewValidator(), NewConnLimiter(64, 16), NewBandwidthLimiter(0), NewDialGuard(8), NewRateLimiter(100))
	defer qs.Close()
	const capGlobal = 8
	qs.maxGlobalUDP = capGlobal

	const workers = 64
	start := make(chan struct{})
	var acquired atomic.Int32
	var mu sync.Mutex
	var held []string
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		tok := fmt.Sprintf("tok-%d", i%16)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if qs.acquireUDPSlot(tok) {
				acquired.Add(1)
				mu.Lock()
				held = append(held, tok)
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := acquired.Load(); got != capGlobal {
		t.Fatalf("acquired = %d, want exactly %d (globalUDPCtx=%d)", got, capGlobal, qs.globalUDPCtx.Load())
	}
	for _, tok := range held {
		qs.releaseUDPSlot(tok)
	}
	if !qs.acquireUDPSlot("tok-after") {
		t.Fatal("expected acquireUDPSlot to succeed after releasing slots")
	}
	qs.releaseUDPSlot("tok-after")
}
