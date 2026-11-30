// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDNSNegCacheEnvSwitch(t *testing.T) {
	for _, val := range []string{"0", "false"} {
		t.Run("disabled_"+val, func(t *testing.T) {
			t.Setenv(dnsNegCacheEnv, val)
			d := &acceptDoH{reply: func(req []byte) ([]byte, error) {
				if bytes.Contains(req, []byte("pos")) {
					return buildTestDNSResponse(req, 0, false, testRR{1, 60, []byte{1, 2, 3, 4}}), nil
				}
				return acceptNegativeResponse(req, 0, true, 60, 60), nil
			}}
			h := acceptHandler(d)
			src := net.IPv4(10, 88, 0, 2)
			for i := 0; i < 2; i++ {
				h.HandleQuery(acceptQueryWithID("neg.example.org", 1, uint16(i+1)), src, 40000)
				h.HandleQuery(acceptQueryWithID("pos.example.org", 1, uint16(i+10)), src, 40001)
			}
			if d.calls.Load() != 3 { // 否定 2 次（不缓存）+ 正应答 1 次（仍缓存）
				t.Fatalf("关闭负缓存预期 3 次 DoH，实际 %d", d.calls.Load())
			}
		})
	}
	t.Setenv(dnsNegCacheEnv, "1")
	d := &acceptDoH{reply: func(req []byte) ([]byte, error) {
		if bytes.Contains(req, []byte("sf")) {
			return acceptNegativeResponse(req, 2, true, 60, 60), nil
		}
		return acceptNegativeResponse(req, 0, false, 0, 0), nil
	}}
	h := acceptHandler(d)
	for i := 0; i < 2; i++ {
		h.HandleQuery(acceptQueryWithID("nosoa.example.org", 1, uint16(i+1)), nil, 0)
		h.HandleQuery(acceptQueryWithID("sf.example.org", 1, uint16(i+10)), nil, 0)
	}
	if d.calls.Load() != 4 {
		t.Fatalf("无 SOA 与 SERVFAIL 不应缓存: calls=%d", d.calls.Load())
	}
}

func TestDNSNegativeTTLEdgeCasesAndExpiry(t *testing.T) {
	req := buildDNSQuery("edge.example.org", 1)
	resp := acceptNegativeResponse(req, 3, false, 0, 0)
	binary.BigEndian.PutUint16(resp[6:8], 1)                                               // ANCOUNT=1 (CNAME)
	binary.BigEndian.PutUint16(resp[8:10], 2)                                              // NSCOUNT=2
	resp = append(resp, 0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0, 2, 0xC0, 0x0C) // CNAME
	resp = append(resp, 0xC0, 0x0C, 0x00, 0x02, 0x00, 0x01, 0, 0, 0, 99, 0, 2, 0xC0, 0x0C) // NS
	rdata := append([]byte{0xC0, 0x0C, 0xC0, 0x0C}, make([]byte, 20)...)
	binary.BigEndian.PutUint32(rdata[20:], 10)
	resp = append(resp, 0xC0, 0x0C, 0x00, 0x06, 0x00, 0x01, 0, 0, 0, 45, 0, byte(len(rdata)))
	resp = append(resp, rdata...)
	if ttl, ok := dnsNegativeTTL(resp); !ok || ttl != 10*time.Second {
		t.Fatalf("CNAME+NXDOMAIN+压缩指针 SOA 失败: (%v,%v)", ttl, ok)
	}
	tc := acceptNegativeResponse(req, 0, true, 30, 30)
	tc[2] |= 0x02
	qr0 := acceptNegativeResponse(req, 0, true, 30, 30)
	qr0[2] &^= 0x80
	if _, ok := dnsNegativeTTL(tc); ok {
		t.Error("TC=1 不应缓存")
	}
	if _, ok := dnsNegativeTTL(qr0); ok {
		t.Error("QR=0 不应缓存")
	}
	if _, ok := dnsNegativeTTL(resp[:len(resp)-3]); ok {
		t.Error("截断 SOA RDATA 不应返回 true")
	}
	h := acceptHandler(&acceptDoH{reply: func(r []byte) ([]byte, error) {
		return acceptNegativeResponse(r, 0, true, 10, 12), nil
	}})
	h.HandleQuery(acceptQueryWithID("negttl.example.org", 16, 1), nil, 0)
	h.cacheMu.Lock()
	e, exists := h.cache[dnsCacheKey{"negttl.example.org", 16}]
	h.cacheMu.Unlock()
	if !exists || time.Until(e.expiresAt) > 15*time.Second {
		t.Fatalf("负缓存不应被 30s 下限钳制: exists=%v rem=%v", exists, time.Until(e.expiresAt))
	}
}

func TestDNSSingleflightWaiterCancelFlushAndIsolation(t *testing.T) {
	started, release := make(chan struct{}, 1), make(chan struct{})
	var calls atomic.Int32
	h := NewDNSHandler(nil)
	doh := func(ctx context.Context, req []byte) ([]byte, error) {
		if calls.Add(1) == 1 {
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
		}
		return acceptNegativeResponse(req, 0, true, 60, 60), nil
	}
	h.SetDoHResolver(doh)

	var wg sync.WaitGroup
	var leaderResp, r1 []byte
	wg.Add(1)
	go func() {
		defer wg.Done()
		leaderResp = h.queryDoH(context.Background(), doh, acceptQueryWithID("ctx.example.org", 16, 0xAAAA), "ctx.example.org", 16)
	}()
	<-started
	shortCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	if got := h.queryDoH(shortCtx, doh, acceptQueryWithID("ctx.example.org", 16, 0xBBBB), "ctx.example.org", 16); got != nil || time.Since(t0) >= 500*time.Millisecond {
		t.Fatalf("等待者 ctx 超时行为异常: got=%v dur=%v", got, time.Since(t0))
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		r1 = h.queryDoH(context.Background(), doh, acceptQueryWithID("ctx.example.org", 16, 0xCCCC), "ctx.example.org", 16)
	}()
	time.Sleep(20 * time.Millisecond)
	h.Flush() // 在途期间 Flush：该陈旧应答不得污染新缓存
	close(release)
	wg.Wait()
	if len(leaderResp) < 12 || binary.BigEndian.Uint16(leaderResp[:2]) != 0xAAAA || binary.BigEndian.Uint16(r1[:2]) != 0xCCCC {
		t.Fatalf("事务 ID 回写错误: %x %x", leaderResp, r1)
	}
	r1[3] ^= 0x0F
	h.HandleQuery(acceptQueryWithID("ctx.example.org", 16, 0xDDDD), nil, 0)
	if calls.Load() != 2 { // 因在途时 Flush 过，第 2 次查应重新走 DoH
		t.Fatalf("在途 Flush 后旧结果不应写入缓存: calls=%d", calls.Load())
	}
}
