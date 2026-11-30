// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 本文件是任务 P1-1 的先红验收测试（由调度编写；执行者不得修改，G0 门禁会拦截）。
// 要求执行者实现：
//  1. func dnsNegativeTTL(resp []byte) (time.Duration, bool)：RFC 2308 §5 的负缓存 TTL。
//  2. 经 DoH 取得的否定应答（NODATA / NXDOMAIN，且带 SOA）被缓存；无 SOA 的、SERVFAIL 的不缓存。
//  3. 同一 (小写域名, 记录类型) 的并发查询合并成一次 DoH 请求（singleflight）。

// ---- 构造带 SOA 的否定应答 ----

func acceptDNSName(name string) []byte { return encodeDNSName(name) }

// acceptNegativeResponse 构造对 req 的应答：rcode=0（NODATA）或 3（NXDOMAIN），authority 里带一条 SOA。
// soaTTL 是 SOA 记录自身的 TTL，minimum 是 SOA RDATA 末尾的 MINIMUM 字段。
func acceptNegativeResponse(req []byte, rcode int, withSOA bool, soaTTL, minimum uint32) []byte {
	qEnd := 12
	for req[qEnd] != 0 {
		qEnd += int(req[qEnd]) + 1
	}
	qEnd += 1 + 4 // 结尾的 0、qtype、qclass
	resp := make([]byte, 12, 128)
	copy(resp[0:2], req[0:2])
	resp[2] = 0x81
	resp[3] = 0x80 | byte(rcode)
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT
	if withSOA {
		binary.BigEndian.PutUint16(resp[8:10], 1) // NSCOUNT
	}
	resp = append(resp, req[12:qEnd]...)
	if withSOA {
		resp = append(resp, 0xC0, 0x0C) // 名字：指向问题里的域名
		resp = append(resp, 0x00, 0x06, 0x00, 0x01)
		resp = binary.BigEndian.AppendUint32(resp, soaTTL)
		rdata := append(acceptDNSName("ns.example.test"), acceptDNSName("hostmaster.example.test")...)
		for _, v := range []uint32{1, 3600, 600, 86400, minimum} {
			rdata = binary.BigEndian.AppendUint32(rdata, v)
		}
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
		resp = append(resp, rdata...)
	}
	return resp
}

func acceptQueryWithID(domain string, qtype uint16, id uint16) []byte {
	q := buildDNSQuery(domain, qtype)
	binary.BigEndian.PutUint16(q[0:2], id)
	return q
}

// ---- 1. dnsNegativeTTL：RFC 2308 §5 ----

func TestAcceptDNSNegativeTTLRule(t *testing.T) {
	req := buildDNSQuery("neg.example.org", 1)
	cases := []struct {
		name   string
		resp   []byte
		want   time.Duration
		wantOK bool
	}{
		{"取 SOA 自身 TTL 与 MINIMUM 的较小者（MINIMUM 小）", acceptNegativeResponse(req, 0, true, 40, 20), 20 * time.Second, true},
		{"取 SOA 自身 TTL 与 MINIMUM 的较小者（TTL 小）", acceptNegativeResponse(req, 0, true, 10, 300), 10 * time.Second, true},
		{"下限钳到 5 秒", acceptNegativeResponse(req, 0, true, 2, 1), 5 * time.Second, true},
		{"上限钳到 60 秒", acceptNegativeResponse(req, 0, true, 3600, 3600), 60 * time.Second, true},
		{"NXDOMAIN 同样适用", acceptNegativeResponse(req, 3, true, 30, 45), 30 * time.Second, true},
		{"没有 SOA 不缓存（RFC 2308 §5 SHOULD NOT）", acceptNegativeResponse(req, 0, false, 0, 0), 0, false},
		{"SERVFAIL 不是否定应答", acceptNegativeResponse(req, 2, true, 30, 30), 0, false},
		{"报文太短", []byte{1, 2, 3}, 0, false},
	}
	for _, c := range cases {
		got, ok := dnsNegativeTTL(c.resp)
		if ok != c.wantOK || (ok && got != c.want) {
			t.Errorf("%s: got (%v,%v)，want (%v,%v)", c.name, got, ok, c.want, c.wantOK)
		}
	}
	// 有答案的正应答不属于否定应答。
	pos := append([]byte(nil), req...)
	pos[2], pos[3] = 0x81, 0x80
	pos[7] = 1 // ANCOUNT=1（内容不重要：函数应先看到“有答案”就返回 false）
	if _, ok := dnsNegativeTTL(pos); ok {
		t.Error("有答案的应答不应被当作否定应答")
	}
}

// ---- 2. 否定应答的缓存 ----

type acceptDoH struct {
	calls atomic.Int32
	reply func(req []byte) ([]byte, error)
}

func (d *acceptDoH) resolver() DoHResolver {
	return func(ctx context.Context, req []byte) ([]byte, error) {
		d.calls.Add(1)
		return d.reply(req)
	}
}

func acceptHandler(d *acceptDoH) *DNSHandler {
	h := NewDNSHandler(nil)
	h.SetDoHResolver(d.resolver())
	return h
}

func TestAcceptDNSNegativeResponsesAreCached(t *testing.T) {
	for _, rcode := range []int{0, 3} {
		d := &acceptDoH{reply: func(req []byte) ([]byte, error) { return acceptNegativeResponse(req, rcode, true, 60, 60), nil }}
		h := acceptHandler(d)
		src := net.IPv4(10, 88, 0, 2)
		r1 := h.HandleQuery(acceptQueryWithID("neg.proxied.example.org", 1, 0x1111), src, 40000)
		r2 := h.HandleQuery(acceptQueryWithID("neg.proxied.example.org", 1, 0x2222), src, 40001)
		if d.calls.Load() != 1 {
			t.Errorf("rcode=%d：带 SOA 的否定应答应被缓存，DoH 调用 %d 次，want 1", rcode, d.calls.Load())
		}
		if dnsRcode(r1) != rcode || dnsRcode(r2) != rcode {
			t.Errorf("rcode=%d：应答码被改动：%d %d", rcode, dnsRcode(r1), dnsRcode(r2))
		}
		if binary.BigEndian.Uint16(r2[0:2]) != 0x2222 {
			t.Errorf("rcode=%d：缓存命中必须回显本次查询的事务 ID，got %#x", rcode, binary.BigEndian.Uint16(r2[0:2]))
		}
	}
}

func TestAcceptDNSNegativeWithoutSOAIsNotCached(t *testing.T) {
	d := &acceptDoH{reply: func(req []byte) ([]byte, error) { return acceptNegativeResponse(req, 0, false, 0, 0), nil }}
	h := acceptHandler(d)
	for i := 0; i < 2; i++ {
		h.HandleQuery(acceptQueryWithID("nosoa.proxied.example.org", 1, uint16(i+1)), net.IPv4(10, 88, 0, 2), 40000)
	}
	if d.calls.Load() != 2 {
		t.Errorf("无 SOA 的否定应答不应缓存：DoH 调用 %d 次，want 2", d.calls.Load())
	}
}

func TestAcceptDNSFailureIsNotCached(t *testing.T) {
	d := &acceptDoH{reply: func(req []byte) ([]byte, error) { return nil, errors.New("doh down") }}
	h := acceptHandler(d)
	for i := 0; i < 2; i++ {
		r := h.HandleQuery(acceptQueryWithID("down.proxied.example.org", 1, uint16(i+1)), net.IPv4(10, 88, 0, 2), 40000)
		if dnsRcode(r) != 2 {
			t.Fatalf("上游失败应返回 SERVFAIL，got rcode %d", dnsRcode(r))
		}
	}
	if d.calls.Load() != 2 {
		t.Errorf("失败不应缓存：DoH 调用 %d 次，want 2", d.calls.Load())
	}
}

// ---- 3. singleflight ----

func TestAcceptDNSSingleflight(t *testing.T) {
	release := make(chan struct{})
	d := &acceptDoH{}
	d.reply = func(req []byte) ([]byte, error) {
		<-release // 所有并发查询都已进入后再放行
		return acceptNegativeResponse(req, 0, true, 60, 60), nil
	}
	h := acceptHandler(d)
	const n = 8
	var wg sync.WaitGroup
	results := make([][]byte, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = h.HandleQuery(acceptQueryWithID("sf.proxied.example.org", 16, uint16(0x100+i)), net.IPv4(10, 88, 0, 2), uint16(40000+i))
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for d.calls.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // 给其余并发查询留出到达（并被合并）的时间
	close(release)
	wg.Wait()
	if d.calls.Load() != 1 {
		t.Errorf("同键并发查询应合并为 1 次 DoH，got %d", d.calls.Load())
	}
	for i, r := range results {
		if len(r) < 12 || binary.BigEndian.Uint16(r[0:2]) != uint16(0x100+i) {
			t.Errorf("第 %d 个应答必须回显自己的事务 ID：%x", i, r)
		}
	}
}

func TestAcceptDNSSingleflightKeyedByNameAndType(t *testing.T) {
	release := make(chan struct{})
	d := &acceptDoH{}
	d.reply = func(req []byte) ([]byte, error) {
		<-release
		return acceptNegativeResponse(req, 0, true, 60, 60), nil
	}
	h := acceptHandler(d)
	var wg sync.WaitGroup
	for i, q := range [][]byte{
		acceptQueryWithID("a.proxied.example.org", 16, 1),
		acceptQueryWithID("b.proxied.example.org", 16, 2),
		acceptQueryWithID("a.proxied.example.org", 15, 3), // 同域名不同类型（MX）
	} {
		wg.Add(1)
		go func() { defer wg.Done(); h.HandleQuery(q, net.IPv4(10, 88, 0, 2), uint16(41000+i)) }()
	}
	deadline := time.Now().Add(2 * time.Second)
	for d.calls.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	got := d.calls.Load()
	close(release)
	wg.Wait()
	if got != 3 {
		t.Errorf("不同域名/不同类型不能合并：DoH 同时在途 %d 次，want 3", got)
	}
}

// 合并后上游失败：所有等待者都得到 SERVFAIL；之后的新查询重新发起（失败不能被“粘住”）。
func TestAcceptDNSSingleflightFailureDoesNotStick(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	d := &acceptDoH{}
	d.reply = func(req []byte) ([]byte, error) {
		if fail.Load() {
			time.Sleep(50 * time.Millisecond)
			return nil, errors.New("doh down")
		}
		return acceptNegativeResponse(req, 0, true, 60, 60), nil
	}
	h := acceptHandler(d)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := h.HandleQuery(acceptQueryWithID("stick.proxied.example.org", 16, uint16(i+1)), net.IPv4(10, 88, 0, 2), 42000); dnsRcode(r) != 2 {
				t.Errorf("上游失败：等待者应得到 SERVFAIL，got rcode %d", dnsRcode(r))
			}
		}()
	}
	wg.Wait()
	fail.Store(false)
	if r := h.HandleQuery(acceptQueryWithID("stick.proxied.example.org", 16, 9), net.IPv4(10, 88, 0, 2), 42001); dnsRcode(r) != 0 {
		t.Errorf("上游恢复后新查询应成功，got rcode %d", dnsRcode(r))
	}
}
