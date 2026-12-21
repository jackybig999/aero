// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestDialGuard_WarpSSRFBlocked(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialedCh := make(chan string, 8)
	go func() {
		for c, err := ln.Accept(); err == nil; c, err = ln.Accept() {
			go func(conn net.Conn) {
				defer conn.Close()
				var b [260]byte
				if _, err := conn.Read(b[:3]); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				if n, err := conn.Read(b[:]); err == nil && n >= 7 && b[3] == 0x03 {
					dl := int(b[4])
					dialedCh <- fmt.Sprintf("%s:%d", string(b[5:5+dl]), binary.BigEndian.Uint16(b[5+dl:7+dl]))
					_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
				}
			}(c)
		}
	}()
	dg := NewDialGuard(16)
	defer dg.Close()
	dg.lookupIP = func(_ context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "loopback.evil.test":
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		case "meta.evil.test":
			return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
		case "mixed.evil.test":
			return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}, {IP: net.ParseIP("169.254.169.254")}}, nil
		}
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	dg.SetWarpProxy(ln.Addr().String(), true)
	for _, tgt := range []string{"169.254.169.254:80", "127.0.0.1:80", "loopback.evil.test:443", "meta.evil.test:443", "mixed.evil.test:443"} {
		if _, err := dg.DialTimeout("tcp", tgt, time.Second); !errors.Is(err, errBlockedTarget) {
			t.Fatalf("TCP %s: err=%v, want errBlockedTarget", tgt, err)
		}
	}
	if _, err := dg.DialUDPOutbound("meta.evil.test:443", time.Second); !errors.Is(err, errBlockedTarget) {
		t.Fatalf("UDP meta.evil.test: err=%v, want errBlockedTarget", err)
	}
	c, err := dg.DialTimeout("tcp", "public.ok.test:443", time.Second)
	if err != nil {
		t.Fatalf("public.ok.test failed: %v", err)
	}
	_ = c.Close()
	if len(dialedCh) != 1 || <-dialedCh != "public.ok.test:443" {
		t.Fatalf("unexpected WARP SOCKS5 dials (remaining=%d)", len(dialedCh))
	}
	// 上游挂了：不再 fail-closed，回落直连；这里的直连目标 public.ok.test 无法真实解析，所以拨号仍失败，
	// 但失败原因必须是普通的拨号错误，而不是被目的地址检查拒绝，且出站进入降级状态。
	dg.SetWarpProxy("127.0.0.1:59996", true)
	if _, err := dg.DialTimeout("tcp", "public.ok.test:443", 300*time.Millisecond); err == nil || errors.Is(err, errBlockedTarget) {
		t.Fatalf("dead upstream should fall back to a direct dial attempt, got %v", err)
	}
	if _, _, _, healthy := dg.GetWarpStatus(); healthy {
		t.Fatal("dead upstream should degrade the outbound")
	}
}

// 本地解析失败、空结果、非规范 IP 写法（"127.1"、"0x7f000001"）都必须拒绝：
// WARP 远端可能按 inet_aton 解释成回环，放行就是 fail-open。且不回落直连、不触发熔断。
func TestDialGuard_WarpTargetUnresolvableFailsClosed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialed := make(chan struct{}, 8)
	go func() {
		for c, err := ln.Accept(); err == nil; c, err = ln.Accept() {
			// 后台探测（间隔 15 秒，本测试内不会触发）与真正经 SOCKS5 拨过来的连接都会先发问候字节；
			// 只统计发了字节的连接。
			_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			var b [1]byte
			if n, _ := c.Read(b[:]); n == 1 {
				dialed <- struct{}{}
			}
			_ = c.Close()
		}
	}()
	dg := NewDialGuard(16)
	defer dg.Close()
	dg.lookupIP = func(_ context.Context, host string) ([]net.IPAddr, error) {
		if host == "empty.test" {
			return nil, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	dg.SetWarpProxy(ln.Addr().String(), true)
	for _, tgt := range []string{"127.1:80", "0x7f000001:80", "2130706433:80", "nx.test:443", "empty.test:443"} {
		if c, err := dg.DialTimeout("tcp", tgt, time.Second); err == nil {
			_ = c.Close()
			t.Fatalf("%s 解析不了却被放行", tgt)
		}
	}
	if _, err := dg.DialUDPOutbound("nx.test:443", time.Second); err == nil {
		t.Fatal("UDP 解析失败也必须拒绝")
	}
	if len(dialed) != 0 {
		t.Fatalf("被拒绝的目标不应到达 WARP 代理，实际 %d 次", len(dialed))
	}
	if _, _, _, healthy := dg.GetWarpStatus(); !healthy {
		t.Fatal("目标校验失败不应使出站降级")
	}
}

// staticPublicResolver 让依赖“域名拨号”的测试不必访问真实 DNS：任何域名都解析到一个公网地址。
func staticPublicResolver(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
}
