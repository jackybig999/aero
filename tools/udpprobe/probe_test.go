// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbeConcurrentDownlink(t *testing.T) {
	srv, err := startProbeServer("127.0.0.1", []int{0}, defaultMaxBlasts, defaultBudgetKbps)
	if err != nil {
		t.Fatalf("启动探针服务端失败: %v", err)
	}
	defer srv.Close()

	port := srv.ports[0]
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	var out, tcpOut bytes.Buffer
	start := time.Now()
	res := runUDPStage(addr, port, 1, 500, 2, 2, false, &out)
	if elapsed := time.Since(start); elapsed >= 3500*time.Millisecond {
		t.Fatalf("耗时 %v 过长，疑似串行执行", elapsed)
	}
	if len(res.streams) != 2 || res.streams[0].got == 0 || res.streams[1].got == 0 {
		t.Fatalf("并发流收包异常: %+v", res.streams)
	}
	s0, s1 := res.streams[0], res.streams[1]
	if !s0.startedAt.Before(s1.endedAt) || !s1.startedAt.Before(s0.endedAt) {
		t.Fatalf("并发窗口未重叠: [%v,%v] vs [%v,%v]", s0.startedAt, s0.endedAt, s1.startedAt, s1.endedAt)
	}
	if res.curveLines == 0 || !strings.Contains(out.String(), "[秒级]") {
		t.Fatalf("未输出逐秒曲线:\n%s", out.String())
	}
	runTCPTest(addr, port, 1, 2, &tcpOut)
	if !strings.Contains(tcpOut.String(), "并发2/2") {
		t.Fatalf("TCP 并发输出异常:\n%s", tcpOut.String())
	}
}

func TestProbeUplinkStats(t *testing.T) {
	srv, err := startProbeServer("127.0.0.1", []int{0}, defaultMaxBlasts, defaultBudgetKbps)
	if err != nil {
		t.Fatalf("启动探针服务端失败: %v", err)
	}
	defer srv.Close()

	port := srv.ports[0]
	var out bytes.Buffer
	res := runUDPStage(fmt.Sprintf("127.0.0.1:%d", port), port, 2, 500, 1, 2, true, &out)
	if res.upTotal == 0 || res.upGot == 0 || res.upLossPct < 0 || res.upLossPct > 100 {
		t.Fatalf("上行统计异常: upGot=%d upTotal=%d loss=%.1f%%\n%s", res.upGot, res.upTotal, res.upLossPct, out.String())
	}
}

func TestProbeUplinkTimeout(t *testing.T) {
	// 只收不回的 UDP 端口：模拟统计回包全部丢失/服务端未响应
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听测试端口失败: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			if _, _, rerr := pc.ReadFrom(buf); rerr != nil {
				return
			}
		}
	}()
	defer func() {
		_ = pc.Close()
		wg.Wait()
	}()

	port := pc.LocalAddr().(*net.UDPAddr).Port
	var out bytes.Buffer
	res := runUDPStage(fmt.Sprintf("127.0.0.1:%d", port), port, 1, 500, 1, 1, true, &out)
	if res.upTimeouts != 1 || res.upTotal != 0 {
		t.Fatalf("期望上行超时(timeouts=1, upTotal=0), 实际 timeouts=%d upTotal=%d", res.upTimeouts, res.upTotal)
	}
	if !strings.Contains(out.String(), "超时") || strings.Contains(out.String(), "100.0%") {
		t.Fatalf("上行超时列不应误报 100.0%%:\n%s", out.String())
	}
	if got := formatUplinkCol(100, 2.5, 1, 4); got != "2.5%（1/4 条超时）" {
		t.Fatalf("部分超时格式错误: %q", got)
	}
}

func TestProbeServerConcurrencyLimit(t *testing.T) {
	srv, err := startProbeServer("127.0.0.1", []int{0}, 2, defaultBudgetKbps)
	if err != nil {
		t.Fatalf("启动探针服务端失败: %v", err)
	}
	defer srv.Close()

	addr := fmt.Sprintf("127.0.0.1:%d", srv.ports[0])
	var gotStreams atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, dErr := net.Dial("udp", addr)
			if dErr != nil {
				return
			}
			defer func() { _ = c.Close() }()
			hello := make([]byte, 10)
			hello[0], hello[1] = kHello, byte(idx+1)
			binary.BigEndian.PutUint32(hello[2:6], 500)
			binary.BigEndian.PutUint32(hello[6:10], 2)
			_, _ = c.Write(hello)
			buf := make([]byte, 2048)
			_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
			if n, rerr := c.Read(buf); rerr == nil && n >= 10 {
				gotStreams.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if srv.rejectedBlasts.Load() < 2 || gotStreams.Load() > 2 {
		t.Fatalf("并发上限未生效: rejected=%d gotStreams=%d", srv.rejectedBlasts.Load(), gotStreams.Load())
	}
}

func TestProbeServerRateBudget(t *testing.T) {
	srv, err := startProbeServer("127.0.0.1", []int{0}, 16, 1000)
	if err != nil {
		t.Fatalf("启动探针服务端失败: %v", err)
	}
	defer srv.Close()

	addr := fmt.Sprintf("127.0.0.1:%d", srv.ports[0])
	sendHello := func(stage byte, kbps, secs uint32) net.Conn {
		c, dErr := net.Dial("udp", addr)
		if dErr != nil {
			t.Fatalf("dial udp: %v", dErr)
		}
		hello := make([]byte, 10)
		hello[0], hello[1] = kHello, stage
		binary.BigEndian.PutUint32(hello[2:6], kbps)
		binary.BigEndian.PutUint32(hello[6:10], secs)
		_, _ = c.Write(hello)
		return c
	}

	c1 := sendHello(1, 800, 1)
	defer func() { _ = c1.Close() }()
	buf := make([]byte, 2048)
	_ = c1.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, rerr := c1.Read(buf); rerr != nil || n < 10 {
		t.Fatalf("首路 800kbit/s 应放行: n=%d err=%v", n, rerr)
	}

	// 在途已占 800，再请求 500 超出 1000 预算必须被拒
	c2 := sendHello(2, 500, 1)
	defer func() { _ = c2.Close() }()
	_ = c2.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, rerr := c2.Read(buf); rerr == nil && n > 0 {
		t.Fatalf("超预算的第二个 hello 不应收到数据 (%d bytes)", n)
	}
	if srv.rejectedBudget.Load() < 1 {
		t.Fatalf("期望 rejectedBudget >= 1, 实际 %d", srv.rejectedBudget.Load())
	}

	// 等第一路 blast 结束归还预算
	_ = c1.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	for {
		n, rerr := c1.Read(buf)
		if rerr != nil || (n >= 10 && buf[0] == kEnd) {
			break
		}
	}
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		srv.mu.Lock()
		used := srv.usedKbps
		srv.mu.Unlock()
		if used == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 预算归还后，新 hello 应再次放行
	c3 := sendHello(3, 500, 1)
	defer func() { _ = c3.Close() }()
	_ = c3.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, rerr := c3.Read(buf); rerr != nil || n < 10 {
		t.Fatalf("预算归还后新 hello 应放行: n=%d err=%v", n, rerr)
	}
}
