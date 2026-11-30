// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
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
	if !res.downJitterOK || !res.downSecLossOK || !res.upJitterOK || !res.upLOK {
		t.Fatalf("抖动或秒丢包未上报: downJ=%v downL=%v upJ=%v upL=%v\n%s",
			res.downJitterOK, res.downSecLossOK, res.upJitterOK, res.upLOK, out.String())
	}
	if !strings.Contains(out.String(), "|") || strings.Contains(out.String(), " - |") {
		t.Fatalf("汇总行缺少非空扩展列:\n%s", out.String())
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

func TestJitterCalculation(t *testing.T) {
	t0 := time.Unix(1000, 0)
	mk := func(seq int64, lenB int, sendMs, recvMs int) jitterObs {
		return jitterObs{seq: seq, pktLen: lenB, sendUs: uint64(sendMs * 1000), recvAt: t0.Add(time.Duration(recvMs) * time.Millisecond)}
	}
	cases := []struct {
		name      string
		pkts      []jitterObs
		wantReord uint32
		wantN     int
		check     func([]float64) bool
	}{
		{"equal_spacing", []jitterObs{mk(0, 1200, 0, 0), mk(1, 1200, 10, 10), mk(2, 1200, 20, 20), mk(3, 1200, 30, 30)}, 0, 3, func(s []float64) bool { return s[0] == 0 && s[1] == 0 && s[2] == 0 }},
		{"late_25ms", []jitterObs{mk(0, 1200, 0, 0), mk(1, 1200, 10, 35), mk(2, 1200, 20, 20)}, 0, 2, func(s []float64) bool { return math.Abs(s[0]-25) < 0.01 && math.Abs(s[1]-25) < 0.01 }},
		{"reorder_skip", []jitterObs{mk(0, 1200, 0, 0), mk(1, 1200, 10, 10), mk(3, 1200, 30, 30), mk(2, 1200, 20, 40), mk(4, 1200, 40, 40)}, 1, 3, nil},
		{"short_legacy", []jitterObs{mk(0, 10, 0, 0), mk(1, 10, 10, 30), mk(2, 17, 20, 40)}, 0, 0, nil},
	}
	for _, tc := range cases {
		s, r := collectJitter(tc.pkts)
		if r != tc.wantReord || len(s) != tc.wantN || (tc.check != nil && !tc.check(s)) {
			t.Errorf("%s: got samples=%v reord=%d, wantN=%d wantReord=%d", tc.name, s, r, tc.wantN, tc.wantReord)
		}
	}
}

func TestSecLossAndQuantiles(t *testing.T) {
	if _, ok := calcSecLoss(nil); ok {
		t.Fatal("空序列应返回无数据")
	}
	if _, ok := calcSecLoss([]secBucket{{got: 0, expected: 0}}); ok {
		t.Fatal("零应收应返回无数据")
	}
	if q, ok := calcSecLoss([]secBucket{{100, 100}, {90, 100}, {50, 100}, {80, 100}}); !ok || q.p50 != 10 || q.max != 50 || q.p99 != 50 {
		t.Fatalf("秒丢包统计异常: ok=%v q=%+v", ok, q)
	}
	if _, ok := calcQuantiles(nil); ok {
		t.Fatal("空样本应返回 false")
	}
	s100 := make([]float64, 100)
	for i := range s100 {
		s100[i] = float64(100 - i)
	}
	for _, tc := range []struct {
		name string
		in   []float64
		want quantiles
	}{
		{"n1", []float64{7}, quantiles{7, 7, 7, 7}},
		{"n2", []float64{20, 10}, quantiles{10, 20, 20, 20}},
		{"n100", s100, quantiles{50, 95, 99, 100}},
		{"dups", []float64{5, 10, 5, 10, 5}, quantiles{5, 10, 10, 10}},
	} {
		if q, ok := calcQuantiles(tc.in); !ok || q != tc.want {
			t.Errorf("%s: got %+v ok=%v, want %+v", tc.name, q, ok, tc.want)
		}
	}
}

func TestJitterReservoirCap(t *testing.T) {
	var jc jitterCollector
	full := make([]float64, 100000)
	for i := range full {
		v := float64((i*37)%101) * 0.5
		full[i] = v
		jc.push(v)
	}
	if len(jc.samples) > maxJitterSamples {
		t.Fatalf("样本超出上限: %d > %d", len(jc.samples), maxJitterSamples)
	}
	fq, _ := calcQuantiles(full)
	sq, ok := calcQuantiles(jc.samples)
	if !ok || math.Abs(fq.p50-sq.p50) > 1.0 || math.Abs(fq.p95-sq.p95) > 1.0 || math.Abs(fq.p99-sq.p99) > 1.0 {
		t.Fatalf("蓄水池分位数偏差过大: full=%+v sampled=%+v", fq, sq)
	}
}

func TestProbeLegacyUplinkStatCompat(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf, st := make([]byte, 2048), seqTracker{maxSeq: -1}
		for {
			n, from, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n < 10 {
				continue
			}
			switch buf[0] {
			case kHello:
				stage := buf[1]
				for seq := uint32(0); seq < 3; seq++ {
					p := make([]byte, pktMinTSLen)
					p[0], p[1] = kData, stage
					binary.BigEndian.PutUint32(p[2:6], seq)
					binary.BigEndian.PutUint64(p[10:18], uint64(seq*1000))
					_, _ = pc.WriteTo(p, from)
				}
				e := make([]byte, 16)
				e[0], e[1] = kEnd, stage
				binary.BigEndian.PutUint32(e[2:6], 3)
				binary.BigEndian.PutUint32(e[6:10], 3)
				_, _ = pc.WriteTo(e, from)
			case kUpData:
				st.observe(int64(binary.BigEndian.Uint32(buf[2:6])))
			case kUpEnd:
				r := make([]byte, kUpStatLegacyLen)
				r[0], r[1] = kUpStat, buf[1]
				binary.BigEndian.PutUint32(r[2:6], st.got)
				binary.BigEndian.PutUint32(r[18:22], max(binary.BigEndian.Uint32(buf[6:10]), uint32(st.maxSeq+1)))
				_, _ = pc.WriteTo(r, from)
			}
		}
	}()
	defer func() { _ = pc.Close(); wg.Wait() }()

	port := pc.LocalAddr().(*net.UDPAddr).Port
	var out bytes.Buffer
	res := runUDPStage(fmt.Sprintf("127.0.0.1:%d", port), port, 1, 500, 1, 1, true, &out)
	if res.upTotal == 0 || res.upJitterOK || res.upLOK || strings.Contains(out.String(), "|") {
		t.Fatalf("旧 22 字节兼容失败: upTotal=%d upJ=%v upL=%v\n%s", res.upTotal, res.upJitterOK, res.upLOK, out.String())
	}
}

func TestProbeUpSessionBuckets(t *testing.T) {
	srv, t0 := &probeServer{upSessions: make(map[blastKey]*upSession)}, time.Now()
	u32 := func(b []byte, off int) uint32 { return binary.BigEndian.Uint32(b[off : off+4]) }
	feed := func(k blastKey, from, to int, sec int) {
		for seq := from; seq <= to; seq++ {
			at := t0.Add(time.Duration(sec)*time.Second + time.Duration(seq-from)*time.Millisecond)
			srv.recordUpData(k, int64(seq), pktSize, uint64(seq*1000), at)
		}
	}

	// 1) 逐秒分桶：第0秒 100/100(0%)，第1秒 90/100(10%)，第2秒 50/100(50%)；
	// 升序丢包=[0, 10, 50]，最近秩(N=3)：p50=10%(100‰), p95=50%(500‰), p99=50%(500‰), max=50%(500‰)。
	k1 := blastKey{"127.0.0.1:9001", 1}
	feed(k1, 0, 99, 0)
	feed(k1, 110, 199, 1)
	feed(k1, 250, 299, 2)
	resp := srv.finishUpSession(k1, 1, 300)
	if len(resp) != kUpStatExtLen || resp[0] != kUpStat || resp[1] != 1 || u32(resp, 2) != 240 || u32(resp, 6) != 0 || u32(resp, 10) != 0 || u32(resp, 14) != 0 || u32(resp, 18) != 300 {
		t.Fatalf("kUpStat 前22字节异常: len=%d got=%d total=%d", len(resp), u32(resp, 2), u32(resp, 18))
	}
	if u32(resp, 34) != 100 || u32(resp, 38) != 500 || u32(resp, 42) != 500 || u32(resp, 46) != 500 {
		t.Fatalf("逐秒丢包分位数异常: p50=%d p95=%d p99=%d max=%d", u32(resp, 34), u32(resp, 38), u32(resp, 42), u32(resp, 46))
	}

	// 2) 静默秒：第1秒完全无包，第2秒从 seq=200 起到达；当前行为将静默秒应收并入第2秒（应收200/实收100→50%）。
	k2 := blastKey{"127.0.0.1:9002", 2}
	feed(k2, 0, 99, 0)
	feed(k2, 200, 299, 2)
	resp2 := srv.finishUpSession(k2, 2, 300)
	if len(resp2) != kUpStatExtLen || u32(resp2, 34) > 1000 || u32(resp2, 46) != 500 {
		t.Fatalf("静默秒边界异常: len=%d p50=%d max=%d", len(resp2), u32(resp2, 34), u32(resp2, 46))
	}

	// 3) 会话复位 + 仅收1个包回包字段：空闲 >1s 后再发 seq=0 应清空抖动与秒桶；1个包无抖动样本时 [22:34]=0xFFFFFFFF。
	srv.recordUpData(k1, 0, pktSize, 0, t0.Add(5*time.Second))
	srv.mu.Lock()
	us := srv.upSessions[k1]
	jLen, bLen, gotAfter, totAfter := len(us.jitter.samples), len(us.secBuckets), us.got, us.total
	srv.mu.Unlock()
	if jLen != 0 || bLen != 0 || gotAfter != 1 || totAfter != 0 {
		t.Fatalf("会话未清空: jLen=%d bLen=%d got=%d tot=%d", jLen, bLen, gotAfter, totAfter)
	}
	resp3 := srv.finishUpSession(k1, 1, 1)
	if len(resp3) != kUpStatExtLen || u32(resp3, 2) != 1 || u32(resp3, 18) != 1 || u32(resp3, 22) != noStatU32 || u32(resp3, 26) != noStatU32 || u32(resp3, 30) != noStatU32 {
		t.Fatalf("单包回包字段异常: got=%d j=%d/%d/%d", u32(resp3, 2), u32(resp3, 22), u32(resp3, 26), u32(resp3, 30))
	}
}
