// 诊断用探针（只读，不属于产品，不进发布）：在同一批端口上测量 UDP 双向与 TCP 并发吞吐、逐秒曲线、
// 丢包与乱序表现，用于阶段 0 判别按流限速、按端口限速、窗口受限与单向丢包。
// 注意：服务端只在测试期间开启，用完立刻关闭（UDP hello 无校验，可被伪造源地址滥用）。
// 注意：-par N 时每档“速率”是每流速率，总提供负载为 N 倍（例如 -par 4 的 20000 档总计 80 Mbit/s）。
//
// 节点上（需先停 aero-edge，因为它占着这些端口；测完再启动）：
//
//	udpprobe -s -ports 443,2083,2087,8443,2053,2096,10443,24443,34443,44443,40123 -budget 300000
//
// 客户端上（先断开 Aero，直连测）：
//
//	udpprobe -c 节点IP -ports 443,2083,2053,40123 -t 15 -par 4 -up
package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	pktSize           = 1200
	kHello, kData     = 1, 2
	kEnd, kUpData     = 3, 4
	kUpEnd, kUpStat   = 5, 6
	defaultMaxBlasts  = 16
	defaultBudgetKbps = 300000
	minBudgetKbps     = 1000
	maxBudgetKbps     = 1000000
	maxPar, maxSecs   = 8, 30
	maxKbps           = 200000
	maxUpSessions     = 128
)

var defaultStages = []uint32{500, 2000, 8000, 20000}

func main() {
	srv := flag.Bool("s", false, "服务端模式")
	cli := flag.String("c", "", "客户端模式：节点 IP 或域名（不带端口）")
	ports := flag.String("ports", "40123", "端口列表，逗号分隔")
	secs := flag.Int("t", 15, "每项秒数（1-30）")
	par := flag.Int("par", 1, "并发流数（1-8）")
	up := flag.Bool("up", false, "增加上行丢包测试")
	budget := flag.Int("budget", defaultBudgetKbps, "服务端总速率预算 kbit/s（1000-1000000）")
	flag.Parse()
	if *secs <= 0 || *secs > maxSecs || *par <= 0 || *par > maxPar || *budget < minBudgetKbps || *budget > maxBudgetKbps {
		fmt.Fprintf(os.Stderr, "参数越界: -t 1..%d, -par 1..%d, -budget %d..%d\n", maxSecs, maxPar, minBudgetKbps, maxBudgetKbps)
		os.Exit(2)
	}
	var ps []int
	for _, s := range strings.Split(*ports, ",") {
		p, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || p <= 0 || p > 65535 {
			fmt.Fprintln(os.Stderr, "bad port:", s)
			os.Exit(2)
		}
		ps = append(ps, p)
	}
	switch {
	case *srv:
		s, err := startProbeServer("", ps, defaultMaxBlasts, uint64(*budget))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		s.Close()
	case *cli != "":
		runClient(*cli, ps, *secs, *par, *up, os.Stdout)
	default:
		flag.Usage()
		os.Exit(2)
	}
}

type seqTracker struct {
	got, reorder, far, maxDist uint32
	maxSeq                     int64
}

func (t *seqTracker) observe(seq int64) {
	t.got++
	if seq < t.maxSeq {
		t.reorder++
		d := uint32(t.maxSeq - seq)
		if d >= 3 {
			t.far++
		}
		t.maxDist = max(t.maxDist, d)
	} else {
		t.maxSeq = seq
	}
}

func paceUDP(ctx context.Context, send func([]byte) error, typ, stage byte, kbps, secs uint32) uint32 {
	pkt := make([]byte, pktSize)
	perSec := float64(kbps) * 1000 / 8 / pktSize
	start, dur := time.Now(), time.Duration(secs)*time.Second
	var seq uint32
	for time.Since(start) < dur && ctx.Err() == nil {
		for due := uint32(time.Since(start).Seconds() * perSec); seq < due; seq++ {
			pkt[0], pkt[1] = typ, stage
			binary.BigEndian.PutUint32(pkt[2:6], seq)
			_ = send(pkt)
		}
		select {
		case <-ctx.Done():
			return seq
		case <-time.After(time.Millisecond):
		}
	}
	return seq
}

// ---- 服务端 ----

type blastKey struct {
	addr  string
	stage byte
}

type upSession struct {
	seqTracker
	total      uint32
	lastActive time.Time
}

type probeServer struct {
	maxBlasts      int
	budgetKbps     uint64
	usedKbps       uint64
	ctx            context.Context
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	mu             sync.Mutex
	activeBlasts   map[blastKey]struct{}
	upSessions     map[blastKey]*upSession
	rejectedBlasts atomic.Uint64
	rejectedBudget atomic.Uint64
	pcs            []net.PacketConn
	lns            []net.Listener
	ports          []int
}

func hostPort(host string, port int) string {
	if host == "" {
		return fmt.Sprintf(":%d", port)
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func startProbeServer(host string, ports []int, maxBlasts int, budgetKbps uint64) (*probeServer, error) {
	if budgetKbps == 0 {
		budgetKbps = defaultBudgetKbps
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &probeServer{
		maxBlasts: max(maxBlasts, 1), budgetKbps: budgetKbps, ctx: ctx, cancel: cancel,
		activeBlasts: make(map[blastKey]struct{}), upSessions: make(map[blastKey]*upSession),
	}
	for _, p := range ports {
		tries := 1
		if p == 0 {
			tries = 5
		}
		var pc net.PacketConn
		var ln net.Listener
		var uerr, terr error
		var actual int
		for i := 0; i < tries; i++ {
			if pc, uerr = net.ListenPacket("udp", hostPort(host, p)); uerr != nil {
				continue
			}
			actual = pc.LocalAddr().(*net.UDPAddr).Port
			if ln, terr = net.Listen("tcp", hostPort(host, actual)); terr == nil {
				break
			}
			_ = pc.Close()
			pc = nil
		}
		if uerr != nil || terr != nil {
			fmt.Printf("port %d: udp=%v tcp=%v（被占用的端口跳过）\n", p, uerr, terr)
			continue
		}
		s.pcs, s.lns, s.ports = append(s.pcs, pc), append(s.lns, ln), append(s.ports, actual)
		fmt.Printf("port %d: listening udp+tcp\n", actual)
		s.wg.Add(2)
		go func(c net.PacketConn, port int) { defer s.wg.Done(); s.serveUDP(c, port) }(pc, actual)
		go func(l net.Listener, port int) { defer s.wg.Done(); s.serveTCP(l, port) }(ln, actual)
	}
	if len(s.pcs) == 0 {
		cancel()
		return nil, fmt.Errorf("没有可用端口")
	}
	return s, nil
}

func (s *probeServer) Close() {
	s.cancel()
	for _, pc := range s.pcs {
		_ = pc.Close()
	}
	for _, ln := range s.lns {
		_ = ln.Close()
	}
	s.wg.Wait()
}

// 报文：[0]=类型 [1]=档位 [2:6]=序号 [6:10]=总数；kHello：[2:6]=速率kbit/s [6:10]=秒；kUpStat：got,reorder,far,maxDist,total。
func (s *probeServer) serveUDP(pc net.PacketConn, port int) {
	buf := make([]byte, 2048)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		if n < 10 {
			continue
		}
		typ, stage, key := buf[0], buf[1], blastKey{from.String(), buf[1]}
		switch typ {
		case kHello:
			kbps, secs := binary.BigEndian.Uint32(buf[2:6]), binary.BigEndian.Uint32(buf[6:10])
			if secs == 0 || secs > maxSecs || kbps == 0 || kbps > maxKbps {
				continue
			}
			s.mu.Lock()
			_, dup := s.activeBlasts[key]
			full := len(s.activeBlasts) >= s.maxBlasts
			overBudget := s.usedKbps+uint64(kbps) > s.budgetKbps
			usedNow := s.usedKbps
			if !dup && !full && !overBudget {
				s.activeBlasts[key] = struct{}{}
				s.usedKbps += uint64(kbps)
			}
			s.mu.Unlock()
			if dup {
				continue
			}
			if full {
				s.rejectedBlasts.Add(1)
				fmt.Printf("udp %d stage %d: 并发上限(%d)已满，忽略 %v\n", port, stage, s.maxBlasts, from)
				continue
			}
			if overBudget {
				s.rejectedBudget.Add(1)
				fmt.Printf("udp %d stage %d: 总速率预算(%dkbit/s)不足(已用%d，请求%d)，忽略 %v\n", port, stage, s.budgetKbps, usedNow, kbps, from)
				continue
			}
			fmt.Printf("udp %d stage %d: %d kbit/s %ds -> %v\n", port, stage, kbps, secs, from)
			s.wg.Add(1)
			go func(to net.Addr, k blastKey, st byte, rate, dur uint32) {
				defer s.wg.Done()
				defer func() {
					s.mu.Lock()
					delete(s.activeBlasts, k)
					s.usedKbps -= uint64(rate)
					s.mu.Unlock()
				}()
				s.blast(pc, to, st, rate, dur)
			}(from, key, stage, kbps, secs)
		case kUpData:
			s.recordUpData(key, int64(binary.BigEndian.Uint32(buf[2:6])))
		case kUpEnd:
			_, _ = pc.WriteTo(s.finishUpSession(key, stage, binary.BigEndian.Uint32(buf[6:10])), from)
		}
	}
}

func (s *probeServer) recordUpData(key blastKey, seq int64) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	us := s.upSessions[key]
	if us == nil {
		if len(s.upSessions) >= maxUpSessions {
			for k, v := range s.upSessions {
				if now.Sub(v.lastActive) > 60*time.Second || len(s.upSessions) >= maxUpSessions {
					delete(s.upSessions, k)
					if len(s.upSessions) < maxUpSessions {
						break
					}
				}
			}
		}
		us = &upSession{seqTracker: seqTracker{maxSeq: -1}}
		s.upSessions[key] = us
	}
	if seq == 0 && us.total > 0 && now.Sub(us.lastActive) > time.Second {
		us.seqTracker, us.total = seqTracker{maxSeq: -1}, 0
	}
	us.lastActive = now
	us.observe(seq)
}

func (s *probeServer) finishUpSession(key blastKey, stage byte, cliTotal uint32) []byte {
	now := time.Now()
	s.mu.Lock()
	us, total := s.upSessions[key], cliTotal
	var got, reorder, far, maxDist uint32
	if us != nil {
		us.lastActive = now
		total = max(total, uint32(us.maxSeq+1))
		us.total = total
		got, reorder, far, maxDist = us.got, us.reorder, us.far, us.maxDist
	}
	s.mu.Unlock()
	resp := make([]byte, 22)
	resp[0], resp[1] = kUpStat, stage
	binary.BigEndian.PutUint32(resp[2:6], got)
	binary.BigEndian.PutUint32(resp[6:10], reorder)
	binary.BigEndian.PutUint32(resp[10:14], far)
	binary.BigEndian.PutUint32(resp[14:18], maxDist)
	binary.BigEndian.PutUint32(resp[18:22], total)
	return resp
}

func (s *probeServer) blast(pc net.PacketConn, to net.Addr, stage byte, kbps, secs uint32) {
	seq := paceUDP(s.ctx, func(p []byte) error { _, err := pc.WriteTo(p, to); return err }, kData, stage, kbps, secs)
	pkt := make([]byte, 16)
	pkt[0], pkt[1] = kEnd, stage
	binary.BigEndian.PutUint32(pkt[2:6], seq)
	binary.BigEndian.PutUint32(pkt[6:10], seq)
	for i := 0; i < 5; i++ { // 结束包发几次，避免它自己丢了
		_, _ = pc.WriteTo(pkt, to)
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (s *probeServer) serveTCP(ln net.Listener, port int) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(conn net.Conn) {
			defer s.wg.Done()
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(40 * time.Second))
			var b [1]byte
			if _, err := io.ReadFull(conn, b[:]); err != nil || b[0] == 0 || b[0] > maxSecs {
				return
			}
			fmt.Printf("tcp %d: %ds -> %v\n", port, b[0], conn.RemoteAddr())
			chunk := make([]byte, 64*1024)
			for end := time.Now().Add(time.Duration(b[0]) * time.Second); time.Now().Before(end) && s.ctx.Err() == nil; {
				if _, err := conn.Write(chunk); err != nil {
					return
				}
			}
		}(c)
	}
}

// ---- 客户端 ----

func runClient(host string, ports []int, secs, par int, up bool, out io.Writer) {
	fmt.Fprintf(out, "%-7s %-5s %-12s %-14s %-8s %-8s %-11s %-19s %-9s %s\n",
		"端口", "协议", "速率", "收到/应收", "丢包率", "乱序包", "距离≥3乱序", "聚合/每流", "上行丢包", "备注")
	for _, p := range ports {
		addr := net.JoinHostPort(host, strconv.Itoa(p))
		runTCPTest(addr, p, secs, par, out)
		for i, kbps := range defaultStages {
			runUDPStage(addr, p, byte(i+1), kbps, secs, par, up, out)
		}
	}
}

func runTCPTest(addr string, port, secs, par int, out io.Writer) {
	type res struct {
		bytes int64
		conn  time.Duration
		err   error
	}
	ch, tStart := make(chan res, par), time.Now()
	for i := 0; i < par; i++ {
		go func() {
			t0 := time.Now()
			c, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				ch <- res{err: err}
				return
			}
			defer func() { _ = c.Close() }()
			cd := time.Since(t0)
			_, _ = c.Write([]byte{byte(secs)})
			_ = c.SetReadDeadline(time.Now().Add(time.Duration(secs+6) * time.Second))
			n, _ := io.Copy(io.Discard, c)
			ch <- res{bytes: n, conn: cd}
		}()
	}
	var totalBytes int64
	var connSum time.Duration
	var okCnt int
	var firstErr error
	for i := 0; i < par; i++ {
		if r := <-ch; r.err != nil && firstErr == nil {
			firstErr = r.err
		} else if r.err == nil {
			okCnt, totalBytes, connSum = okCnt+1, totalBytes+r.bytes, connSum+r.conn
		}
	}
	if okCnt == 0 {
		fmt.Fprintf(out, "%-7d %-5s %-12s 连接失败：%v\n", port, "TCP", "-", firstErr)
		return
	}
	aggKBs := float64(totalBytes) / 1024 / max(time.Since(tStart).Seconds(), 0.001)
	fmt.Fprintf(out, "%-7d %-5s %-12s %-14s %-8s %-8s %-11s %-19s %-9s 并发%d/%d 连接%dms\n",
		port, "TCP", "尽力而为", fmt.Sprintf("%dKB", totalBytes/1024), "-", "-", "-",
		fmt.Sprintf("%.0f/%.0fKB/s", aggKBs, aggKBs/float64(okCnt)), "-", okCnt, par, (connSum / time.Duration(okCnt)).Milliseconds())
}

type udpStreamStats struct {
	seqTracker
	total              uint32
	bytes              int64
	startedAt, endedAt time.Time
	err                error
}

type udpLive struct{ pkts, bytes, maxSeq atomic.Int64 }

type udpStageResult struct {
	streams        []udpStreamStats
	upGot, upTotal uint32
	upLossPct      float64
	upTimeouts     int
	curveLines     int
}

func formatUplinkCol(upTotal uint32, upLoss float64, timeouts, par int) string {
	if timeouts >= par || upTotal == 0 {
		return "超时"
	}
	if timeouts > 0 {
		return fmt.Sprintf("%.1f%%（%d/%d 条超时）", upLoss, timeouts, par)
	}
	return fmt.Sprintf("%.1f%%", upLoss)
}

func runUDPStage(addr string, port int, stage byte, kbps uint32, secs, par int, up bool, out io.Writer) udpStageResult {
	live := make([]*udpLive, par)
	for i := range live {
		live[i] = &udpLive{}
		live[i].maxSeq.Store(-1)
	}
	stats := make([]udpStreamStats, par)
	stopCurve, doneCurve := make(chan struct{}), make(chan struct{})
	var curveLines int
	go func() {
		defer close(doneCurve)
		tk := time.NewTicker(time.Second)
		defer tk.Stop()
		prevP, prevB, prevM := make([]int64, par), make([]int64, par), make([]int64, par)
		for i := range prevM {
			prevM[i] = -1
		}
		for sec, last := 1, time.Now(); sec <= secs; sec++ {
			select {
			case <-stopCurve:
				return
			case now := <-tk.C:
				dt := max(now.Sub(last).Seconds(), 0.001)
				last = now
				var dP, dB, dE int64
				for i, ls := range live {
					pk, bs, ms := ls.pkts.Load(), ls.bytes.Load(), ls.maxSeq.Load()
					dP, dB = dP+(pk-prevP[i]), dB+(bs-prevB[i])
					if ms > prevM[i] {
						dE += ms - prevM[i]
					}
					prevP[i], prevB[i], prevM[i] = pk, bs, ms
				}
				loss := 0.0
				if dE > dP {
					loss = 100 * float64(dE-dP) / float64(dE)
				}
				fmt.Fprintf(out, "  [秒级] 端口 %d %dkbit/s 第%ds: %.0fkbit/s 丢包%.1f%% (%d/%d包)\n",
					port, kbps, sec, float64(dB)*8/1000/dt, loss, dP, dE)
				curveLines++
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(par)
	tStart := time.Now()
	for i := 0; i < par; i++ {
		go func(idx int) { defer wg.Done(); stats[idx] = runSingleUDPDownlink(addr, stage, kbps, secs, live[idx]) }(i)
	}
	wg.Wait()
	close(stopCurve)
	<-doneCurve

	var aggGot, aggTotal, aggRe, aggFar, maxDist uint32
	var aggBytes int64
	active := 0
	for _, st := range stats {
		aggGot, aggTotal, aggRe, aggFar = aggGot+st.got, aggTotal+st.total, aggRe+st.reorder, aggFar+st.far
		aggBytes += st.bytes
		maxDist = max(maxDist, st.maxDist)
		if st.got > 0 {
			active++
		}
	}
	if active == 0 {
		active = par
	}
	downLoss := 0.0
	if aggTotal > 0 {
		downLoss = 100 * float64(int64(aggTotal)-int64(aggGot)) / float64(aggTotal)
	}
	aggKbps := float64(aggBytes) * 8 / 1000 / min(max(time.Since(tStart).Seconds(), 0.001), float64(secs)+0.25)
	upCol := "-"
	var upGot, upTotal uint32
	var upLoss float64
	var upTimeouts int
	if up {
		upGot, upTotal, upLoss, upTimeouts = runUDPUplinkStage(addr, stage, kbps, secs, par)
		upCol = formatUplinkCol(upTotal, upLoss, upTimeouts, par)
	}
	note := fmt.Sprintf("最大乱序距离%d", maxDist)
	if aggGot == 0 {
		note = "一个包都没收到（端口不通或被丢弃） " + note
	}
	fmt.Fprintf(out, "%-7d %-5s %-12s %-14s %-8s %-8d %-11d %-19s %-9s %s\n",
		port, "UDP", fmt.Sprintf("%dkbit/s", kbps), fmt.Sprintf("%d/%d", aggGot, aggTotal),
		fmt.Sprintf("%.1f%%", downLoss), aggRe, aggFar, fmt.Sprintf("%.0f/%.0fkbit/s", aggKbps, aggKbps/float64(active)), upCol, note)
	time.Sleep(200 * time.Millisecond)
	return udpStageResult{streams: stats, upGot: upGot, upTotal: upTotal, upLossPct: upLoss, upTimeouts: upTimeouts, curveLines: curveLines}
}

func runSingleUDPDownlink(addr string, stage byte, kbps uint32, secs int, live *udpLive) udpStreamStats {
	c, err := net.Dial("udp", addr)
	if err != nil {
		return udpStreamStats{err: err}
	}
	defer func() { _ = c.Close() }()
	hello := make([]byte, 10)
	hello[0], hello[1] = kHello, stage
	binary.BigEndian.PutUint32(hello[2:6], kbps)
	binary.BigEndian.PutUint32(hello[6:10], uint32(secs))
	_, _ = c.Write(hello)

	buf := make([]byte, 2048)
	st := udpStreamStats{seqTracker: seqTracker{maxSeq: -1}}
	for retried, deadline := 0, time.Now().Add(time.Duration(secs+6)*time.Second); time.Now().Before(deadline); {
		_ = c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		n, rerr := c.Read(buf)
		if rerr != nil {
			if st.got == 0 && retried < 3 {
				retried++
				_, _ = c.Write(hello)
				continue
			}
			break
		}
		if n < 10 || buf[1] != stage {
			continue
		}
		if buf[0] == kEnd {
			st.total, st.endedAt = binary.BigEndian.Uint32(buf[6:10]), time.Now()
			break
		}
		if buf[0] != kData {
			continue
		}
		now := time.Now()
		if st.startedAt.IsZero() {
			st.startedAt = now
		}
		st.endedAt = now
		st.observe(int64(binary.BigEndian.Uint32(buf[2:6])))
		st.bytes += int64(n)
		live.pkts.Add(1)
		live.bytes.Add(int64(n))
		if st.maxSeq > live.maxSeq.Load() {
			live.maxSeq.Store(st.maxSeq)
		}
	}
	if st.total == 0 && st.maxSeq >= 0 {
		st.total = uint32(st.maxSeq + 1)
	}
	return st
}

func runUDPUplinkStage(addr string, stage byte, kbps uint32, secs, par int) (aggGot, aggTotal uint32, lossPct float64, timeouts int) {
	type upRes struct {
		got, total uint32
		ok         bool
	}
	ch := make(chan upRes, par)
	for i := 0; i < par; i++ {
		go func() {
			c, err := net.Dial("udp", addr)
			if err != nil {
				ch <- upRes{}
				return
			}
			defer func() { _ = c.Close() }()
			seq := paceUDP(context.Background(), func(p []byte) error { _, err := c.Write(p); return err }, kUpData, stage, kbps, uint32(secs))
			time.Sleep(50 * time.Millisecond)
			endPkt := make([]byte, 16)
			endPkt[0], endPkt[1] = kUpEnd, stage
			binary.BigEndian.PutUint32(endPkt[2:6], seq)
			binary.BigEndian.PutUint32(endPkt[6:10], seq)
			resp := make([]byte, 64)
			for j := 0; j < 5; j++ {
				_, _ = c.Write(endPkt)
				_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				if n, rerr := c.Read(resp); rerr == nil && n >= 22 && resp[0] == kUpStat && resp[1] == stage {
					ch <- upRes{got: binary.BigEndian.Uint32(resp[2:6]), total: binary.BigEndian.Uint32(resp[18:22]), ok: true}
					return
				}
			}
			// 未收到服务端统计回包：记为超时（total=0），不计入丢包率
			ch <- upRes{}
		}()
	}
	for i := 0; i < par; i++ {
		r := <-ch
		if !r.ok {
			timeouts++
			continue
		}
		aggGot += r.got
		aggTotal += r.total
	}
	if aggTotal > 0 {
		lossPct = 100 * float64(int64(aggTotal)-int64(aggGot)) / float64(aggTotal)
	}
	return aggGot, aggTotal, lossPct, timeouts
}
