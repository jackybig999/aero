// 诊断用探针（只读，不属于产品，不进发布）：在同一批端口上测量 UDP 双向与 TCP 并发吞吐、逐秒曲线、
// 丢包与乱序表现，用于阶段 0 判别按流限速、按端口限速、窗口受限与单向丢包。
// 注意：服务端只在测试期间开启，用完立刻关闭（UDP hello 无校验，可被伪造源地址滥用）。
// 注意：-par N 时每档“速率”是每流速率，总提供负载为 N 倍（例如 -par 4 的 20000 档总计 80 Mbit/s）。
// 口径：UDP 抖动按 RFC 3550 §6.4.1 传输时间差 |D|=|(recv_j-recv_i)-(send_j-send_i)|（微秒单调相对时戳 [10:18]，无需时钟同步；乱序包仅记乱序、不进样本，<18B 旧包忽略）；
//
//	分位数采用最近秩法（nearest-rank，idx=ceil(p*N)-1），上行多流合并取各流最差（最大值，不对分位数求平均）；上行按到达秒分桶时静默秒不单独成桶，其应收数并入下一个有包的秒；
//	每流抖动样本上限 20000，超出使用确定性种子蓄水池抽样（Algorithm R）。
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
	"math"
	"math/rand/v2"
	"net"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	pktSize           = 1200
	pktMinTSLen       = 18
	maxJitterSamples  = 20000
	kUpStatLegacyLen  = 22
	kUpStatExtLen     = 50
	noStatU32         = math.MaxUint32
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

func (t *seqTracker) observe(seq int64) bool {
	t.got++
	if seq < t.maxSeq {
		t.reorder++
		d := uint32(t.maxSeq - seq)
		if d >= 3 {
			t.far++
		}
		t.maxDist = max(t.maxDist, d)
		return true
	}
	t.maxSeq = seq
	return false
}

type quantiles struct{ p50, p95, p99, max float64 }

type secBucket struct{ got, expected int64 }

type jitterObs struct {
	seq    int64
	pktLen int
	sendUs uint64
	recvAt time.Time
}

type jitterCollector struct {
	samples    []float64
	seen       uint64
	hasPrev    bool
	prevSendUs uint64
	prevRecv   time.Time
	rng        *rand.Rand
}

func (jc *jitterCollector) add(sendUs uint64, recvAt time.Time) {
	if !jc.hasPrev {
		jc.prevSendUs, jc.prevRecv, jc.hasPrev = sendUs, recvAt, true
		return
	}
	dUs := recvAt.Sub(jc.prevRecv).Microseconds() - (int64(sendUs) - int64(jc.prevSendUs))
	if dUs < 0 {
		dUs = -dUs
	}
	jc.prevSendUs, jc.prevRecv = sendUs, recvAt
	jc.push(float64(dUs) / 1000.0)
}

func (jc *jitterCollector) push(v float64) {
	jc.seen++
	if len(jc.samples) < maxJitterSamples {
		jc.samples = append(jc.samples, v)
		return
	}
	if jc.rng == nil {
		jc.rng = rand.New(rand.NewPCG(0x6a09e667, 0xbb67ae85))
	}
	if j := jc.rng.Uint64N(jc.seen); j < maxJitterSamples {
		jc.samples[j] = v
	}
}

func collectJitter(pkts []jitterObs) ([]float64, uint32) {
	st, jc := seqTracker{maxSeq: -1}, jitterCollector{}
	for _, p := range pkts {
		if !st.observe(p.seq) && p.pktLen >= pktMinTSLen {
			jc.add(p.sendUs, p.recvAt)
		}
	}
	return jc.samples, st.reorder
}

func calcQuantiles(samples []float64) (quantiles, bool) {
	if len(samples) == 0 {
		return quantiles{}, false
	}
	s := slices.Clone(samples)
	slices.Sort(s)
	pick := func(p float64) float64 {
		return s[min(max(int(math.Ceil(p*float64(len(s))))-1, 0), len(s)-1)]
	}
	return quantiles{p50: pick(0.50), p95: pick(0.95), p99: pick(0.99), max: s[len(s)-1]}, true
}

func calcSecLoss(buckets []secBucket) (quantiles, bool) {
	var losses []float64
	for _, b := range buckets {
		if b.expected > 0 {
			loss := 0.0
			if b.expected > b.got {
				loss = 100 * float64(b.expected-b.got) / float64(b.expected)
			}
			losses = append(losses, loss)
		}
	}
	return calcQuantiles(losses)
}

func fmtJitter(q quantiles, ok bool) string {
	if !ok {
		return "-"
	}
	return fmt.Sprintf("%.2f/%.2f/%.2f", q.p50, q.p95, q.p99)
}

func fmtSecLoss(q quantiles, ok bool) string {
	if !ok {
		return "-"
	}
	return fmt.Sprintf("%.1f/%.1f/%.1f(max%.1f)", q.p50, q.p95, q.p99, q.max)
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
			binary.BigEndian.PutUint64(pkt[10:18], uint64(max(time.Since(start).Microseconds(), 0)))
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
	jitter             jitterCollector
	startAt            time.Time
	secIdx             int
	secGot, secPrevMax int64
	secBuckets         []secBucket
	total              uint32
	lastActive         time.Time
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

// 报文：[0]=类型 [1]=档位 [2:6]=序号 [6:10]=总数 [10:18]=发包相对微秒；kHello：[2:6]=速率 [6:10]=秒；
// kUpStat：[0:22]=got,reorder,far,maxDist,total；[22:34]=抖动p50/p95/p99(us)；[34:50]=秒丢包p50/p95/p99/max(‰)。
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
			var sendUs uint64
			if n >= pktMinTSLen {
				sendUs = binary.BigEndian.Uint64(buf[10:18])
			}
			s.recordUpData(key, int64(binary.BigEndian.Uint32(buf[2:6])), n, sendUs, time.Now())
		case kUpEnd:
			_, _ = pc.WriteTo(s.finishUpSession(key, stage, binary.BigEndian.Uint32(buf[6:10])), from)
		}
	}
}

func (s *probeServer) recordUpData(key blastKey, seq int64, pktLen int, sendUs uint64, now time.Time) {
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
		us = &upSession{seqTracker: seqTracker{maxSeq: -1}, secPrevMax: -1}
		s.upSessions[key] = us
	}
	if seq == 0 && us.total > 0 && now.Sub(us.lastActive) > time.Second {
		us.seqTracker, us.total, us.jitter = seqTracker{maxSeq: -1}, 0, jitterCollector{}
		us.startAt, us.secIdx, us.secGot, us.secPrevMax, us.secBuckets = time.Time{}, 0, 0, -1, nil
	}
	if us.startAt.IsZero() {
		us.startAt = now
	}
	// 静默秒（整秒没有任何包）不单独成桶，其应收数并入下一个有包的秒；因此长时间断流会让个别秒的丢包率偏高、秒数偏少
	if idx := int(now.Sub(us.startAt) / time.Second); idx > us.secIdx {
		us.secBuckets = append(us.secBuckets, secBucket{got: us.secGot, expected: max(us.maxSeq-us.secPrevMax, 0)})
		us.secPrevMax, us.secGot, us.secIdx = us.maxSeq, 0, idx
	}
	us.lastActive = now
	reordered := us.observe(seq)
	us.secGot++
	if !reordered && pktLen >= pktMinTSLen {
		us.jitter.add(sendUs, now)
	}
}

func (s *probeServer) finishUpSession(key blastKey, stage byte, cliTotal uint32) []byte {
	now := time.Now()
	s.mu.Lock()
	us, total := s.upSessions[key], cliTotal
	var got, reorder, far, maxDist uint32
	var jSamples []float64
	var buckets []secBucket
	if us != nil {
		us.lastActive = now
		total = max(total, uint32(us.maxSeq+1))
		us.total = total
		got, reorder, far, maxDist = us.got, us.reorder, us.far, us.maxDist
		jSamples = slices.Clone(us.jitter.samples)
		buckets = append(slices.Clone(us.secBuckets), secBucket{got: us.secGot, expected: max(us.maxSeq-us.secPrevMax, 0)})
	}
	s.mu.Unlock()
	jq, jOK := calcQuantiles(jSamples)
	lq, lOK := calcSecLoss(buckets)
	resp := make([]byte, kUpStatExtLen)
	resp[0], resp[1] = kUpStat, stage
	binary.BigEndian.PutUint32(resp[2:6], got)
	binary.BigEndian.PutUint32(resp[6:10], reorder)
	binary.BigEndian.PutUint32(resp[10:14], far)
	binary.BigEndian.PutUint32(resp[14:18], maxDist)
	binary.BigEndian.PutUint32(resp[18:22], total)
	putExtU32 := func(off int, ok bool, v float64) {
		val := uint32(noStatU32)
		if ok {
			val = uint32(min(max(math.Round(v), 0), float64(noStatU32-1)))
		}
		binary.BigEndian.PutUint32(resp[off:off+4], val)
	}
	putExtU32(22, jOK, jq.p50*1000)
	putExtU32(26, jOK, jq.p95*1000)
	putExtU32(30, jOK, jq.p99*1000)
	putExtU32(34, lOK, min(lq.p50*10, 1000))
	putExtU32(38, lOK, min(lq.p95*10, 1000))
	putExtU32(42, lOK, min(lq.p99*10, 1000))
	putExtU32(46, lOK, min(lq.max*10, 1000))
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
	fmt.Fprintf(out, "%-7s %-5s %-12s %-14s %-8s %-8s %-11s %-19s %-9s %-18s %-21s %-26s %s\n",
		"端口", "协议", "速率", "收到/应收", "丢包率", "乱序包", "距离≥3乱序", "聚合/每流", "上行丢包",
		"抖动p50/p95/p99(ms)", "秒丢包p50/p95/p99(%)", "上行抖动/秒丢包(多流取最差)", "备注")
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
	fmt.Fprintf(out, "%-7d %-5s %-12s %-14s %-8s %-8s %-11s %-19s %-9s %-18s %-21s %-26s 并发%d/%d 连接%dms\n",
		port, "TCP", "尽力而为", fmt.Sprintf("%dKB", totalBytes/1024), "-", "-", "-",
		fmt.Sprintf("%.0f/%.0fKB/s", aggKBs, aggKBs/float64(okCnt)), "-", "-", "-", "-", okCnt, par, (connSum / time.Duration(okCnt)).Milliseconds())
}

type udpStreamStats struct {
	seqTracker
	jitter             jitterCollector
	total              uint32
	bytes              int64
	startedAt, endedAt time.Time
	err                error
}

type udpLive struct{ pkts, bytes, maxSeq atomic.Int64 }

type udpStageResult struct {
	streams                                        []udpStreamStats
	upGot, upTotal                                 uint32
	upLossPct                                      float64
	upTimeouts, curveLines                         int
	downJitter, downSecLoss, upJitter, upSecLoss   quantiles
	downJitterOK, downSecLossOK, upJitterOK, upLOK bool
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
	var downBuckets []secBucket
	go func() {
		defer close(doneCurve)
		tk := time.NewTicker(time.Second)
		defer tk.Stop()
		prevP, prevB, prevM := make([]int64, par), make([]int64, par), make([]int64, par)
		for i := range prevM {
			prevM[i] = -1
		}
		step := func() (dP, dB, dE int64) {
			for i, ls := range live {
				pk, bs, ms := ls.pkts.Load(), ls.bytes.Load(), ls.maxSeq.Load()
				dP, dB = dP+(pk-prevP[i]), dB+(bs-prevB[i])
				if ms > prevM[i] {
					dE += ms - prevM[i]
				}
				prevP[i], prevB[i], prevM[i] = pk, bs, ms
			}
			downBuckets = append(downBuckets, secBucket{got: dP, expected: dE})
			return dP, dB, dE
		}
		for sec, last := 1, time.Now(); sec <= secs; sec++ {
			select {
			case <-stopCurve:
				if len(downBuckets) == 0 {
					step()
				}
				return
			case now := <-tk.C:
				dt := max(now.Sub(last).Seconds(), 0.001)
				last = now
				dP, dB, dE := step()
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
	var allJitter []float64
	active := 0
	for _, st := range stats {
		aggGot, aggTotal, aggRe, aggFar = aggGot+st.got, aggTotal+st.total, aggRe+st.reorder, aggFar+st.far
		aggBytes += st.bytes
		maxDist = max(maxDist, st.maxDist)
		allJitter = append(allJitter, st.jitter.samples...)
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
	downJ, downJOK := calcQuantiles(allJitter)
	downL, downLOK := calcSecLoss(downBuckets)
	upCol, upExtCol := "-", "-"
	var upGot, upTotal uint32
	var upLoss float64
	var upTimeouts int
	var upJ, upL quantiles
	var upJOK, upLOK bool
	if up {
		upGot, upTotal, upLoss, upTimeouts, upJ, upJOK, upL, upLOK = runUDPUplinkStage(addr, stage, kbps, secs, par)
		upCol = formatUplinkCol(upTotal, upLoss, upTimeouts, par)
		if upJOK || upLOK {
			upExtCol = fmtJitter(upJ, upJOK) + "|" + fmtSecLoss(upL, upLOK)
		}
	}
	note := fmt.Sprintf("最大乱序距离%d", maxDist)
	if aggGot == 0 {
		note = "一个包都没收到（端口不通或被丢弃） " + note
	}
	fmt.Fprintf(out, "%-7d %-5s %-12s %-14s %-8s %-8d %-11d %-19s %-9s %-18s %-21s %-26s %s\n",
		port, "UDP", fmt.Sprintf("%dkbit/s", kbps), fmt.Sprintf("%d/%d", aggGot, aggTotal),
		fmt.Sprintf("%.1f%%", downLoss), aggRe, aggFar, fmt.Sprintf("%.0f/%.0fkbit/s", aggKbps, aggKbps/float64(active)),
		upCol, fmtJitter(downJ, downJOK), fmtSecLoss(downL, downLOK), upExtCol, note)
	time.Sleep(200 * time.Millisecond)
	return udpStageResult{
		streams: stats, upGot: upGot, upTotal: upTotal, upLossPct: upLoss, upTimeouts: upTimeouts, curveLines: curveLines,
		downJitter: downJ, downJitterOK: downJOK, downSecLoss: downL, downSecLossOK: downLOK,
		upJitter: upJ, upJitterOK: upJOK, upSecLoss: upL, upLOK: upLOK,
	}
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
		if !st.observe(int64(binary.BigEndian.Uint32(buf[2:6]))) && n >= pktMinTSLen {
			st.jitter.add(binary.BigEndian.Uint64(buf[10:18]), now)
		}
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

func runUDPUplinkStage(addr string, stage byte, kbps uint32, secs, par int) (aggGot, aggTotal uint32, lossPct float64, timeouts int, upJ quantiles, upJOK bool, upL quantiles, upLOK bool) {
	type upRes struct {
		got, total uint32
		ok         bool
		j, l       quantiles
		jOK, lOK   bool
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
				if n, rerr := c.Read(resp); rerr == nil && n >= kUpStatLegacyLen && resp[0] == kUpStat && resp[1] == stage {
					r := upRes{got: binary.BigEndian.Uint32(resp[2:6]), total: binary.BigEndian.Uint32(resp[18:22]), ok: true}
					if n >= kUpStatExtLen {
						u := func(off int) uint32 { return binary.BigEndian.Uint32(resp[off : off+4]) }
						if j50, j95, j99 := u(22), u(26), u(30); j50 != noStatU32 && j95 != noStatU32 && j99 != noStatU32 {
							r.j, r.jOK = quantiles{p50: float64(j50) / 1000, p95: float64(j95) / 1000, p99: float64(j99) / 1000}, true
						}
						if l50, l95, l99, lmx := u(34), u(38), u(42), u(46); l50 != noStatU32 && l95 != noStatU32 && l99 != noStatU32 && lmx != noStatU32 {
							r.l, r.lOK = quantiles{p50: float64(l50) / 10, p95: float64(l95) / 10, p99: float64(l99) / 10, max: float64(lmx) / 10}, true
						}
					}
					ch <- r
					return
				}
			}
			// 未收到服务端统计回包：记为超时（total=0），不计入丢包率
			ch <- upRes{}
		}()
	}
	mergeMax := func(dst *quantiles, dstOK *bool, src quantiles, srcOK bool) {
		if !srcOK {
			return
		}
		if !*dstOK {
			*dst, *dstOK = src, true
			return
		}
		*dst = quantiles{p50: max(dst.p50, src.p50), p95: max(dst.p95, src.p95), p99: max(dst.p99, src.p99), max: max(dst.max, src.max)}
	}
	for i := 0; i < par; i++ {
		r := <-ch
		if !r.ok {
			timeouts++
			continue
		}
		aggGot += r.got
		aggTotal += r.total
		mergeMax(&upJ, &upJOK, r.j, r.jOK)
		mergeMax(&upL, &upLOK, r.l, r.lOK)
	}
	if aggTotal > 0 {
		lossPct = 100 * float64(int64(aggTotal)-int64(aggGot)) / float64(aggTotal)
	}
	return aggGot, aggTotal, lossPct, timeouts, upJ, upJOK, upL, upLOK
}
