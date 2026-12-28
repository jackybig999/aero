//go:build linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// 长跑（阶段 1 第 7 步）：复用 chain_linux_test.go 的两套拓扑并行跑，看内存与断连。
// 只有设置了 AERO_SOAK_DURATION 才运行；用 tools/soak.sh 启动（脱离终端、日志与采样写盘）。
//
// 每个周期（默认 10 分钟）内的相位：0~10% 大流量；10~20% 短连接/UDP 流冲击；20~80% 只有轻量探测（故障注入在这里）；
// 80~100% 完全空闲（最后 10% 的内存采样记为“空闲点”）。0~80% 期间每 2 秒一轮探测并保持长连接。
// 故障注入（编排进程做）：断网 20 秒（约每小时）、断网 90 秒（约每 6 小时）、节点强杀重启（只在前 1/6，之后留出长时间观察内存）。
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	soakDurationEnv = "AERO_SOAK_DURATION"
	soakCycleEnv    = "AERO_SOAK_CYCLE"
	soakDirEnv      = "AERO_SOAK_DIR"
	soakStartEnv    = "AERO_SOAK_START" // 周期起点（unix 毫秒），编排进程与客户端角色共用

	soakNetem    = "delay 40ms loss 0.5% rate 100mbit limit 2000" // 客户端链路，两个方向各一份（RTT 80ms）
	soakHopNetem = "delay 10ms"                                   // hop 拓扑入口到出口

	soakSampleEvery = 30 * time.Second
	soakRecoverMax  = 20 * time.Second // 故障结束后探测必须恢复的上限
	soakIdleFirst   = 3 * time.Second  // 空闲后第一个请求的上限
)

type soakPlan struct {
	start      time.Time
	cycle, dur time.Duration
	n          int // 周期数
}

func newSoakPlan(t *testing.T) soakPlan {
	t.Helper()
	dur, err := time.ParseDuration(os.Getenv(soakDurationEnv))
	if err != nil {
		t.Fatalf("%s: %v", soakDurationEnv, err)
	}
	cycle := 10 * time.Minute
	if v := os.Getenv(soakCycleEnv); v != "" {
		if cycle, err = time.ParseDuration(v); err != nil {
			t.Fatalf("%s: %v", soakCycleEnv, err)
		}
	}
	if cycle < 4*time.Minute || dur < 4*cycle {
		t.Fatalf("need cycle >= 4m and duration >= 4 cycles, got cycle=%v duration=%v", cycle, dur)
	}
	p := soakPlan{cycle: cycle, dur: dur, n: int(dur / cycle)}
	if v, err := strconv.ParseInt(os.Getenv(soakStartEnv), 10, 64); err == nil {
		p.start = time.UnixMilli(v)
	}
	return p
}

// at 返回当前是第几个周期、在周期内的位置 [0,1)。
func (p soakPlan) at(now time.Time) (int, float64) {
	d := now.Sub(p.start)
	if d < 0 {
		return 0, 0
	}
	return int(d / p.cycle), float64(d%p.cycle) / float64(p.cycle)
}

func (p soakPlan) over(now time.Time) bool { return now.Sub(p.start) >= time.Duration(p.n)*p.cycle }

// blackout 返回第 i 个周期要注入的断网时长（0 = 不注入）。
func (p soakPlan) blackout(i int) time.Duration {
	short, long := max(1, p.n/24), max(2, p.n/4)
	switch {
	case i%long == long-1:
		return 90 * time.Second
	case i%short == short/2:
		return 20 * time.Second
	}
	return 0
}

// restart 返回第 i 个周期要强杀重启的节点（"" = 不重启）。
func (p soakPlan) restart(mode string, i int) string {
	r1 := max(1, p.n/12)
	r2 := max(r1+1, p.n/6)
	switch {
	case i == r1 && mode == chainHop:
		return "exit"
	case i == r1 || i == r2:
		return "edge"
	}
	return ""
}

// TestSoak 是入口：两套拓扑各开一套命名空间并行跑。
func TestSoak(t *testing.T) {
	switch os.Getenv(roleEnv) {
	case "":
	case "soakroot":
		runSoakRoot(t)
		return
	default:
		t.Skip("helper role")
	}
	if os.Getenv(soakDurationEnv) == "" {
		t.Skip("set " + soakDurationEnv + " (use tools/soak.sh)")
	}
	plan := newSoakPlan(t)
	out := os.Getenv(soakDirEnv)
	if out == "" || os.Getenv("AERO_E2E_BIN") == "" {
		t.Fatalf("need %s and AERO_E2E_BIN", soakDirEnv)
	}
	var wg sync.WaitGroup
	for _, mode := range []string{chainGateway, chainHop} {
		dir := filepath.Join(out, mode)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		logf, err := os.Create(filepath.Join(dir, "orchestrator.log"))
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("unshare", "-rnmpf", "--mount-proc", "--kill-child", os.Args[0], "-test.run=^TestSoak$", "-test.v", "-test.count=1", "-test.timeout=0")
		cmd.Env = append(os.Environ(), roleEnv+"=soakroot", dirEnv+"="+dir, chainModeEnv+"="+mode)
		cmd.Stdout, cmd.Stderr = logf, logf
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer logf.Close()
			if err := cmd.Wait(); err != nil {
				t.Errorf("%s: %v (see %s)", mode, err, filepath.Join(dir, "orchestrator.log"))
			}
		}()
	}
	t.Logf("soak running: %v, %d cycles of %v, output in %s", plan.dur, plan.n, plan.cycle, out)
	wg.Wait()
}

// ---------------- 编排（A 命名空间） ----------------

func appendLine(path, line string) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err == nil {
		_, err = f.WriteString(line + "\n")
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "soak: append %s: %v\n", path, err) // 丢记录由报告里的计数核对发现
	}
}

func runSoakRoot(t *testing.T) {
	dir, mode := os.Getenv(dirEnv), os.Getenv(chainModeEnv)
	plan := newSoakPlan(t)
	os.Setenv("AERO_E2E_NETEM", soakNetem)
	nodeExtraEnv = soakProcEnv
	finished := false
	t.Cleanup(func() { // 任何 t.Fatal 路径：不能让汇总停在“PASS so far”
		if !finished {
			appendLine(filepath.Join(dir, "events.tsv"), fmt.Sprintf("%d\t%d\tfatal orchestrator aborted (see orchestrator.log)", time.Now().UnixMilli(), time.Now().UnixMilli()))
			soakReport(dir, mode, plan, false)
		}
	})
	s := newChainStack(t, dir, mode, os.Getenv("AERO_E2E_BIN"))
	if mode == chainHop {
		must(t, "tc", append([]string{"qdisc", "add", "dev", "veth-ab", "root", "netem"}, strings.Fields(soakHopNetem)...)...)
		must(t, "nsenter", append([]string{"-t", strconv.Itoa(s.inet.Process.Pid), "-n", "tc", "qdisc", "add", "dev", "veth-ba", "root", "netem"}, strings.Fields(soakHopNetem)...)...)
	}
	// 留给客户端启动与连接。经 UnixMilli 去掉单调时钟：两个进程都按墙上时间算相位，宿主休眠后仍一致。
	plan.start = time.UnixMilli(time.Now().Add(20 * time.Second).UnixMilli())
	os.Setenv(soakStartEnv, strconv.FormatInt(plan.start.UnixMilli(), 10))
	s.startClient(t, "soakclient", nil)
	applyNetem(t, "veth-ac")

	done := make(chan error, 1)
	go func() { done <- s.client.Wait() }()

	events := filepath.Join(dir, "events.tsv")
	event := func(start, end time.Time, kind string) {
		appendLine(events, fmt.Sprintf("%d\t%d\t%s", start.UnixMilli(), end.UnixMilli(), kind))
		t.Logf("%s event %s %v", end.Format("15:04:05"), kind, end.Sub(start).Round(time.Millisecond))
	}
	link := func(args ...string) {
		must(t, "tc", append([]string{"qdisc", "change", "dev", "veth-ac", "root", "netem"}, args...)...)
		must(t, "nsenter", append([]string{"-t", strconv.Itoa(s.client.Process.Pid), "-n", "tc", "qdisc", "change", "dev", "veth-ca", "root", "netem"}, args...)...)
	}
	want := []string{"edge", "client"}
	if mode == chainHop {
		want = append(want, "exit")
	}

	var (
		didBlackout, didRestart = -1, -1
		lastSample, lastReport  time.Time
		lastTick                = time.Now()
		exited                  bool
	)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for !plan.over(time.Now()) && !exited {
		select {
		case err := <-done:
			exited = true
			event(time.Now(), time.Now(), "fatal client role exited early: "+fmt.Sprint(err))
			continue
		case <-tick.C:
		}
		now := time.Now()
		if gap := now.Round(0).Sub(lastTick.Round(0)); gap > time.Minute { // 按墙上时间：宿主休眠或虚拟机暂停
			event(lastTick, now, "pause")
		}
		lastTick = now
		i, f := plan.at(now)
		if d := plan.blackout(i); d > 0 && f >= 0.35 && f < 0.45 && didBlackout != i {
			didBlackout = i
			start := time.Now()
			link("loss", "100%")
			time.Sleep(d)
			link(strings.Fields(soakNetem)...)
			event(start, time.Now(), "blackout")
		}
		if label := plan.restart(mode, i); label != "" && f >= 0.70 && f < 0.75 && didRestart != i {
			didRestart = i
			start := time.Now()
			s.killNode(label)
			s.startNode(t, label)
			event(start, time.Now(), "restart "+label)
		}
		every := soakSampleEvery
		if f >= 0.9 { // 空闲点窗口短（5 分钟周期只有 30 秒），加密采样
			every = 10 * time.Second
		}
		if now.Sub(lastSample) >= every {
			lastSample = now
			for _, miss := range soakSample(dir, i, f, want) {
				event(now, now, "fatal process missing: "+miss)
			}
		}
		if now.Sub(lastReport) >= time.Minute {
			lastReport = now
			soakReport(dir, mode, plan, false)
		}
		lastTick = time.Now()
	}

	// 收尾：客户端停止发流量后静置 3 分钟，采一次样，再用 SIGQUIT 打印协程。
	_ = os.WriteFile(filepath.Join(dir, "stop-traffic"), nil, 0o644)
	if !exited {
		waitFile(t, filepath.Join(dir, "traffic-done"), 10*time.Minute)
		time.Sleep(3 * time.Minute)
		soakSample(dir, plan.n, 1, want)
		for label, pid := range soakProcs() {
			appendLine(filepath.Join(dir, label+".log"), soakDumpMark)
			_ = syscall.Kill(pid, syscall.SIGQUIT)
		}
		select {
		case err := <-done:
			if err != nil {
				event(time.Now(), time.Now(), "fatal client role: "+err.Error())
			}
		case <-time.After(time.Minute):
			event(time.Now(), time.Now(), "fatal client role did not exit")
		}
		for label := range s.nodes {
			s.killNode(label)
		}
	}
	finished = true
	if problems := soakReport(dir, mode, plan, true); len(problems) > 0 {
		t.Fatalf("soak FAIL:\n%s", strings.Join(problems, "\n"))
	}
}

// soakProcEnv：gctrace 用来取 GC 后的存活堆；GOTRACEBACK=all 让结束时的 SIGQUIT 打印全部协程。
var soakProcEnv = []string{"GODEBUG=gctrace=1", "GOTRACEBACK=all"}

const soakDumpMark = "==== soak goroutine dump ===="

// soakProcs 返回本 PID 命名空间里的被测进程（标签 → pid）。
func soakProcs() map[string]int {
	out := map[string]int{}
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		args := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
		switch filepath.Base(args[0]) {
		case "client":
			out["client"] = pid
		case "edge":
			if len(args) == 3 && args[1] == "-config" {
				out[strings.TrimSuffix(filepath.Base(args[2]), ".json")] = pid
			}
		}
	}
	return out
}

// soakSample 给每个被测进程记一行采样，返回应在而不在的进程。
func soakSample(dir string, cycle int, frac float64, want []string) (missing []string) {
	procs := soakProcs()
	idle := 0
	if frac >= 0.9 {
		idle = 1
	}
	for _, label := range want {
		pid, ok := procs[label]
		if !ok {
			missing = append(missing, label)
			continue
		}
		var rss, threads int
		st, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		for _, l := range strings.Split(string(st), "\n") {
			if f := strings.Fields(l); len(f) >= 2 {
				switch f[0] {
				case "VmRSS:":
					rss, _ = strconv.Atoi(f[1])
				case "Threads:":
					threads, _ = strconv.Atoi(f[1])
				}
			}
		}
		fds, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
		heap, _ := os.ReadFile(filepath.Join(dir, "heap-"+label))
		h, _ := strconv.Atoi(string(heap))
		appendLine(filepath.Join(dir, "samples.tsv"), fmt.Sprintf("%d\t%d\t%.2f\t%d\t%s\t%d\t%d\t%d\t%d\t%d",
			time.Now().Unix(), cycle, frac, idle, label, pid, rss, h, len(fds), threads))
	}
	return missing
}

// ---------------- 报告 ----------------

func readTSV(path string) [][]string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var rows [][]string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l != "" {
			rows = append(rows, strings.Split(l, "\t"))
		}
	}
	return rows
}

func median(v []int) int {
	if len(v) == 0 {
		return 0
	}
	c := slices.Clone(v)
	slices.Sort(c)
	return c[len(c)/2]
}

type soakEvent struct {
	start, end int64
	kind       string
}

var tunnelDownRe = regexp.MustCompile(`(?m)^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[ENGINE\] tunnel down.*$`)

// soakWanted 返回每类流量在整场里至少应有的次数（探测与长连接按一半折算，留出故障与超时的余量）。
func soakWanted(mode string, plan soakPlan) map[string]int {
	probe := int(float64(plan.n) * 0.8 * plan.cycle.Seconds() / 2.5 / 2)
	stream := int(float64(plan.n) * 0.8 * plan.cycle.Seconds() / 5 / 2)
	if mode == chainHop {
		return map[string]int{"hop-tcp": probe, "hop-udp": probe, "stream-hop": stream,
			"bulk-hop-down": 2 * plan.n, "bulk-hop-up": plan.n, "churn-tcp": 200 * plan.n, "churn-udp": 50 * plan.n}
	}
	w := map[string]int{"stream-socks-direct": stream, "stream-tun-chain": stream,
		"bulk-socks-down": 3 * plan.n, "bulk-tun-down": 2 * plan.n, "bulk-chain-down": plan.n, "bulk-tun-up": plan.n,
		"churn-tcp": 300 * plan.n, "churn-udp": 200 * plan.n}
	for _, k := range []string{"socks-direct", "socks-chain", "tun-direct", "tun-chain", "tun-udp", "socks-udp"} {
		w[k] = probe
	}
	return w
}

var selfGoroutineRe = regexp.MustCompile(`(?m)^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[SELF\] .*协程=(\d+)`)

// soakReport 汇总到 summary.txt，返回不满足通过标准的项。运行中反复调用（此时“结束值”取目前最后几个周期）；
// final 为真时还要求“该有的数据都有”：没跑够、没采到样、失败记录丢失都算不通过。
func soakReport(dir, mode string, plan soakPlan, final bool) []string {
	var sb strings.Builder
	var problems []string
	bad := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	now := time.Now()
	cur, _ := plan.at(now)
	cur = min(cur, plan.n)
	fmt.Fprintf(&sb, "soak %s  updated %s  cycle %d/%d (%v each)\n", mode, now.Format("01-02 15:04:05"), cur, plan.n, plan.cycle)

	var events []soakEvent
	for _, r := range readTSV(filepath.Join(dir, "events.tsv")) {
		if len(r) != 3 {
			continue
		}
		a, _ := strconv.ParseInt(r[0], 10, 64)
		b, _ := strconv.ParseInt(r[1], 10, 64)
		events = append(events, soakEvent{a, b, r[2]})
		if strings.HasPrefix(r[2], "fatal") {
			bad("%s", r[2])
		}
	}
	kinds := map[string]int{}
	for _, e := range events {
		kinds[e.kind]++
	}
	fmt.Fprintf(&sb, "injected events: %v\n", kinds)
	planned := func(from, to int64) bool {
		return slices.ContainsFunc(events, func(e soakEvent) bool {
			return !strings.HasPrefix(e.kind, "fatal") && to >= e.start-1000 && from <= e.end+soakRecoverMax.Milliseconds()
		})
	}

	// 失败与恢复
	unplanned := map[string]int{}
	var samples []string
	var worstRecover int64
	failLines, udpRun := map[string]int{}, map[string]int{}
	for _, r := range readTSV(filepath.Join(dir, "fail.tsv")) {
		if len(r) != 5 {
			continue
		}
		from, _ := strconv.ParseInt(r[0], 10, 64)
		to, _ := strconv.ParseInt(r[1], 10, 64)
		name, kind, msg := r[2], r[3], r[4]
		if kind == "recover" {
			udpRun[name] = 0
			// 恢复时间按“故障结束 → 该探测第一次成功”算。两次故障相隔不到宽限期时，失败归给最近结束的那次，
			// 否则后一次故障造成的失败会算到前一次头上。
			took, after := int64(-1), ""
			for _, e := range events {
				if !strings.HasPrefix(e.kind, "fatal") && e.kind != "pause" && from >= e.start-12000 && from <= e.end+soakRecoverMax.Milliseconds() && to >= e.end {
					if took < 0 || to-e.end < took {
						took, after = to-e.end, e.kind
					}
				}
			}
			worstRecover = max(worstRecover, took)
			if d := time.Duration(took) * time.Millisecond; d > soakRecoverMax {
				bad("%s recovered %v after %s ended", name, d.Round(time.Second), after)
			}
			continue
		}
		failLines[name]++
		if !planned(from, to) {
			// UDP 探测允许偶发丢失，但同一探测连续两次在故障窗口外失败就是中断
			if strings.Contains(name, "udp") && !strings.HasPrefix(name, "churn") {
				if udpRun[name]++; udpRun[name] == 2 {
					bad("%s: consecutive failures outside injected faults at %s", name, time.UnixMilli(from).Format("01-02 15:04:05"))
				}
			}
			unplanned[name]++
			if len(samples) < 20 {
				samples = append(samples, fmt.Sprintf("  %s %s %s", time.UnixMilli(from).Format("01-02 15:04:05"), name, msg))
			}
		}
	}
	ops := map[string][2]int{}
	for _, r := range readTSV(filepath.Join(dir, "stats.tsv")) {
		if len(r) == 3 {
			a, _ := strconv.Atoi(r[1])
			b, _ := strconv.Atoi(r[2])
			ops[r[0]] = [2]int{a, b}
		}
	}
	names := make([]string, 0, len(ops))
	for k := range ops {
		names = append(names, k)
	}
	slices.Sort(names)
	fmt.Fprintf(&sb, "\n%-20s %9s %9s %10s\n", "traffic", "ok", "fail", "unplanned")
	udpOps, udpBad := 0, 0
	for _, k := range names {
		o := ops[k]
		fmt.Fprintf(&sb, "%-20s %9d %9d %10d\n", k, o[0], o[1], unplanned[k])
		if strings.Contains(k, "udp") {
			udpOps, udpBad = udpOps+o[0]+o[1], udpBad+unplanned[k]
		} else if unplanned[k] > 0 {
			bad("%s: %d failures outside injected faults", k, unplanned[k])
		}
	}
	if udpBad > udpOps/1000 {
		bad("udp: %d of %d failed outside injected faults (> 0.1%%)", udpBad, udpOps)
	}
	if final {
		if time.Since(plan.start) < time.Duration(plan.n)*plan.cycle {
			bad("stopped early: cycle %d of %d", cur, plan.n)
		}
		for name, want := range soakWanted(mode, plan) {
			if got := ops[name][0] + ops[name][1]; got < want {
				bad("%s ran %d times, expected at least %d", name, got, want)
			}
		}
		for name, o := range ops {
			if failLines[name] < o[1] {
				bad("%s: %d failures counted but only %d recorded", name, o[1], failLines[name])
			}
		}
	}
	fmt.Fprintf(&sb, "worst recovery after a fault: %v (limit %v)\n", time.Duration(worstRecover)*time.Millisecond, soakRecoverMax)
	if len(samples) > 0 {
		fmt.Fprintf(&sb, "first unplanned failures:\n%s\n", strings.Join(samples, "\n"))
	}
	var idleMax int64
	idleN := 0
	for _, r := range readTSV(filepath.Join(dir, "idle.tsv")) {
		if len(r) != 4 {
			continue
		}
		ms, _ := strconv.ParseInt(r[2], 10, 64)
		idleN++
		idleMax = max(idleMax, ms)
		if r[3] != "ok" || time.Duration(ms)*time.Millisecond > soakIdleFirst {
			bad("first request after idle: cycle %s %s took %dms (%s)", r[0], r[1], ms, r[3])
		}
	}
	if final && idleN < plan.n-2 {
		bad("only %d idle checks for %d cycles", idleN, plan.n)
	}
	fmt.Fprintf(&sb, "first request after idle: %d checks, slowest %dms (limit %v)\n", idleN, idleMax, soakIdleFirst)

	// 断连：客户端日志里的 tunnel down
	cl, _ := os.ReadFile(filepath.Join(dir, "client.log"))
	downs, badDowns := 0, []string{}
	for _, m := range tunnelDownRe.FindAllSubmatch(cl, -1) {
		downs++
		at, err := time.ParseInLocation("2006/01/02 15:04:05", string(m[1]), time.Local)
		if err == nil && !planned(at.UnixMilli(), at.UnixMilli()+999) {
			badDowns = append(badDowns, "  "+string(m[0]))
		}
	}
	if mode == chainHop {
		fmt.Fprintf(&sb, "client tunnel down: n/a (socks mode logs no such line; see probes, streams, idle checks)\n")
	} else {
		fmt.Fprintf(&sb, "client tunnel down: %d total, %d outside injected faults\n", downs, len(badDowns))
	}
	if len(badDowns) > 0 {
		fmt.Fprintf(&sb, "%s\n", strings.Join(badDowns[:min(len(badDowns), 10)], "\n"))
		bad("client disconnected %d times outside injected faults", len(badDowns))
	}

	// 内存 / fd / 线程：取空闲点中位数
	type point struct {
		cycle, idle, rss, heap, fds, threads int
	}
	byProc := map[string][]point{}
	for _, r := range readTSV(filepath.Join(dir, "samples.tsv")) {
		if len(r) != 10 {
			continue
		}
		n := func(i int) int { v, _ := strconv.Atoi(r[i]); return v }
		byProc[r[4]] = append(byProc[r[4]], point{n(1), n(3), n(6), n(7), n(8), n(9)})
	}
	width := max(1, plan.n/20)
	baseFrom := plan.n / 4
	end := plan.n
	if cur < plan.n {
		end = cur
	}
	labels := []string{"client", "edge"}
	if mode == chainHop {
		labels = append(labels, "exit")
	}
	for _, label := range labels {
		medians := func(from, to int) (rss, heap, fds, threads, count int) {
			var a, b, c, d []int
			for _, p := range byProc[label] {
				if p.idle == 1 && p.cycle >= from && p.cycle < to {
					a, b, c, d = append(a, p.rss), append(b, p.heap), append(c, p.fds), append(d, p.threads)
				}
			}
			return median(a), median(b), median(c), median(d), len(a)
		}
		fmt.Fprintf(&sb, "\n%s (idle-point medians)\n  %-12s %9s %8s %5s %8s\n", label, "cycles", "rss MB", "heap MB", "fd", "threads")
		step := max(1, plan.n/24) // 24 小时时即每小时一行
		for from := 0; from < cur; from += step {
			if rss, heap, fds, th, c := medians(from, from+step); c > 0 {
				fmt.Fprintf(&sb, "  %-12s %9.1f %8d %5d %8d\n", fmt.Sprintf("%d-%d", from, from+step-1), float64(rss)/1024, heap, fds, th)
			}
		}
		for _, p := range byProc[label] {
			if p.cycle == plan.n {
				fmt.Fprintf(&sb, "  after 3m idle: rss %.1fMB heap %dMB fd %d thr %d\n", float64(p.rss)/1024, p.heap, p.fds, p.threads)
			}
		}
		r0, h0, f0, t0, c0 := medians(baseFrom, baseFrom+width)
		r1, h1, f1, t1, c1 := medians(end-width, end)
		if c0 == 0 || c1 == 0 || end-width < baseFrom+width {
			if final {
				bad("%s: no idle samples for the baseline or end window", label)
			}
			fmt.Fprintf(&sb, "  (not enough data yet for the baseline comparison)\n")
			continue
		}
		fmt.Fprintf(&sb, "  baseline(cycle %d-%d) rss %.1fMB heap %dMB fd %d thr %d  ->  end(cycle %d-%d) rss %.1fMB heap %dMB fd %d thr %d\n",
			baseFrom, baseFrom+width-1, float64(r0)/1024, h0, f0, t0, end-width, end-1, float64(r1)/1024, h1, f1, t1)
		if final && (h0 == 0 || h1 == 0) {
			bad("%s: no heap data", label)
		}
		if h1 > h0*12/10+8 {
			bad("%s heap grew %dMB -> %dMB", label, h0, h1)
		}
		if r1 > r0*12/10+30*1024 {
			bad("%s rss grew %.1fMB -> %.1fMB", label, float64(r0)/1024, float64(r1)/1024)
		}
		if f1 > f0+20 {
			bad("%s fds grew %d -> %d", label, f0, f1)
		}
		if t1 > t0+10 {
			bad("%s threads grew %d -> %d", label, t0, t1)
		}
	}

	// 客户端协程趋势：取客户端 [SELF] 行（只在有负载时打印）的中位数
	gor := func(from, to int) int {
		var v []int
		for _, m := range selfGoroutineRe.FindAllSubmatch(cl, -1) {
			at, err := time.ParseInLocation("2006/01/02 15:04:05", string(m[1]), time.Local)
			if c, _ := plan.at(at); err == nil && c >= from && c < to {
				n, _ := strconv.Atoi(string(m[2]))
				v = append(v, n)
			}
		}
		return median(v)
	}
	g0, g1 := gor(baseFrom, baseFrom+width), gor(end-width, end)
	fmt.Fprintf(&sb, "\nclient goroutines under load: baseline %d -> end %d\n", g0, g1)
	if end-width >= baseFrom+width && g0 > 0 && g1 > g0+40 {
		bad("client goroutines grew %d -> %d", g0, g1)
	}

	// 崩溃、协程数、日志体积
	fmt.Fprintln(&sb)
	for _, label := range labels {
		b, err := os.ReadFile(filepath.Join(dir, label+".log"))
		if err != nil {
			bad("%s.log: %v", label, err)
			continue
		}
		before, dump, dumped := bytes.Cut(b, []byte(soakDumpMark))
		fmt.Fprintf(&sb, "%s.log %.1fMB", label, float64(len(b))/(1<<20))
		if len(b) > 200<<20 {
			bad("%s.log is larger than 200MB", label)
		}
		if m := crashRe.Find(before); m != nil {
			bad("%s.log contains %q", label, m)
		}
		if final && !dumped {
			bad("%s: no goroutine dump", label)
		}
		if dumped {
			n := bytes.Count(dump, []byte("\ngoroutine "))
			fmt.Fprintf(&sb, ", goroutines after 3m idle: %d", n)
			if n == 0 || n > 300 {
				bad("%s: %d goroutines after idle (limit 300; 0 = no dump)", label, n)
			}
		}
		fmt.Fprintln(&sb)
	}
	verdict := "PASS so far"
	if final {
		verdict = "PASS"
	}
	if len(problems) > 0 {
		verdict = "FAIL:\n  " + strings.Join(problems[:min(len(problems), 30)], "\n  ")
	}
	fmt.Fprintf(&sb, "\nverdict: %s\n", verdict)
	_ = os.WriteFile(filepath.Join(dir, "summary.txt"), []byte(sb.String()), 0o644)
	return problems
}

// ---------------- 客户端角色：造流量 ----------------

type soakRec struct {
	dir     string
	mu      sync.Mutex
	ops     map[string][2]int
	failing map[string]int64 // 正处于失败状态的探测 → 第一次失败的开始时间
}

func (r *soakRec) done(name string, start time.Time, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	o := r.ops[name]
	now := time.Now().UnixMilli()
	if err == nil {
		o[0]++
		if from, ok := r.failing[name]; ok {
			delete(r.failing, name)
			appendLine(filepath.Join(r.dir, "fail.tsv"), fmt.Sprintf("%d\t%d\t%s\trecover\t", from, now, name))
		}
	} else {
		o[1]++
		if _, ok := r.failing[name]; !ok {
			r.failing[name] = start.UnixMilli()
		}
		msg := strings.NewReplacer("\t", " ", "\n", " ").Replace(err.Error())
		appendLine(filepath.Join(r.dir, "fail.tsv"), fmt.Sprintf("%d\t%d\t%s\tfail\t%s", start.UnixMilli(), now, name, msg))
	}
	r.ops[name] = o
}

func (r *soakRec) flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	var sb strings.Builder
	for k, v := range r.ops {
		fmt.Fprintf(&sb, "%s\t%d\t%d\n", k, v[0], v[1])
	}
	tmp := filepath.Join(r.dir, "stats.tmp")
	if os.WriteFile(tmp, []byte(sb.String()), 0o644) == nil {
		_ = os.Rename(tmp, filepath.Join(r.dir, "stats.tsv"))
	}
}

// parallel 以不超过 limit 的并发跑 n 次 f，逐次记账。
func (r *soakRec) parallel(name string, n, limit int, f func(i int) error) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, limit)
	for i := range n {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			start := time.Now()
			r.done(name, start, f(i))
		}()
	}
	wg.Wait()
}

// tunUDPEcho 经 TUN 发一个新 UDP 流；丢包时最多重发 3 次。
func tunUDPEcho(target, payload string) error {
	u, err := net.Dial("udp", target)
	if err != nil {
		return err
	}
	defer u.Close()
	buf := make([]byte, 2048)
	for range 3 {
		if _, err = u.Write([]byte(payload)); err != nil {
			return err
		}
		_ = u.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, rerr := u.Read(buf)
		if rerr == nil {
			if !strings.HasPrefix(string(buf[:n]), "echo:"+payload) {
				return fmt.Errorf("unexpected reply %q", buf[:n])
			}
			return nil
		}
		err = rerr
	}
	return err
}

func socksUDPCheck(target, payload string) error {
	sent, want := payload, "echo:"+payload
	if p, _, ok := strings.Cut(payload, " from "); ok { // “载荷 from 地址:”：同时要求源站看到的来源
		sent, want = p, "echo:"+payload
	}
	got, err := socksUDPEcho(target, sent)
	if err == nil && !strings.HasPrefix(got, want) {
		err = fmt.Errorf("unexpected reply %q", got)
	}
	return err
}

// stream 读一条长连接直到 ctx 结束；读到的行超过 30 秒没来或连接断开记一次失败。
func (r *soakRec) stream(ctx context.Context, name string, hc *http.Client, host string) {
	for ctx.Err() == nil {
		last := time.Now()
		err := func() error {
			c, cancel := context.WithCancel(ctx)
			defer cancel()
			watchdog := time.AfterFunc(30*time.Second, cancel)
			defer watchdog.Stop()
			req, err := http.NewRequestWithContext(c, http.MethodGet, "http://"+host+"/tick", nil)
			if err != nil {
				return err
			}
			resp, err := hc.Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				watchdog.Reset(30 * time.Second)
				last = time.Now()
				r.done(name, last, nil)
			}
			return fmt.Errorf("stream ended: %v", sc.Err())
		}()
		if ctx.Err() != nil {
			return
		}
		r.done(name, last, err)
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

func roleSoakClient(t *testing.T) {
	dir, mode := os.Getenv(dirEnv), os.Getenv(chainModeEnv)
	plan := newSoakPlan(t)
	waitLink(t, "veth-ca")
	must(t, "ip", "link", "set", "lo", "up")
	must(t, "ip", "addr", "add", clientIP+"/24", "dev", "veth-ca")
	must(t, "ip", "link", "set", "veth-ca", "up")
	applyNetem(t, "veth-ca")

	runMode := "tun"
	if mode == chainHop {
		runMode = "socks"
	}
	cl := startAeroClient(t, dir, runMode, soakProcEnv...)
	if mode == chainGateway { // 45.0.0.3 走链式，其余走节点直接出网
		cl.setChain(t, "socks5", gatewaySocks, gatewayPasswd)
		rules := "ip-cidr " + originIP + "/32 chain\ndefault vps\n"
		if err := os.WriteFile(filepath.Join(dir, "client-data", "routing_rules.txt"), []byte(rules), 0o600); err != nil {
			t.Fatal(err)
		}
		if !waitTrue(t, 15*time.Second, func() bool { return wantFrom(viaSocks(5*time.Second), originIP, gatewayIP) == nil }) {
			t.Fatal("chain rule did not take effect")
		}
	}
	exited := make(chan error, 1)
	go func() { exited <- cl.cmd.Wait() }()

	const probeTimeout = 10 * time.Second
	socks, tun := viaSocks(probeTimeout), viaTUN(probeTimeout)
	type probe struct {
		name string
		run  func() error
	}
	type flow struct {
		name, host string
		hc         *http.Client
	}
	var probes []probe
	var flows []flow
	streamClient := func(hc *http.Client) *http.Client { hc.Timeout = 0; return hc }
	if mode == chainGateway {
		probes = []probe{
			{"socks-direct", func() error { return wantFrom(socks, internetIP, edgeOnB) }},
			{"socks-chain", func() error { return wantFrom(socks, originIP, gatewayIP) }},
			{"tun-direct", func() error { return wantFrom(tun, internetIP, edgeOnB) }},
			{"tun-chain", func() error { return wantFrom(tun, originIP, gatewayIP) }},
			{"tun-udp", func() error { return tunUDPEcho(internetIP+":7", "tun") }},
			{"socks-udp", func() error { return socksUDPCheck(internetIP+":7", "socks") }},
		}
		flows = []flow{
			{"stream-socks-direct", internetIP, streamClient(viaSocks(probeTimeout))},
			{"stream-tun-chain", originIP, streamClient(viaTUN(probeTimeout))},
		}
	} else {
		probes = []probe{
			{"hop-tcp", func() error { return wantFrom(socks, hopOriginIP, hopExitIP) }},
			{"hop-udp", func() error { return socksUDPCheck(hopOriginIP+":7", "hop from "+hopExitIP+":") }},
		}
		flows = []flow{{"stream-hop", hopOriginIP, streamClient(viaSocks(probeTimeout))}}
	}

	rec := &soakRec{dir: dir, ops: map[string][2]int{}, failing: map[string]int64{}}
	stopped := func() bool { _, err := os.Stat(filepath.Join(dir, "stop-traffic")); return err == nil }
	time.Sleep(time.Until(plan.start))

	bulk := func() {
		big, bigTun := viaSocks(2*time.Minute), viaTUN(2*time.Minute)
		var wg sync.WaitGroup
		run := func(name string, n int, f func(int) error) {
			wg.Add(1)
			go func() { defer wg.Done(); rec.parallel(name, n, n, f) }()
		}
		if mode == chainGateway {
			run("bulk-socks-down", 3, func(int) error { return download(big, internetIP, 16) })
			run("bulk-tun-down", 2, func(int) error { return download(bigTun, internetIP, 16) })
			run("bulk-chain-down", 1, func(int) error { return download(big, originIP, 16) })
			run("bulk-tun-up", 1, func(int) error { return upload(bigTun, internetIP, 8) })
		} else {
			run("bulk-hop-down", 2, func(int) error { return download(big, hopOriginIP, 16) })
			run("bulk-hop-up", 1, func(int) error { return upload(big, hopOriginIP, 8) })
		}
		wg.Wait()
	}
	churn := func() {
		if mode == chainGateway {
			rec.parallel("churn-tcp", 300, 30, func(i int) error {
				switch i % 3 {
				case 0:
					return wantFrom(socks, internetIP, edgeOnB)
				case 1:
					return wantFrom(tun, internetIP, edgeOnB)
				}
				return wantFrom(tun, originIP, gatewayIP)
			})
			rec.parallel("churn-udp", 200, 20, func(i int) error {
				if i%2 == 0 {
					return tunUDPEcho(internetIP+":7", "churn")
				}
				return socksUDPCheck(internetIP+":7", "churn")
			})
			return
		}
		rec.parallel("churn-tcp", 200, 20, func(int) error { return wantFrom(socks, hopOriginIP, hopExitIP) })
		rec.parallel("churn-udp", 50, 10, func(int) error { return socksUDPCheck(hopOriginIP+":7", "churn") })
	}

	lastCycle := -1
	var clientGone error
	for !stopped() && clientGone == nil {
		i, f := plan.at(time.Now())
		if f >= 0.8 || i == lastCycle || i >= plan.n {
			select {
			case clientGone = <-exited:
				clientGone = fmt.Errorf("client exited: %v", clientGone)
			case <-time.After(time.Second):
			}
			rec.flush()
			continue
		}
		lastCycle = i
		cycleStart := plan.start.Add(time.Duration(i) * plan.cycle)
		ctx, cancel := context.WithDeadline(context.Background(), cycleStart.Add(plan.cycle*8/10))
		// 空闲后的第一个请求：单独计时
		if i > 0 {
			p := probes[0]
			if mode == chainGateway && i%2 == 0 {
				p = probes[2] // 偶数周期从 TUN 发第一个请求
			}
			start := time.Now()
			err := p.run()
			res := "ok"
			if err != nil {
				res = "err " + strings.ReplaceAll(err.Error(), "\t", " ")
			}
			appendLine(filepath.Join(dir, "idle.tsv"), fmt.Sprintf("%d\t%s\t%d\t%s", i, p.name, time.Since(start).Milliseconds(), res))
			rec.done(p.name, start, err)
		}
		var wg sync.WaitGroup
		for _, p := range probes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for ctx.Err() == nil && !stopped() {
					start := time.Now()
					rec.done(p.name, start, p.run())
					select {
					case <-ctx.Done():
					case <-time.After(2 * time.Second):
					}
				}
			}()
		}
		for _, fl := range flows {
			wg.Add(1)
			go func() { defer wg.Done(); rec.stream(ctx, fl.name, fl.hc, fl.host) }()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil && !stopped() {
				_, f := plan.at(time.Now())
				switch {
				case f < 0.1:
					bulk()
				case f < 0.2:
					churn()
					return
				default:
					return
				}
			}
		}()
		for ctx.Err() == nil && !stopped() {
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
			}
			rec.flush()
		}
		cancel()
		wg.Wait()
		rec.flush()
	}
	rec.flush()
	if clientGone != nil {
		t.Fatal(clientGone)
	}
	_ = os.WriteFile(filepath.Join(dir, "traffic-done"), nil, 0o644)
	select { // 编排进程静置后发 SIGQUIT，客户端打印协程后退出
	case <-exited:
	case <-time.After(10 * time.Minute):
		t.Fatal("client was not asked to dump goroutines")
	}
}
