//go:build linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// 多用户端到端测试：4 个真实客户端（各自独立的网络命名空间、独立用户账号）同时连一个真实 edge，
// 测公平带宽（ADR-0024）与单 token 并发拨号上限的真实行为。默认不跑（要 AERO_E2E_MULTIUSER=1），
// 因为它耗时约 2 分钟、对机器负载敏感；用法见文件末尾的 multiUserUsage。
//
// 拓扑：
//
//	[C1..C4 客户端，各一个命名空间] ── 网桥 br-c(46.0.0.1) [A edge :443] 45.0.0.1 ── 45.0.0.2 [B “互联网”]
//
// 不 import 任何 internal 包（组件隔离门禁）。
package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	mUsersEnv   = "AERO_E2E_MULTIUSER" // 非空才运行
	mClientsN   = 4
	mWarmup     = 4 * time.Second // 重度下载：前 4 秒是拥塞窗口与限速器的爬升，不计入速率
	mBurstConns = 100
)

// mPhase 描述一个阶段：每个客户端在这个阶段的角色（idle / heavy / light / burst）与时长。
type mPhase struct {
	Name  string
	Roles [mClientsN]string
	Secs  int
	Delay string // 非空：阶段内在 edge→“互联网”方向加这么多延迟（模拟 WARP 多绕一跳，让拨号耗时变长）
}

var mPhases = []mPhase{
	{Name: "solo", Roles: [mClientsN]string{"heavy", "idle", "idle", "idle"}, Secs: 16},
	{Name: "light_alone", Roles: [mClientsN]string{"idle", "idle", "idle", "light"}, Secs: 10},
	{Name: "three", Roles: [mClientsN]string{"heavy", "heavy", "heavy", "idle"}, Secs: 20},
	{Name: "three_light", Roles: [mClientsN]string{"heavy", "heavy", "heavy", "light"}, Secs: 20},
	{Name: "burst", Roles: [mClientsN]string{"burst", "idle", "idle", "light"}, Secs: 15, Delay: "150ms"},
}

// mResult 是一个客户端在一个阶段的测量结果（由客户端角色写成 JSON 文件）。
type mResult struct {
	Phase    string         `json:"phase"`
	ID       int            `json:"id"`
	Role     string         `json:"role"`
	Bytes    int64          `json:"bytes"`
	Mbit     float64        `json:"mbit"`
	Reqs     int            `json:"reqs"`
	Fails    int            `json:"fails"`
	P50      float64        `json:"p50_ms"`
	P95      float64        `json:"p95_ms"`
	Max      float64        `json:"max_ms"`
	ErrKinds map[string]int `json:"err_kinds,omitempty"`
}

// TestMultiUserE2E 是入口：编译程序后在新命名空间中重新执行自身（role=mroot）完成编排。
func TestMultiUserE2E(t *testing.T) {
	switch os.Getenv(roleEnv) {
	case "":
	case "mroot":
		runMultiRoot(t)
		return
	default:
		t.Skip("helper role")
	}
	if os.Getenv(mUsersEnv) == "" {
		t.Skip("multi-user end-to-end test is opt-in: set " + mUsersEnv + "=1 (see multiUserUsage)")
	}
	if testing.Short() {
		t.Skip("skipped in -short mode")
	}
	for _, tool := range []string{"unshare", "ip", "mount", "tc"} {
		if _, err := exec.LookPath(tool); err != nil {
			envSkip(t, "%s not available", tool)
		}
	}
	dir := t.TempDir()
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	for _, c := range []string{"edge", "client"} {
		if pre := os.Getenv("AERO_E2E_BIN"); pre != "" {
			b, err := os.ReadFile(filepath.Join(pre, c))
			if err != nil {
				t.Fatal(err)
			}
			_ = os.WriteFile(filepath.Join(dir, c), b, 0o755)
			continue
		}
		build := exec.Command("go", "build", "-o", filepath.Join(dir, c), "./cmd/"+c)
		build.Dir = root
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", c, err, out)
		}
	}
	cmd := exec.Command("unshare", "-rnmpf", "--mount-proc", os.Args[0], "-test.run=^TestMultiUserE2E$", "-test.v", "-test.count=1", "-test.timeout=10m")
	cmd.Env = append(os.Environ(), roleEnv+"=mroot", dirEnv+"="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil && (bytes.Contains(out, []byte("Operation not permitted")) || bytes.Contains(out, []byte("unshare failed"))) {
		envSkip(t, "namespaces not permitted: %s", out)
	}
	t.Logf("\n%s", out)
	if err != nil || !bytes.Contains(out, []byte("--- PASS: TestMultiUserE2E")) {
		t.Fatalf("multi-user run failed: %v", err)
	}
}

// ---------------- 编排（命名空间 A，edge 所在） ----------------

func runMultiRoot(t *testing.T) {
	dir := os.Getenv(dirEnv)
	// 诊断：AERO_E2E_MU_ONLY=light_alone[,burst] 只跑指定阶段；AERO_E2E_MU_SECS=N 覆盖每阶段时长
	if only := os.Getenv("AERO_E2E_MU_ONLY"); only != "" {
		var keep []mPhase
		for _, ph := range mPhases {
			if strings.Contains(","+only+",", ","+ph.Name+",") {
				keep = append(keep, ph)
			}
		}
		mPhases = keep
	}
	if n, _ := strconv.Atoi(os.Getenv("AERO_E2E_MU_SECS")); n > 0 {
		for i := range mPhases {
			mPhases[i].Secs = n
		}
	}
	must(t, "ip", "link", "set", "lo", "up")
	hosts := filepath.Join(dir, "hosts")
	_ = os.WriteFile(hosts, []byte("127.0.0.1 localhost\n::1 localhost\n"+edgeOnC+" "+nodeDomain+"\n"), 0o644)
	must(t, "mount", "--bind", hosts, "/etc/hosts")
	resolv := filepath.Join(dir, "resolv.conf")
	_ = os.WriteFile(resolv, []byte("nameserver "+edgeOnC+"\n"), 0o644)
	must(t, "mount", "--bind", resolv, "/etc/resolv.conf")

	caPEM, certFile, keyFile := makeCerts(t, dir)
	caFile := filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(caFile, caPEM, 0o644)

	// B：“互联网”（复用单客户端测试的角色：/bulk?mb=N 与 / 回显）
	inet := startRole(t, "internet", nil)
	must(t, "ip", "link", "add", "veth-ab", "type", "veth", "peer", "name", "veth-ba", "netns", fmt.Sprint(inet.Process.Pid))
	must(t, "ip", "addr", "add", edgeOnB+"/24", "dev", "veth-ab")
	must(t, "ip", "link", "set", "veth-ab", "up")
	must(t, "ip", "route", "add", "default", "via", internetIP)
	waitFile(t, filepath.Join(dir, "internet-ready"), 20*time.Second)

	// A：edge（只开 SOCKS 路径需要的功能；不开 connect_ip，省掉 TUN 依赖）
	adminKey := fmt.Sprintf("%x", randBytes(32))
	edgeDataDir := filepath.Join(dir, "edge-data")
	initOut, err := exec.Command(filepath.Join(dir, "edge"), "admin", "init", "-data-dir", edgeDataDir).CombinedOutput()
	if err != nil {
		t.Fatalf("edge admin init: %v\n%s", err, initOut)
	}
	var adminUser, adminPass string
	for _, l := range strings.Split(string(initOut), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "ADMIN_USERNAME="); ok {
			adminUser = v
		} else if v, ok := strings.CutPrefix(strings.TrimSpace(l), "ADMIN_PASSWORD="); ok {
			adminPass = v
		}
	}
	bwTotal := 20
	if n := os.Getenv("AERO_E2E_BW_TOTAL_MBPS"); n != "" {
		v, err := strconv.Atoi(n)
		if err != nil || v < 1 {
			t.Fatalf("AERO_E2E_BW_TOTAL_MBPS=%q: want a positive integer", n)
		}
		bwTotal = v
	}
	cfg := map[string]any{
		"domain": nodeDomain, "advertise_host": nodeDomain, "listen": ":443",
		"cert_file": certFile, "key_file": keyFile, "data_dir": edgeDataDir,
		"admin_key": adminKey, "connect_ip": false, "bw_total_mbps": bwTotal,
	}
	cfgFile := filepath.Join(dir, "edge.json")
	b, _ := json.Marshal(cfg)
	_ = os.WriteFile(cfgFile, b, 0o600)

	// 客户端网桥：所有客户端在同一个二层网段（46.0.0.0/24），edge 在 46.0.0.1
	must(t, "ip", "link", "add", "br-c", "type", "bridge")
	// 固定网桥 MAC：不固定时它取端口里最小的 MAC，后接入的客户端网卡会让它改变，已经缓存了旧 MAC 的客户端
	// 上行被丢几秒到十几秒。表现为三类偶发异常：连不上；下载 0；下载请求晚到近 10 秒，测量窗口只剩限速器生效前
	// 那 2 秒（fairEnterTicks），测出几百上千 Mbit/s。
	must(t, "ip", "link", "set", "br-c", "address", "02:00:00:00:46:01")
	must(t, "ip", "addr", "add", edgeOnC+"/24", "dev", "br-c")
	must(t, "ip", "link", "set", "br-c", "up")

	httpc := tlsClient(t, caPEM)
	edge := startEdge(t, dir, cfgFile, httpc)
	t.Logf("edge up, bw_total_mbps=%d", bwTotal)

	// 控制台登录，建 4 个普通用户（每人一个订阅地址）
	urlOut, err := exec.Command(filepath.Join(dir, "edge"), "console-url", "-config", cfgFile).CombinedOutput()
	if err != nil {
		t.Fatalf("edge console-url: %v\n%s", err, urlOut)
	}
	base := strings.TrimRight(strings.TrimSpace(string(urlOut)), "/")
	loginBody, _ := json.Marshal(map[string]string{"username": adminUser, "password": adminPass})
	lr, err := httpc.Post(base+"/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatalf("console login: %v", err)
	}
	var login struct {
		OK    bool   `json:"ok"`
		Token string `json:"token"`
	}
	_ = json.NewDecoder(lr.Body).Decode(&login)
	lr.Body.Close()
	if lr.StatusCode != http.StatusOK || !login.OK || login.Token == "" {
		t.Fatalf("console login status=%d ok=%v", lr.StatusCode, login.OK)
	}
	subs := make([]string, mClientsN)
	for i := range subs {
		body := fmt.Sprintf(`{"username":"mu%d","code":"%06d"}`, i+1, 100000+i)
		req, _ := http.NewRequest(http.MethodPost, "https://"+nodeDomain+"/console/api/users", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+login.Token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := httpc.Do(req)
		if err != nil {
			t.Fatalf("create user %d: %v", i+1, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var cr struct {
			SubURL string `json:"sub_url"`
		}
		_ = json.Unmarshal(raw, &cr)
		if resp.StatusCode != http.StatusOK || cr.SubURL == "" {
			t.Fatalf("create user %d: status=%d body=%s", i+1, resp.StatusCode, raw)
		}
		subs[i] = cr.SubURL
	}

	// 4 个客户端，各自独立的网络命名空间，经网桥接入
	plan, _ := json.Marshal(mPhases)
	clients := make([]*exec.Cmd, mClientsN)
	for i := range clients {
		id := i + 1
		cdir := filepath.Join(dir, fmt.Sprintf("c%d", id))
		_ = os.MkdirAll(cdir, 0o755)
		logf, _ := os.Create(filepath.Join(cdir, "role.log"))
		cmd := exec.Command("unshare", "-n", os.Args[0], "-test.run=^TestMultiUserClientRole$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), roleEnv+"=mclient", "MC_ID="+strconv.Itoa(id), "MC_SUB="+subs[i], "MC_CA="+caFile,
			"MC_PLAN="+string(plan), "MC_DIR="+cdir)
		cmd.Stdout, cmd.Stderr = logf, logf
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		clients[i] = cmd
		t.Cleanup(func() { _ = cmd.Process.Kill() })
		self, _ := os.Readlink("/proc/self/ns/net")
		if !waitTrue(t, 10*time.Second, func() bool {
			ns, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", cmd.Process.Pid))
			return err == nil && ns != self
		}) {
			t.Fatalf("client %d did not enter a new network namespace", id)
		}
		a, bb := fmt.Sprintf("vc%da", id), fmt.Sprintf("vc%db", id)
		must(t, "ip", "link", "add", a, "type", "veth", "peer", "name", bb, "netns", fmt.Sprint(cmd.Process.Pid))
		must(t, "ip", "link", "set", a, "master", "br-c")
		must(t, "ip", "link", "set", a, "up")
	}
	for i := range clients {
		waitFileClient(t, dir, fmt.Sprintf("c%d", i+1), "ready", 90*time.Second)
	}
	t.Logf("%d clients connected", mClientsN)

	var all []mResult
	for _, ph := range mPhases {
		if ph.Delay != "" {
			must(t, "tc", "qdisc", "replace", "dev", "veth-ab", "root", "netem", "delay", ph.Delay)
		}
		start := time.Now()
		_ = os.WriteFile(filepath.Join(dir, "go-"+ph.Name), nil, 0o644)
		var res []mResult
		for i := 0; i < mClientsN; i++ {
			d := filepath.Join(dir, fmt.Sprintf("c%d", i+1))
			if !waitTrue(t, time.Duration(ph.Secs+60)*time.Second, func() bool { _, err := os.Stat(filepath.Join(d, "res-"+ph.Name+".json")); return err == nil }) {
				t.Fatalf("client %d did not finish phase %s\n%s", i+1, ph.Name, readFile(d, "role.log"))
			}
			raw, _ := os.ReadFile(filepath.Join(d, "res-"+ph.Name+".json"))
			var r mResult
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatalf("client %d phase %s result: %v", i+1, ph.Name, err)
			}
			res = append(res, r)
		}
		if ph.Delay != "" {
			must(t, "tc", "qdisc", "del", "dev", "veth-ab", "root")
		}
		reportPhase(t, ph, res, time.Since(start))
		checkPhase(t, ph, res, float64(bwTotal))
		all = append(all, res...)
	}

	// 节点侧：与公平限速、拨号上限有关的日志行（只取关键词行，不带客户端地址）
	for _, l := range strings.Split(readFile(dir, "edge.log"), "\n") {
		if strings.Contains(l, "fair") || strings.Contains(l, "公平") || strings.Contains(l, "[BW]") || strings.Contains(l, "dial") && strings.Contains(l, "limit") {
			t.Logf("edge.log: %s", maskAddrs(l))
		}
	}
	if os.Getenv("AERO_E2E_LOGS") != "" { // 诊断：失败请求附近的客户端与节点日志（关键词行，地址已掩码）
		keys := []string{"[PROXY]", "[DBG]", "error", "fail", "reset", "EOF", "refus", "limit", "reject", "closed", "timeout", "cancel"}
		pick := func(name string, max int) {
			var hit []string
			full, _ := os.ReadFile(filepath.Join(dir, name))
			for _, l := range strings.Split(string(full), "\n") {
				for _, k := range keys {
					if strings.Contains(l, k) {
						hit = append(hit, maskAddrs(l))
						break
					}
				}
			}
			if len(hit) > max {
				hit = hit[len(hit)-max:]
			}
			for _, l := range hit {
				t.Logf("%s: %s", name, l)
			}
		}
		pick("edge.log", 3000)
		pick("c4/client.log", 40)
	}
	for _, c := range clients {
		_ = c.Process.Signal(syscall.SIGTERM)
	}
	stopProc(t, edge, "edge")
	_ = inet.Process.Kill()
	_ = inet.Wait()
	_ = all
}

// maskAddrs 把行里的 IPv4 地址换成 x.x.x.x（测试环境都是私有地址，仍保持日志里不出现地址的习惯）。
func maskAddrs(s string) string {
	var out strings.Builder
	fields := strings.Fields(s)
	for i, f := range fields {
		if i > 0 {
			out.WriteByte(' ')
		}
		if net.ParseIP(strings.TrimRight(strings.SplitN(f, ":", 2)[0], ",;)")) != nil {
			out.WriteString("x.x.x.x")
		} else {
			out.WriteString(f)
		}
	}
	return out.String()
}

func waitFileClient(t *testing.T, dir, sub, name string, d time.Duration) {
	t.Helper()
	p := filepath.Join(dir, sub, name)
	if !waitTrue(t, d, func() bool { _, err := os.Stat(p); return err == nil }) {
		t.Fatalf("timeout waiting for %s/%s\n--- role.log ---\n%s\n--- edge ---\n%s", sub, name,
			readFile(filepath.Join(dir, sub), "role.log"), readFile(dir, "edge.log"))
	}
}

// reportPhase 输出一个阶段的结果表与派生指标（总速率、Jain 公平指数）。
func reportPhase(t *testing.T, ph mPhase, res []mResult, wall time.Duration) {
	t.Helper()
	var heavy []float64
	var total float64
	var sb strings.Builder
	fmt.Fprintf(&sb, "\n=== 阶段 %s（%ds，墙钟 %v%s）===\n", ph.Name, ph.Secs, wall.Round(time.Second), map[bool]string{true: "，edge→互联网延迟 " + ph.Delay, false: ""}[ph.Delay != ""])
	for _, r := range res {
		switch r.Role {
		case "heavy":
			fmt.Fprintf(&sb, "  用户%d 下载   %.2f Mbit/s（窗口内 %.1f MiB）\n", r.ID, r.Mbit, float64(r.Bytes)/(1<<20))
			heavy = append(heavy, r.Mbit)
			total += r.Mbit
		case "light":
			fmt.Fprintf(&sb, "  用户%d 轻量   请求 %d 次，失败 %d；延迟 p50 %.0fms p95 %.0fms max %.0fms%s\n", r.ID, r.Reqs, r.Fails, r.P50, r.P95, r.Max, errSuffix(r.ErrKinds))
		case "burst":
			fmt.Fprintf(&sb, "  用户%d 突发   %d 个并发连接：成功 %d，失败 %d；成功者延迟 p50 %.0fms p95 %.0fms max %.0fms%s\n", r.ID, r.Reqs+r.Fails, r.Reqs, r.Fails, r.P50, r.P95, r.Max, errSuffix(r.ErrKinds))
		}
	}
	if len(heavy) > 0 {
		var sum, sq float64
		for _, v := range heavy {
			sum += v
			sq += v * v
		}
		fmt.Fprintf(&sb, "  下载合计 %.2f Mbit/s；Jain 公平指数 %.3f（1.0=完全均分）\n", total, sum*sum/(float64(len(heavy))*sq))
	}
	t.Log(sb.String())
}

// checkPhase 对一个阶段的结果下断言（只在 AERO_E2E_MU_ONLY 没限制阶段时有完整含义；数值容差按“限速器是令牌桶、测量窗口有限”留出余量）。
func checkPhase(t *testing.T, ph mPhase, res []mResult, bwTotal float64) {
	t.Helper()
	var heavy []float64
	var sum, sq float64
	for _, r := range res {
		switch r.Role {
		case "heavy":
			heavy = append(heavy, r.Mbit)
			sum += r.Mbit
			sq += r.Mbit * r.Mbit
		case "light", "burst":
			// 轻量/突发用户任何请求都不应失败：公平限速不该伤到轻载用户；单用户突发应排队而不是被拒绝；
			// 目标回完即关的连接响应不能丢（2.2.2 修复的竞态）。
			if r.Fails != 0 {
				t.Errorf("阶段 %s 用户%d（%s）有 %d 次请求失败：%v", ph.Name, r.ID, r.Role, r.Fails, r.ErrKinds)
			}
		}
	}
	if len(heavy) == 0 {
		return
	}
	if sum > bwTotal*1.25 {
		t.Errorf("阶段 %s 下载合计 %.2f Mbit/s 超过限额 %.0f 的 125%%", ph.Name, sum, bwTotal)
	}
	if sum < bwTotal*0.8 {
		t.Errorf("阶段 %s 下载合计 %.2f Mbit/s 低于限额 %.0f 的 80%%（带宽没用满）", ph.Name, sum, bwTotal)
	}
	if len(heavy) > 1 {
		if jain := sum * sum / (float64(len(heavy)) * sq); jain < 0.95 {
			t.Errorf("阶段 %s Jain 公平指数 %.3f < 0.95：%v", ph.Name, jain, heavy)
		}
	}
}

func errSuffix(m map[string]int) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s×%d", k, m[k]))
	}
	return "；错误：" + strings.Join(parts, "，")
}

// ---------------- 客户端角色（各自的网络命名空间） ----------------

func TestMultiUserClientRole(t *testing.T) {
	if os.Getenv(roleEnv) != "mclient" {
		t.Skip("only runs as a helper role")
	}
	id, _ := strconv.Atoi(os.Getenv("MC_ID"))
	dir := os.Getenv("MC_DIR")  // 本客户端的私有目录
	shared := filepath.Dir(dir) // 与编排共享的目录（go-<phase> 文件、客户端程序）
	var plan []mPhase
	if err := json.Unmarshal([]byte(os.Getenv("MC_PLAN")), &plan); err != nil {
		t.Fatal(err)
	}
	waitLink(t, fmt.Sprintf("vc%db", id))
	must(t, "ip", "link", "set", "lo", "up")
	must(t, "ip", "addr", "add", fmt.Sprintf("46.0.0.%d/24", 10+id), "dev", fmt.Sprintf("vc%db", id))
	must(t, "ip", "link", "set", fmt.Sprintf("vc%db", id), "up")

	logf, _ := os.Create(filepath.Join(dir, "client.log"))
	cl := exec.Command(filepath.Join(shared, "client"), "-headless", "-mode", "socks", "-listen", socksAddr, "-api", clientAPI, "-sub", os.Getenv("MC_SUB"))
	cl.Env = append(os.Environ(), "SSL_CERT_FILE="+os.Getenv("MC_CA"), "AERO_DATA_DIR="+filepath.Join(dir, "client-data"), "HOME="+dir, "AERO_FLOWLOG=1")
	cl.Stdout, cl.Stderr = logf, logf
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cl.Process.Signal(syscall.SIGTERM); _ = cl.Wait() }()
	fail := func(format string, a ...any) {
		t.Helper()
		t.Fatalf(format+"\n--- client.log ---\n%s", append(a, readFile(dir, "client.log"))...)
	}
	api := &http.Client{Timeout: 5 * time.Second}
	waitTrue(t, 20*time.Second, func() bool {
		r, err := api.Get("http://" + clientAPI + "/api/v1/status")
		if err == nil {
			r.Body.Close()
		}
		return err == nil
	})
	req, _ := http.NewRequest(http.MethodPost, "http://"+clientAPI+"/api/v1/connect", nil)
	req.Header.Set("Origin", "http://"+clientAPI)
	if r, err := api.Do(req); err != nil {
		fail("connect: %v", err)
	} else {
		r.Body.Close()
	}
	if !waitTrue(t, 40*time.Second, func() bool { return clientConnected(api) }) {
		fail("client %d did not connect", id)
	}
	if body, err := socksHTTPGet(internetIP + ":80"); err != nil || !strings.Contains(body, "hello-e2e") {
		fail("client %d TCP through tunnel: %q %v", id, body, err)
	}
	_ = os.WriteFile(filepath.Join(dir, "ready"), nil, 0o644)

	for _, ph := range plan {
		p := filepath.Join(shared, "go-"+ph.Name)
		if !waitTrue(t, 10*time.Minute, func() bool { _, err := os.Stat(p); return err == nil }) {
			fail("never got go-%s", ph.Name)
		}
		role := ph.Roles[id-1]
		r := mResult{Phase: ph.Name, ID: id, Role: role}
		d := time.Duration(ph.Secs) * time.Second
		switch role {
		case "heavy":
			mHeavy(&r, d)
		case "light":
			mLight(&r, d)
		case "burst":
			mBurst(&r, d)
		default:
			time.Sleep(d)
		}
		raw, _ := json.Marshal(r)
		tmp := filepath.Join(dir, "res-"+ph.Name+".json.tmp")
		_ = os.WriteFile(tmp, raw, 0o644)
		_ = os.Rename(tmp, filepath.Join(dir, "res-"+ph.Name+".json"))
	}
}

// mHeavy：持续下载 /bulk，丢掉前 mWarmup 秒后统计窗口内的速率。
func mHeavy(r *mResult, d time.Duration) {
	c, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		r.ErrKinds = map[string]int{"dial socks: " + err.Error(): 1}
		return
	}
	defer c.Close()
	start := time.Now()
	_ = c.SetDeadline(start.Add(d + 5*time.Second))
	if _, err := socksHandshake(c, 1, internetIP+":80"); err != nil {
		r.ErrKinds = map[string]int{"socks: " + err.Error(): 1}
		return
	}
	fmt.Fprintf(c, "GET /bulk?mb=4000 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", internetIP)
	br := bufio.NewReaderSize(c, 256<<10)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		r.ErrKinds = map[string]int{"response: " + err.Error(): 1}
		return
	}
	defer resp.Body.Close()
	buf := make([]byte, 256<<10)
	var total, atWarm int64
	var warmAt time.Time
	for time.Since(start) < d {
		n, err := resp.Body.Read(buf)
		total += int64(n)
		if warmAt.IsZero() && time.Since(start) >= mWarmup {
			warmAt, atWarm = time.Now(), total
		}
		if err != nil {
			break
		}
	}
	end := time.Now()
	if warmAt.IsZero() {
		warmAt, atWarm = start, 0
	}
	r.Bytes = total - atWarm
	if s := end.Sub(warmAt).Seconds(); s > 0 {
		r.Mbit = float64(r.Bytes) * 8 / s / 1e6
	}
}

func timedGet(target string, timeout time.Duration) (time.Duration, error) {
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		return time.Since(t0), err
	}
	defer c.Close()
	_ = c.SetDeadline(t0.Add(timeout))
	if _, err := socksHandshake(c, 1, target); err != nil {
		return time.Since(t0), fmt.Errorf("握手阶段 %w", err) // 握手阶段失败 = 节点没建起到目标的连接
	}
	tHS := time.Since(t0)
	if ms, _ := strconv.Atoi(os.Getenv("AERO_E2E_MU_GETDELAY_MS")); ms > 0 { // 诊断：握手成功后先等一会儿再发请求，区分“首包与流建立的竞态”
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	conn := "Connection: close\r\n"
	if os.Getenv("AERO_E2E_MU_KEEPALIVE") != "" { // 诊断：不要求服务端关连接（响应与 FIN 不会挨在一起到达）
		conn = ""
	}
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, conn)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return time.Since(t0), fmt.Errorf("握手后(%dms)读响应头 %w", tHS.Milliseconds()/50*50, err) // 连接已建立却没收到响应
	}
	defer resp.Body.Close()
	_, err = io.ReadAll(resp.Body)
	if err != nil {
		return time.Since(t0), fmt.Errorf("读响应体 %w", err)
	}
	return time.Since(t0), nil
}

func errKind(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "socks reply"):
		return s
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline"):
		return "timeout"
	case strings.Contains(s, "EOF"):
		if i := strings.Index(s, "EOF"); i > 0 {
			return strings.TrimSpace(s[:i]) + " EOF"
		}
		return "EOF"
	}
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}

func fillStats(r *mResult, lat []float64) {
	if len(lat) == 0 {
		return
	}
	sort.Float64s(lat)
	r.P50 = lat[len(lat)/2]
	r.P95 = lat[int(math.Min(float64(len(lat)-1), math.Ceil(float64(len(lat))*0.95)-1))]
	r.Max = lat[len(lat)-1]
}

// mLight：像翻网页一样，每 250ms 开一条新连接取一个小页面，记录延迟与失败。
func mLight(r *mResult, d time.Duration) {
	var lat []float64
	r.ErrKinds = map[string]int{}
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		el, err := timedGet(internetIP+":80", 15*time.Second)
		if err != nil {
			r.Fails++
			r.ErrKinds[errKind(err)]++
		} else {
			r.Reqs++
			lat = append(lat, float64(el)/float64(time.Millisecond))
		}
		time.Sleep(250 * time.Millisecond)
	}
	fillStats(r, lat)
}

// mBurst：一次性并发 mBurstConns 个连接（像打开一个有很多子资源的页面），统计成功/失败与延迟。
func mBurst(r *mResult, d time.Duration) {
	var mu sync.Mutex
	var lat []float64
	r.ErrKinds = map[string]int{}
	var wg sync.WaitGroup
	for i := 0; i < mBurstConns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			el, err := timedGet(internetIP+":80", 20*time.Second)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				r.Fails++
				r.ErrKinds[errKind(err)]++
			} else {
				r.Reqs++
				lat = append(lat, float64(el)/float64(time.Millisecond))
			}
		}()
	}
	wg.Wait()
	fillStats(r, lat)
	if left := d - 5*time.Second; left > 0 { // 与同阶段的其他客户端对齐：不早于阶段结束
		time.Sleep(left)
	}
}

// multiUserUsage：
//
//	AERO_E2E_MULTIUSER=1 [AERO_E2E_BW_TOTAL_MBPS=20] go test ./tests/e2e -run TestMultiUserE2E -count=1 -v
//
// 输出每个阶段各用户的速率/延迟、总速率与 Jain 公平指数。
const multiUserUsage = ""
