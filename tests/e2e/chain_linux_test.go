//go:build linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// 链式路径端到端测试（阶段 1 第 7 步）。两种拓扑，都在隔离的用户 + 网络 + 挂载 + PID 命名空间里：
//
//	gateway：[C 客户端 46.0.0.2] ── 46.0.0.1 [A 节点] 45.0.0.1 ── [B “互联网”45.0.0.2/.3，住宅网关 45.0.0.9]
//	         链式出站：经节点再从住宅网关出网；源站看到 45.0.0.9 即证明走了链式，看到 45.0.0.1 是节点直接出网。
//	hop：    [C] ── [A 入口节点] 45.0.0.1 ── 45.0.0.2 [B 出口节点] 48.0.0.1 ── 48.0.0.2 [D 源站]
//	         源站看到 48.0.0.1 即证明由出口节点出网。（源站不能和出口节点同机：节点拒绝连接本机地址。）
//
// 不 import 任何 internal 包（组件隔离门禁）。长跑（soak_linux_test.go）复用这里的拓扑。
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	chainModeEnv  = "AERO_E2E_CHAIN" // gateway | hop
	chainGateway  = "gateway"
	chainHop      = "hop"
	originIP      = "45.0.0.3" // 源站的第二个地址：gateway 拓扑里用规则指定走链式
	hopExitIP     = "48.0.0.1" // hop 拓扑：出口节点面向源站的地址
	hopOriginIP   = "48.0.0.2" // hop 拓扑：源站地址
	gatewayIP     = "45.0.0.9"
	gatewaySocks  = 1080
	gatewayHTTP   = 8080
	gatewayUser   = "gwuser"
	gatewayPasswd = "gwpass-e2e"
)

// TestChainE2E 是入口：编译程序后对两种拓扑各开一套命名空间重新执行自身（role=chainroot）。
func TestChainE2E(t *testing.T) {
	switch os.Getenv(roleEnv) {
	case "":
	case "chainroot":
		runChainRoot(t)
		return
	default:
		t.Skip("helper role")
	}
	if testing.Short() {
		t.Skip("end-to-end test skipped in -short mode")
	}
	for _, tool := range []string{"unshare", "ip", "mount", "nsenter"} {
		if _, err := exec.LookPath(tool); err != nil {
			envSkip(t, "%s not available", tool)
		}
	}
	dir := t.TempDir()
	bins := chainBins(t, dir)
	for _, mode := range []string{chainGateway, chainHop} {
		runDir := filepath.Join(dir, mode)
		if err := os.MkdirAll(runDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("unshare", "-rnmpf", "--mount-proc", "--kill-child", os.Args[0], "-test.run=^TestChainE2E$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), roleEnv+"=chainroot", dirEnv+"="+runDir, chainModeEnv+"="+mode, "AERO_E2E_BIN="+bins)
		out, err := cmd.CombinedOutput()
		if err != nil && (bytes.Contains(out, []byte("Operation not permitted")) || bytes.Contains(out, []byte("unshare failed"))) {
			envSkip(t, "namespaces not permitted: %s", out)
		}
		if err != nil || !bytes.Contains(out, []byte("--- PASS: TestChainE2E")) {
			t.Fatalf("chain run failed (mode=%s): %v ## %s\n%s", mode, err, failureDigest(out), out)
		}
		t.Logf("mode=%s:\n%s", mode, out)
	}
}

// chainBins 返回放着 edge 与 client 两个程序的目录：优先用预先编译好的（AERO_E2E_BIN），否则现编译。
func chainBins(t *testing.T, dir string) string {
	t.Helper()
	if pre := os.Getenv("AERO_E2E_BIN"); pre != "" {
		return pre
	}
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	bins := filepath.Join(dir, "bin")
	for _, c := range []string{"edge", "client"} {
		build := exec.Command("go", "build", "-o", filepath.Join(bins, c), "./cmd/"+c)
		build.Dir = root
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", c, err, out)
		}
	}
	return bins
}

// ---------------- 拓扑 ----------------

// nodeExtraEnv 是只给节点进程加的环境变量（长跑用来开 gctrace）；清理靠 PID 命名空间（--kill-child）。
var nodeExtraEnv []string

type chainStack struct {
	dir, mode, bins string
	caPEM           []byte
	caFile          string
	inet            *exec.Cmd
	client          *exec.Cmd
	subURL          string
	nodes           map[string]*exec.Cmd // "edge"（A）与 hop 拓扑的出口 "exit"（B）；出口配置不能叫 egress.json（节点的出站配置文件名）
}

// newChainStack 在当前（A）命名空间里搭好源站、节点，拿到订阅地址。客户端由调用方决定角色后用 startClient 启动。
func newChainStack(t *testing.T, dir, mode, bins string) *chainStack {
	t.Helper()
	s := &chainStack{dir: dir, mode: mode, bins: bins, nodes: map[string]*exec.Cmd{}}
	must(t, "ip", "link", "set", "lo", "up")
	hosts := filepath.Join(dir, "hosts")
	_ = os.WriteFile(hosts, []byte("127.0.0.1 localhost\n::1 localhost\n"+edgeOnC+" "+nodeDomain+"\n"), 0o644)
	must(t, "mount", "--bind", hosts, "/etc/hosts")
	resolv := filepath.Join(dir, "resolv.conf")
	_ = os.WriteFile(resolv, []byte("nameserver "+edgeOnC+"\n"), 0o644)
	must(t, "mount", "--bind", resolv, "/etc/resolv.conf") // 不让客户端碰宿主的 systemd-resolved
	fakeBin := filepath.Join(dir, "fakebin")
	_ = os.MkdirAll(fakeBin, 0o755)
	_ = os.WriteFile(filepath.Join(fakeBin, "resolvectl"), []byte("#!/bin/sh\ntouch "+filepath.Join(dir, "resolvectl-called")+"\nexit 1\n"), 0o755)
	os.Setenv("PATH", fakeBin+":"+os.Getenv("PATH"))

	caPEM, certFile, keyFile := makeCerts(t, dir)
	s.caPEM, s.caFile = caPEM, filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(s.caFile, caPEM, 0o644)

	s.inet = startRole(t, "chaininet", nil)
	must(t, "ip", "link", "add", "veth-ab", "type", "veth", "peer", "name", "veth-ba", "netns", fmt.Sprint(s.inet.Process.Pid))
	must(t, "ip", "addr", "add", edgeOnB+"/24", "dev", "veth-ab")
	must(t, "ip", "link", "set", "veth-ab", "up")
	must(t, "ip", "route", "add", "default", "via", internetIP)
	waitFile(t, filepath.Join(dir, "internet-ready"), 20*time.Second)

	dataDir := filepath.Join(dir, "edge-data")
	adminUser, adminPass := s.adminInit(t, dataDir)
	cfg := map[string]any{
		"domain": nodeDomain, "advertise_host": nodeDomain, "listen": ":443",
		"cert_file": certFile, "key_file": keyFile, "data_dir": dataDir,
		"admin_key": hex.EncodeToString(randBytes(32)), "connect_ip": true,
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		cfg["connect_ip"] = false
	}
	if mode == chainHop {
		hopCred := hex.EncodeToString(randBytes(32))
		cfg["role"], cfg["experimental_ingress"], cfg["connect_ip"] = "ingress", true, false
		cfg["hop_credential"], cfg["next_hop_addr"], cfg["next_hop_sni"] = hopCred, internetIP+":443", nodeDomain
		egressData := filepath.Join(dir, "egress-data")
		s.adminInit(t, egressData)
		s.writeConfig(t, "exit", map[string]any{
			"domain": nodeDomain, "advertise_host": nodeDomain, "listen": internetIP + ":443",
			"cert_file": certFile, "key_file": keyFile, "data_dir": egressData,
			"admin_key": hex.EncodeToString(randBytes(32)), "connect_ip": false,
			"role": "egress", "hop_credential": hopCred,
		})
		s.startNode(t, "exit")
	}
	s.writeConfig(t, "edge", cfg)
	s.startNode(t, "edge")
	s.subURL = s.adminSubURL(t, adminUser, adminPass)
	return s
}

func (s *chainStack) writeConfig(t *testing.T, label string, cfg map[string]any) {
	t.Helper()
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, label+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (s *chainStack) adminInit(t *testing.T, dataDir string) (user, pass string) {
	t.Helper()
	out, err := exec.Command(filepath.Join(s.bins, "edge"), "admin", "init", "-data-dir", dataDir).CombinedOutput()
	if err != nil {
		t.Fatalf("edge admin init: %v\n%s", err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "ADMIN_USERNAME="); ok {
			user = v
		} else if v, ok := strings.CutPrefix(strings.TrimSpace(l), "ADMIN_PASSWORD="); ok {
			pass = v
		}
	}
	if user == "" || pass == "" {
		t.Fatal("missing admin credentials in init output")
	}
	return user, pass
}

// nodeHTTP 返回连到指定地址、按节点域名校验证书的 HTTP 客户端。
func (s *chainStack) nodeHTTP(t *testing.T, addr string) *http.Client {
	t.Helper()
	c := tlsClient(t, s.caPEM)
	c.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
	}
	return c
}

// startNode 启动 label 节点（exit 在 B 的网络命名空间里），等它能应答为止。进程输出追加到 <label>.log。
func (s *chainStack) startNode(t *testing.T, label string) {
	t.Helper()
	bin, cfg := filepath.Join(s.bins, "edge"), filepath.Join(s.dir, label+".json")
	cmd, addr := exec.Command(bin, "-config", cfg), "127.0.0.1:443"
	if label == "exit" {
		cmd = exec.Command("nsenter", "-t", strconv.Itoa(s.inet.Process.Pid), "-n", bin, "-config", cfg)
		addr = internetIP + ":443"
	}
	w, err := newProcLog(s.dir, label)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = w, w
	// 入口到出口的 TLS 用系统根证书：让节点信任测试 CA
	cmd.Env = append(append(os.Environ(), "SSL_CERT_FILE="+s.caFile), nodeExtraEnv...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	s.nodes[label] = cmd
	httpc := s.nodeHTTP(t, addr)
	ready := waitTrue(t, 30*time.Second, func() bool {
		r, err := httpc.Get("https://" + nodeDomain + "/")
		if err != nil {
			return false
		}
		r.Body.Close()
		return true
	})
	if !ready {
		t.Fatalf("%s not ready\n%s", label, readFile(s.dir, label+".log"))
	}
}

// killNode 强杀节点（相当于崩溃或断电，客户端收不到关闭通知）。
func (s *chainStack) killNode(label string) {
	if c := s.nodes[label]; c != nil {
		_ = c.Process.Kill()
		_ = c.Wait()
		delete(s.nodes, label)
	}
}

func (s *chainStack) adminSubURL(t *testing.T, user, pass string) string {
	t.Helper()
	httpc := s.nodeHTTP(t, "127.0.0.1:443")
	urlOut, err := exec.Command(filepath.Join(s.bins, "edge"), "console-url", "-config", filepath.Join(s.dir, "edge.json")).CombinedOutput()
	if err != nil {
		t.Fatalf("edge console-url: %v\n%s", err, urlOut)
	}
	body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	resp, err := httpc.Post(strings.TrimRight(strings.TrimSpace(string(urlOut)), "/")+"/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("console login: %v", err)
	}
	var login struct {
		OK    bool   `json:"ok"`
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&login)
	resp.Body.Close()
	if !login.OK || login.Token == "" {
		t.Fatalf("console login status=%d ok=%v", resp.StatusCode, login.OK)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://"+nodeDomain+"/console/api/status", nil)
	req.Header.Set("Authorization", "Bearer "+login.Token)
	resp, err = httpc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var st struct {
		AdminSubURL string `json:"admin_sub_url"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&st)
	if st.AdminSubURL == "" {
		t.Fatal("no admin_sub_url in console status")
	}
	return st.AdminSubURL
}

// startClient 在新的网络命名空间里启动客户端角色，并接好到节点的链路。
func (s *chainStack) startClient(t *testing.T, role string, env []string) {
	t.Helper()
	env = append(env, "AERO_E2E_SUB="+s.subURL, "AERO_E2E_CA="+s.caFile, "AERO_E2E_BIN="+s.bins)
	s.client = startRole(t, role, env)
	must(t, "ip", "link", "add", "veth-ac", "type", "veth", "peer", "name", "veth-ca", "netns", fmt.Sprint(s.client.Process.Pid))
	must(t, "ip", "addr", "add", edgeOnC+"/24", "dev", "veth-ac")
	must(t, "ip", "link", "set", "veth-ac", "up")
}

func runChainRoot(t *testing.T) {
	dir, mode := os.Getenv(dirEnv), os.Getenv(chainModeEnv)
	s := newChainStack(t, dir, mode, os.Getenv("AERO_E2E_BIN"))
	s.startClient(t, "chainclient", nil)

	// 客户端要求重启节点时照做（只有 hop 拓扑用）：写 restart-<节点>，重启完回写 restarted-<节点>。
	done := make(chan error, 1)
	go func() { done <- s.client.Wait() }()
	restarted := map[string]bool{}
	deadline := time.After(4 * time.Minute)
	for running := true; running; {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("client role failed: %v\n%s\n--- edge ---\n%s\n--- exit ---\n%s", err, readFile(dir, "role-chainclient.log"), readFile(dir, "edge.log"), readFile(dir, "exit.log"))
			}
			running = false
		case <-deadline:
			t.Fatalf("client role timed out\n%s", readFile(dir, "role-chainclient.log"))
		case <-time.After(200 * time.Millisecond):
			for _, label := range []string{"edge", "exit"} {
				if _, err := os.Stat(filepath.Join(dir, "restart-"+label)); err == nil && !restarted[label] {
					restarted[label] = true
					s.killNode(label)
					s.startNode(t, label)
					_ = os.WriteFile(filepath.Join(dir, "restarted-"+label), nil, 0o644)
				}
			}
		}
	}
	t.Logf("client role:\n%s", readFile(dir, "role-chainclient.log"))
	for _, name := range []string{"edge.log", "exit.log", "client.log"} {
		b, _ := os.ReadFile(filepath.Join(dir, name))
		if m := crashRe.Find(b); m != nil {
			t.Errorf("%s contains %q:\n%s", name, m, readFile(dir, name))
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "resolvectl-called")); err == nil {
		t.Error("client called resolvectl (would touch the host's systemd-resolved)")
	}
}

// crashRe 匹配进程崩溃，也匹配被 recover 吞掉后只记日志的 panic。
var crashRe = regexp.MustCompile(`(?m)^(panic:|fatal error:|WARNING: DATA RACE|unexpected fault)|panic recovered|recover [a-z ]+ panic|callback panic|http: panic serving`)

// ---------------- 进程日志（顺带从 gctrace 取存活堆大小） ----------------

var gcLineRe = regexp.MustCompile(`^gc \d+ @.* \d+->\d+->(\d+) MB,`)

// procLog 把子进程输出追加到 <dir>/<label>.log；GODEBUG=gctrace=1 的行不落盘，只把最近一次 GC 后的存活堆写进 heap-<label>。
type procLog struct {
	mu       sync.Mutex
	f        *os.File
	heapFile string
	buf      []byte
	last     time.Time
}

func newProcLog(dir, label string) (*procLog, error) {
	f, err := os.OpenFile(filepath.Join(dir, label+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	return &procLog{f: f, heapFile: filepath.Join(dir, "heap-"+label)}, nil
}

func (p *procLog) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.buf = append(p.buf, b...)
	for {
		i := bytes.IndexByte(p.buf, '\n')
		if i < 0 {
			break
		}
		line := p.buf[:i+1]
		if m := gcLineRe.FindSubmatch(line); m != nil {
			if time.Since(p.last) > time.Second {
				p.last = time.Now()
				_ = os.WriteFile(p.heapFile, m[1], 0o644)
			}
		} else if _, err := p.f.Write(line); err != nil {
			return 0, err
		}
		p.buf = p.buf[i+1:]
	}
	return len(b), nil
}

// ---------------- “互联网”角色：源站 + 住宅网关 ----------------

func roleChainInet(t *testing.T) {
	dir, mode := os.Getenv(dirEnv), os.Getenv(chainModeEnv)
	waitLink(t, "veth-ba")
	must(t, "ip", "link", "set", "lo", "up")
	for _, ip := range []string{internetIP, originIP, gatewayIP} {
		must(t, "ip", "addr", "add", ip+"/24", "dev", "veth-ba")
	}
	must(t, "ip", "link", "set", "veth-ba", "up")

	if mode == chainHop {
		// 源站放在本命名空间后面的单独命名空间里，出口节点经 48.0.0.0/24 访问
		origin := startRole(t, "chainorigin", nil)
		must(t, "ip", "link", "add", "veth-bd", "type", "veth", "peer", "name", "veth-db", "netns", fmt.Sprint(origin.Process.Pid))
		must(t, "ip", "addr", "add", hopExitIP+"/24", "dev", "veth-bd")
		must(t, "ip", "link", "set", "veth-bd", "up")
		waitFile(t, filepath.Join(dir, "origin-ready"), 20*time.Second)
	} else {
		serveOrigin(t, internetIP, originIP)
		serveGateway(t, gatewaySocks, gatewaySocksHandshake)
		serveGateway(t, gatewayHTTP, gatewayHTTPHandshake)
	}
	_ = os.WriteFile(filepath.Join(dir, "internet-ready"), nil, 0o644)
	select {} // 由编排进程结束
}

func roleChainOrigin(t *testing.T) {
	dir := os.Getenv(dirEnv)
	waitLink(t, "veth-db")
	must(t, "ip", "link", "set", "lo", "up")
	must(t, "ip", "addr", "add", hopOriginIP+"/24", "dev", "veth-db")
	must(t, "ip", "link", "set", "veth-db", "up")
	serveOrigin(t, hopOriginIP)
	_ = os.WriteFile(filepath.Join(dir, "origin-ready"), nil, 0o644)
	select {}
}

// serveOrigin 起源站：HTTP :80（回显来源地址、大文件下载、上传计数、长连接）与各地址上的 UDP :7 回显。
func serveOrigin(t *testing.T, udpIPs ...string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "hello-e2e from %s", r.RemoteAddr) })
	mux.HandleFunc("/bulk", func(w http.ResponseWriter, r *http.Request) { // ?mb=N 返回 N MiB
		mb, _ := strconv.Atoi(r.URL.Query().Get("mb"))
		w.Header().Set("Content-Length", strconv.Itoa(mb<<20))
		chunk := make([]byte, 64<<10)
		for sent := 0; sent < mb<<20; sent += len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, "%d", n)
	})
	mux.HandleFunc("/tick", func(w http.ResponseWriter, r *http.Request) { // 长连接：每 5 秒一行，直到对端关闭
		rc := http.NewResponseController(w)
		for r.Context().Err() == nil {
			if _, err := fmt.Fprintln(w, "tick"); err != nil || rc.Flush() != nil {
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
	})
	ln, err := net.Listen("tcp", ":80")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	go func() { _ = srv.Serve(ln) }()

	// UDP 回显按目的地址分别监听：回包源地址才与请求的目的地址一致
	for _, ip := range udpIPs {
		pc, err := net.ListenPacket("udp", ip+":7")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(fmt.Appendf(nil, "echo:%s from %s", buf[:n], addr), addr)
			}
		}()
	}
}

// serveGateway 模拟住宅网关：握手（带认证）拿到目标后，从网关地址拨出去并双向转发。
func serveGateway(t *testing.T, port int, handshake func(net.Conn, *bufio.Reader) (string, error)) {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(gatewayIP, strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				target, err := handshake(c, br)
				if err != nil {
					return
				}
				_ = c.SetDeadline(time.Time{})
				d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(gatewayIP)}}
				up, err := d.Dial("tcp", target)
				if err != nil {
					return
				}
				defer up.Close()
				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _ = io.Copy(up, br)
					_ = up.(*net.TCPConn).CloseWrite()
				}()
				_, _ = io.Copy(c, up)
				_ = c.(*net.TCPConn).CloseWrite()
				select {
				case <-done:
				case <-time.After(30 * time.Second): // 对端不关上行时不无限等
				}
			}()
		}
	}()
}

func gatewaySocksHandshake(c net.Conn, br *bufio.Reader) (string, error) {
	read := func(n int) ([]byte, error) { b := make([]byte, n); _, err := io.ReadFull(br, b); return b, err }
	h, err := read(2)
	if err != nil || h[0] != 5 {
		return "", fmt.Errorf("bad greeting: %v", err)
	}
	if _, err := read(int(h[1])); err != nil {
		return "", err
	}
	if _, err := c.Write([]byte{5, 2}); err != nil { // 要求用户名密码
		return "", err
	}
	h, err = read(2)
	if err != nil {
		return "", err
	}
	user, err := read(int(h[1]))
	if err != nil {
		return "", err
	}
	l, err := read(1)
	if err != nil {
		return "", err
	}
	pass, err := read(int(l[0]))
	if err != nil {
		return "", err
	}
	if string(user) != gatewayUser || string(pass) != gatewayPasswd {
		_, _ = c.Write([]byte{1, 1})
		return "", fmt.Errorf("auth failed")
	}
	if _, err := c.Write([]byte{1, 0}); err != nil {
		return "", err
	}
	h, err = read(4)
	if err != nil {
		return "", err
	}
	var host string
	switch h[3] {
	case 1:
		b, err := read(4)
		if err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 3:
		n, err := read(1)
		if err != nil {
			return "", err
		}
		b, err := read(int(n[0]))
		if err != nil {
			return "", err
		}
		host = string(b)
	default:
		return "", fmt.Errorf("unsupported address type %d", h[3])
	}
	p, err := read(2)
	if err != nil {
		return "", err
	}
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p)))), nil
}

func gatewayHTTPHandshake(c net.Conn, br *bufio.Reader) (string, error) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return "", err
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(gatewayUser+":"+gatewayPasswd))
	if req.Method != http.MethodConnect || req.Header.Get("Proxy-Authorization") != want {
		_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
		return "", fmt.Errorf("auth failed")
	}
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return "", err
	}
	return req.Host, nil
}

// ---------------- 客户端侧工具 ----------------

type testClient struct {
	cmd *exec.Cmd
	api *http.Client
}

// startAeroClient 启动客户端程序并连接；日志追加到 client.log。
func startAeroClient(t *testing.T, dir, mode string, extraEnv ...string) *testClient {
	t.Helper()
	w, err := newProcLog(dir, "client")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(os.Getenv("AERO_E2E_BIN"), "client"), "-headless", "-mode", mode, "-listen", socksAddr, "-api", clientAPI, "-sub", os.Getenv("AERO_E2E_SUB"))
	cmd.Env = append(clientEnv(dir), extraEnv...)
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	tc := &testClient{cmd: cmd, api: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	waitTrue(t, 20*time.Second, func() bool {
		r, err := tc.api.Get("http://" + clientAPI + "/api/v1/status")
		if err == nil {
			r.Body.Close()
		}
		return err == nil
	})
	if _, err := tc.post("/api/v1/connect", nil); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if !waitTrue(t, 30*time.Second, func() bool { return clientConnected(tc.api) }) {
		t.Fatalf("client did not connect\n%s", readFile(dir, "client.log"))
	}
	if mode == "tun" && !waitTrue(t, 30*time.Second, func() bool {
		b, _ := os.ReadFile(filepath.Join(dir, "client.log"))
		return bytes.Contains(b, []byte("[TERM] 自检通过"))
	}) {
		t.Fatalf("TUN TCP termination self-check did not pass\n%s", readFile(dir, "client.log"))
	}
	return tc
}

func (c *testClient) post(path string, body any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+clientAPI+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Origin", "http://"+clientAPI)
	r, err := c.api.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	return io.ReadAll(r.Body)
}

func (c *testClient) setChain(t *testing.T, protocol string, port int, password string) {
	t.Helper()
	out, err := c.post("/api/v1/chain/config", map[string]any{
		"enabled": true, "protocol": protocol, "host": gatewayIP, "port": port, "username": gatewayUser, "password": password,
	})
	if err != nil || !bytes.Contains(out, []byte(`"status":"ok"`)) {
		t.Fatalf("set chain proxy: %v %s", err, out)
	}
}

// viaSocks 返回经本地代理（55555）拨号的 HTTP 客户端；viaTUN 返回直接拨号（在 TUN 模式下由网卡接管）的。
func viaSocks(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", socksAddr)
			if err != nil {
				return nil, err
			}
			dl := time.Now().Add(timeout)
			_ = c.SetDeadline(dl)
			if _, err := socksHandshake(c, 1, addr); err != nil {
				c.Close()
				return nil, err
			}
			_ = c.SetDeadline(time.Time{})
			return c, nil
		}}}
}

func viaTUN(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
}

// fetch 取 url，返回正文（非 200 算错）。
func fetch(hc *http.Client, url string) (string, error) {
	r, err := hc.Get(url)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	if err == nil && r.StatusCode != http.StatusOK {
		err = fmt.Errorf("status %d", r.StatusCode)
	}
	return string(b), err
}

// wantFrom 要求源站看到的来源地址是 ip。
func wantFrom(hc *http.Client, host, ip string) error {
	body, err := fetch(hc, "http://"+host+"/")
	if err != nil {
		return err
	}
	if !strings.Contains(body, "from "+ip+":") {
		return fmt.Errorf("want source %s, got %q", ip, body)
	}
	return nil
}

func download(hc *http.Client, host string, mb int) error {
	r, err := hc.Get(fmt.Sprintf("http://%s/bulk?mb=%d", host, mb))
	if err != nil {
		return err
	}
	defer r.Body.Close()
	n, err := io.Copy(io.Discard, r.Body)
	if err == nil && n != int64(mb)<<20 {
		err = fmt.Errorf("short download: %d bytes of %d MiB", n, mb)
	}
	return err
}

func upload(hc *http.Client, host string, mb int) error {
	r, err := hc.Post("http://"+host+"/upload", "application/octet-stream", bytes.NewReader(make([]byte, mb<<20)))
	if err != nil {
		return err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	if err == nil && strings.TrimSpace(string(b)) != strconv.Itoa(mb<<20) {
		err = fmt.Errorf("upload: origin received %q of %d MiB (status %d)", b, mb, r.StatusCode)
	}
	return err
}

// roleChainClient 按拓扑做功能检查。
func roleChainClient(t *testing.T) {
	dir, mode := os.Getenv(dirEnv), os.Getenv(chainModeEnv)
	waitLink(t, "veth-ca")
	must(t, "ip", "link", "set", "lo", "up")
	must(t, "ip", "addr", "add", clientIP+"/24", "dev", "veth-ca")
	must(t, "ip", "link", "set", "veth-ca", "up")
	if c, err := net.DialTimeout("tcp", internetIP+":80", 2*time.Second); err == nil {
		c.Close()
		t.Fatal("client namespace can reach the internet directly; the test would prove nothing")
	}
	check := func(name string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("--- client.log ---\n%s\n=== FAIL: %s: %v", readFile(dir, "client.log"), name, err)
		}
		t.Log(name + ": ok")
	}
	if mode == chainHop {
		checkHop(t, dir, check)
		return
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		envSkip(t, "/dev/net/tun not present: chain end-to-end not run")
		return
	}
	cl := startAeroClient(t, dir, "tun")
	socks, tun := viaSocks(20*time.Second), viaTUN(20*time.Second)
	check("chain off: node egress (socks)", wantFrom(socks, internetIP, edgeOnB))
	check("chain off: node egress (tun)", wantFrom(tun, internetIP, edgeOnB))

	for _, p := range []struct {
		proto string
		port  int
	}{{"socks5", gatewaySocks}, {"http", gatewayHTTP}} {
		cl.setChain(t, p.proto, p.port, gatewayPasswd)
		check(p.proto+" chain (socks)", wantFrom(socks, internetIP, gatewayIP))
		check(p.proto+" chain (tun)", wantFrom(tun, internetIP, gatewayIP))
		check(p.proto+" chain download 20MiB", download(socks, internetIP, 20))
		check(p.proto+" chain upload 8MiB (tun)", upload(tun, internetIP, 8))

		cl.setChain(t, p.proto, p.port, "wrong-password")
		body, err := fetch(viaSocks(10*time.Second), "http://"+internetIP+"/")
		if err == nil {
			t.Fatalf("=== FAIL: %s chain with wrong password must fail closed, got %q", p.proto, body)
		}
		t.Log(p.proto + " chain wrong password fails closed: ok")
	}

	// 规则文件：只有 45.0.0.3 走链式，其余走节点直接出网；运行中改文件即生效。
	cl.setChain(t, "socks5", gatewaySocks, gatewayPasswd)
	rules := "ip-cidr " + originIP + "/32 chain\ndefault vps\n"
	if err := os.WriteFile(filepath.Join(dir, "client-data", "routing_rules.txt"), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	ok := waitTrue(t, 30*time.Second, func() bool { return wantFrom(socks, internetIP, edgeOnB) == nil })
	if !ok {
		t.Fatalf("=== FAIL: routing rules not picked up\n%s", readFile(dir, "client.log"))
	}
	check("rule: listed target via chain", wantFrom(socks, originIP, gatewayIP))
	check("rule: listed target via chain (tun)", wantFrom(tun, originIP, gatewayIP))
	check("rule: other target via node", wantFrom(tun, internetIP, edgeOnB))

	_ = cl.cmd.Process.Signal(syscall.SIGTERM)
	_ = cl.cmd.Wait()
}

func checkHop(t *testing.T, dir string, check func(string, error)) {
	t.Helper()
	cl := startAeroClient(t, dir, "socks")
	socks := viaSocks(20 * time.Second)
	check("TCP via ingress->egress", wantFrom(socks, hopOriginIP, hopExitIP))
	udp := func() error {
		got, err := socksUDPEcho(hopOriginIP+":7", "ping-hop")
		if err == nil && !strings.HasPrefix(got, "echo:ping-hop from "+hopExitIP+":") {
			err = fmt.Errorf("unexpected reply %q", got)
		}
		return err
	}
	check("UDP via ingress->egress", udp())
	check("download 20MiB via hop", download(socks, hopOriginIP, 20))
	check("upload 8MiB via hop", upload(socks, hopOriginIP, 8))
	// 并发短连接：走入口到出口的共享连接
	errs := make(chan error, 50)
	for range 50 {
		go func() { errs <- wantFrom(viaSocks(20*time.Second), hopOriginIP, hopExitIP) }()
	}
	var firstErr error
	for range 50 {
		if err := <-errs; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	check("50 concurrent TCP via hop", firstErr)

	for _, label := range []string{"exit", "edge"} {
		_ = os.WriteFile(filepath.Join(dir, "restart-"+label), nil, 0o644)
		waitFile(t, filepath.Join(dir, "restarted-"+label), 60*time.Second)
		start := time.Now()
		ok := waitTrue(t, 20*time.Second, func() bool { return wantFrom(viaSocks(5*time.Second), hopOriginIP, hopExitIP) == nil })
		if !ok {
			check("TCP after "+label+" restart", wantFrom(socks, hopOriginIP, hopExitIP))
		}
		t.Logf("TCP after %s restart: ok (%.1fs)", label, time.Since(start).Seconds())
		check("UDP after "+label+" restart", udp())
	}
	_ = cl.cmd.Process.Signal(syscall.SIGTERM)
	_ = cl.cmd.Wait()
}
