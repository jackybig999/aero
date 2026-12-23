//go:build linux

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

// 中台端到端测试（ADR-0034 批次 0）：真实的中台、两个节点、客户端与模拟支付，全部在新的用户+网络命名空间里。
//
// 拓扑（命名空间 A 的 lo 上挂三个地址）：
//
//	[C 客户端 46.0.0.2] ── 46.0.0.1 [A 中台 47.0.0.3 / 节点1 47.0.0.1 / 节点2 47.0.0.2] 45.0.0.1 ── 45.0.0.2 [B “互联网”]
//
// 流程：注册用户 → 下单时选节点2 → 模拟支付 → 客户端用订单的订阅链接连接 → 续费时换到节点1（客户端自动跟过去）
// → 停掉节点1、用户换回节点2（客户端连不上后刷新订阅跟过去）→ 停用账户后被切断。
// 节点的登记直接写进中台的数据文件（本测试没有 SSH 安装）。不 import 任何 internal 包。
package e2e

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	midDomain   = "mid.example.test"
	midIP       = "47.0.0.3"
	midGateway  = "46.0.0.1"
	midClientIP = "46.0.0.2"
)

type midNode struct {
	id                                  int
	name, domain, ip, adminKey, feedKey string
	port                                int // 节点主端口；订阅里不带端口，客户端须自己按端口表找到（ADR-0034）
}

// url 返回节点上 path 的地址。
func (n *midNode) url(path string) string {
	return fmt.Sprintf("https://%s:%d%s", n.domain, n.port, path)
}

// TestMidE2E 是入口：编译程序后在新命名空间中重新执行自身（role=midroot）完成编排。
func TestMidE2E(t *testing.T) {
	switch os.Getenv(roleEnv) {
	case "":
	case "midroot":
		runMidRoot(t)
		return
	default:
		t.Skip("helper role")
	}
	if testing.Short() {
		t.Skip("end-to-end test skipped in -short mode")
	}
	for _, tool := range []string{"unshare", "ip", "mount"} {
		if _, err := exec.LookPath(tool); err != nil {
			envSkip(t, "%s not available", tool)
		}
	}
	dir := t.TempDir()
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	for _, c := range []string{"edge", "client", "sub"} {
		if pre := os.Getenv("AERO_E2E_BIN"); pre != "" {
			b, err := os.ReadFile(filepath.Join(pre, c))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, c), b, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		build := exec.Command("go", "build", "-o", filepath.Join(dir, c), "./cmd/"+c)
		build.Dir = root
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", c, err, out)
		}
	}
	cmd := exec.Command("unshare", "-rnmpf", "--mount-proc", os.Args[0], "-test.run=^TestMidE2E$", "-test.v", "-test.count=1", "-test.timeout=8m")
	cmd.Env = append(os.Environ(), roleEnv+"=midroot", dirEnv+"="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil && (bytes.Contains(out, []byte("Operation not permitted")) || bytes.Contains(out, []byte("unshare failed"))) {
		envSkip(t, "namespaces not permitted: %s", out)
	}
	if err != nil || !bytes.Contains(out, []byte("--- PASS: TestMidE2E")) {
		t.Fatalf("mid end-to-end run failed: %v ## %s\n%s", err, failureDigest(out), out)
	}
	t.Logf("\n%s", out)
}

// ---------------- 编排（命名空间 A：中台与两个节点） ----------------

func runMidRoot(t *testing.T) {
	dir := os.Getenv(dirEnv)
	nodes := []*midNode{
		{id: 1, name: "node-1", domain: "node1.example.test", ip: "47.0.0.1", port: 2083}, // 非 443：续费换到它
		{id: 2, name: "node-2", domain: "node2.example.test", ip: "47.0.0.2", port: 443},
	}
	must(t, "ip", "link", "set", "lo", "up")
	hosts := "127.0.0.1 localhost\n::1 localhost\n" + midIP + " " + midDomain + "\n"
	must(t, "ip", "addr", "add", midIP+"/32", "dev", "lo")
	for _, n := range nodes {
		n.adminKey, n.feedKey = hex.EncodeToString(randBytes(32)), hex.EncodeToString(randBytes(32))
		hosts += n.ip + " " + n.domain + "\n"
		must(t, "ip", "addr", "add", n.ip+"/32", "dev", "lo")
	}
	hostsFile, resolv := filepath.Join(dir, "hosts"), filepath.Join(dir, "resolv.conf")
	writeFile(t, hostsFile, []byte(hosts))
	writeFile(t, resolv, []byte("nameserver "+midIP+"\n")) // 没有 DNS 服务：名字只走 hosts
	must(t, "mount", "--bind", hostsFile, "/etc/hosts")
	must(t, "mount", "--bind", resolv, "/etc/resolv.conf")
	caFile, certFile, keyFile, roots := makeDomainCerts(t, dir, []string{midDomain, nodes[0].domain, nodes[1].domain})

	// B：“互联网”
	inet := startRole(t, "internet", nil)
	defer func() { _ = inet.Process.Kill(); _ = inet.Wait() }()
	must(t, "ip", "link", "add", "veth-ab", "type", "veth", "peer", "name", "veth-ba", "netns", fmt.Sprint(inet.Process.Pid))
	must(t, "ip", "addr", "add", edgeOnB+"/24", "dev", "veth-ab")
	must(t, "ip", "link", "set", "veth-ab", "up")
	waitFile(t, filepath.Join(dir, "internet-ready"), 20*time.Second)

	// 中台：节点登记预先写入数据目录
	midData := filepath.Join(dir, "mid-data")
	if err := os.MkdirAll(midData, 0o700); err != nil {
		t.Fatal(err)
	}
	vpsHosts, endpoints := map[string]any{}, []map[string]any{}
	for _, n := range nodes {
		vpsHosts[fmt.Sprint(n.id)] = map[string]any{"id": n.id, "name": n.name, "role": "edge", "ip": n.ip, "domain": n.domain, "status": "online"}
		sum := sha256.Sum256([]byte(n.feedKey))
		endpoints = append(endpoints, map[string]any{"vps_id": n.id, "name": n.name, "region": "AS0 e2e", "host": n.domain, "ip": n.ip,
			"port": n.port, "admin_key": n.adminKey, "installed": true, "feed_key_sha256": hex.EncodeToString(sum[:])})
	}
	writeJSONFile(t, filepath.Join(midData, "vps.json"), map[string]any{"next": len(nodes) + 1, "hosts": vpsHosts})
	writeJSONFile(t, filepath.Join(midData, "aero_endpoints.json"), map[string]any{"items": endpoints})

	adminPass := "Adm1n" + hex.EncodeToString(randBytes(12))
	mid := startProc(t, dir, "mid", []string{"SSL_CERT_FILE=" + caFile, "AERO_PAY_MOCK=1", "ADMIN_INIT_PASSWORD=" + adminPass},
		filepath.Join(dir, "sub"), "-host", midIP, "-port", "443", "-data", midData, "-tls-cert", certFile, "-tls-key", keyFile,
		"-feed-url", "https://"+midDomain+"/v1/edge/feed")
	defer stopProc(t, mid, "mid")
	api := &midAPI{t: t, dir: dir, c: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots}}}}
	if !waitTrue(t, 30*time.Second, func() bool {
		code, _ := api.raw(http.MethodGet, "https://"+midDomain+"/health", "", nil)
		return code == 200
	}) {
		t.Fatalf("mid did not start\n%s", readFile(dir, "mid.log"))
	}
	admin := api.login("admin", adminPass)
	var issuer struct {
		Issuers map[string]string `json:"token_issuers"`
	}
	api.call(http.MethodGet, "/api/v1/aero/token-issuer/", admin, nil, &issuer)

	// 两个节点：经 C4 拉取中台的账户状态；connect_ip 关闭（本测试只走代理路径，不碰 TUN 与 iptables）
	baseline := map[string]string{}
	edges := map[int]*exec.Cmd{}
	startNode := func(n *midNode) {
		edges[n.id] = startProc(t, dir, n.name, []string{"SSL_CERT_FILE=" + caFile}, filepath.Join(dir, "edge"), "-config", filepath.Join(dir, n.name+".json"))
		if !waitTrue(t, 30*time.Second, func() bool {
			code, _ := api.raw(http.MethodGet, n.url("/"), "", nil)
			return code != 0
		}) {
			t.Fatalf("%s did not start\n%s", n.name, readFile(dir, n.name+".log"))
		}
	}
	defer func() {
		for _, n := range nodes {
			if cmd := edges[n.id]; cmd != nil {
				stopProc(t, cmd, n.name)
			}
		}
	}()
	for _, n := range nodes {
		data := filepath.Join(dir, n.name)
		if out, err := exec.Command(filepath.Join(dir, "edge"), "admin", "init", "-data-dir", data).CombinedOutput(); err != nil {
			t.Fatalf("edge admin init: %v\n%s", err, out)
		}
		cfg := filepath.Join(dir, n.name+".json")
		writeJSONFile(t, cfg, map[string]any{"domain": n.domain, "advertise_host": n.domain, "listen": fmt.Sprintf("%s:%d", n.ip, n.port),
			"cert_file": certFile, "key_file": keyFile, "data_dir": data, "admin_key": n.adminKey, "connect_ip": false,
			"feed_url": "https://" + midDomain + "/v1/edge/feed", "feed_key": n.feedKey, "token_issuers": issuer.Issuers})
		startNode(n)
		baseline[n.domain] = api.probeNode(n, "") // 不带凭据的应答（伪装站）
	}

	// 用户注册、下单（选节点2）、模拟支付
	userPass := "Us3r" + hex.EncodeToString(randBytes(12))
	api.call(http.MethodPost, "/api/v1/users/", "", map[string]any{"username": "alice", "password": userPass, "email": "alice@example.test"}, nil)
	user := api.login("alice", userPass)
	api.call(http.MethodPost, "/api/v1/payment/accounts", admin, map[string]any{"channel": "creem", "display_name": "test", "enabled": true, "is_test": true}, nil)
	var plans struct {
		Results []struct {
			ID    int32 `json:"id"`
			Price int64 `json:"price_cents"`
		} `json:"results"`
	}
	api.call(http.MethodGet, "/api/v1/plans/", "", nil, &plans)
	if len(plans.Results) == 0 {
		t.Fatal("no plans")
	}
	var order struct {
		OrderNo string `json:"order_no"`
	}
	api.call(http.MethodPost, "/api/v1/orders/checkout/", user, map[string]any{"plan_id": plans.Results[0].ID, "channel": "creem", "assigned_nodes": []string{"node-2"}}, &order)
	api.call(http.MethodPost, "/api/v1/payments/mock/complete", admin,
		map[string]any{"order_no": order.OrderNo, "provider": "creem", "amount_cents": plans.Results[0].Price, "action": "pay"}, nil)

	var subs []struct {
		Slug string `json:"sub_slug"`
	}
	api.call(http.MethodGet, "/api/v1/user/subscriptions", user, nil, &subs)
	if len(subs) != 1 || subs[0].Slug == "" {
		t.Fatalf("after payment: subscriptions = %+v\n%s", subs, readFile(dir, "mid.log"))
	}
	subURL := "https://" + midDomain + "/sub/" + subs[0].Slug
	code, body := api.raw(http.MethodGet, subURL, "", nil)
	var doc struct {
		Servers []struct {
			Host    string `json:"host"`
			Address string `json:"address"`
			Token   string `json:"token"`
		} `json:"servers"`
	}
	if code != 200 || json.Unmarshal(body, &doc) != nil || len(doc.Servers) == 0 || doc.Servers[0].Token == "" {
		t.Fatalf("subscription: %d %s", code, body)
	}
	token := doc.Servers[0].Token
	listed := map[string]bool{}
	for _, s := range doc.Servers {
		listed[s.Host] = true
		if s.Address != s.Host || bytes.Contains(body, []byte("alt_ports")) {
			t.Errorf("订阅不应带端口: %s", body)
		}
	}
	if !listed[nodes[1].domain] {
		t.Fatalf("订阅里没有用户选的节点: %v", listed)
	}
	if len(listed) != 1 {
		t.Errorf("订阅应只列出下单时选的节点2: %v", listed)
	}

	// 两个节点都应用到含这个 token 的账户状态之后才能探测（否则会读到旧状态，未知 token 还会被计入封禁）
	for _, n := range nodes {
		api.waitFeedApplied(n, token)
	}
	accepts := func(n *midNode, tok string) bool { return api.probeNode(n, tok) != baseline[n.domain] }
	if !accepts(nodes[1], token) {
		t.Fatalf("节点2 不认已付款用户的 token\n%s", readFile(dir, nodes[1].name+".log"))
	}
	var adminSubs []struct {
		Token string `json:"sub_token"`
	}
	api.call(http.MethodGet, "/api/v1/user/subscriptions", admin, nil, &adminSubs)
	if len(adminSubs) == 0 || adminSubs[0].Token == "" {
		t.Fatal("管理员没有订阅 token")
	}
	adminToken := adminSubs[0].Token
	if accepts(nodes[0], token) {
		t.Error("未分配给该账户的节点1 接受了它的 token")
	} else {
		// 拒绝必须是“已知 token”（停用且保留哈希）：反复访问不能触发封禁。清空哈希会变成未知 token，5 次即封。
		for i := 0; i < 8; i++ {
			accepts(nodes[0], token)
		}
		if !accepts(nodes[0], adminToken) {
			t.Error("节点1 把未分配账户的 token 当成未知 token 计入了封禁")
		}
	}
	// 中台的推送是异步的：等一会儿看节点上有没有它推送的本地副本
	pushed := waitTrue(t, 8*time.Second, func() bool { return api.hasLocalUser(nodes[1], "alice") })
	if pushed {
		t.Error("节点上出现了中台推送的本地用户副本")
	}

	// C：客户端用订单的订阅链接连接
	client := startRole(t, "midclient", []string{"AERO_E2E_SUB=" + subURL, "AERO_E2E_CA=" + caFile})
	defer func() { _ = client.Process.Kill() }()
	must(t, "ip", "link", "add", "veth-ac", "type", "veth", "peer", "name", "veth-ca", "netns", fmt.Sprint(client.Process.Pid))
	must(t, "ip", "addr", "add", midGateway+"/24", "dev", "veth-ac")
	must(t, "ip", "link", "set", "veth-ac", "up")
	if !waitTrue(t, 90*time.Second, func() bool { _, err := os.Stat(filepath.Join(dir, "mid-connected")); return err == nil }) {
		t.Fatalf("client did not get through\n%s\n--- node-1 ---\n%s\n--- node-2 ---\n%s", readFile(dir, "role-midclient.log"),
			readFile(dir, "node-1.log"), readFile(dir, "node-2.log"))
	}

	// 续费时换机器：链接与 token 不变，旧节点拒绝，客户端按新订阅自动切到节点1
	api.call(http.MethodPost, "/api/v1/orders/checkout/", user, map[string]any{"plan_id": plans.Results[0].ID, "channel": "creem", "node_id": nodes[0].id}, &order)
	api.call(http.MethodPost, "/api/v1/payments/mock/complete", admin,
		map[string]any{"order_no": order.OrderNo, "provider": "creem", "amount_cents": plans.Results[0].Price, "action": "pay"}, nil)
	var after []struct {
		Slug string `json:"sub_slug"`
	}
	api.call(http.MethodGet, "/api/v1/user/subscriptions", user, nil, &after)
	if len(after) != 1 || after[0].Slug != subs[0].Slug {
		t.Fatalf("续费后订阅链接应不变: %+v", after)
	}
	if !waitTrue(t, 30*time.Second, func() bool { return accepts(nodes[0], token) && !accepts(nodes[1], token) }) {
		t.Fatalf("换节点后节点没有跟上分配\n%s\n%s", readFile(dir, "node-1.log"), readFile(dir, "node-2.log"))
	}
	writeFile(t, filepath.Join(dir, "mid-moved"), nil)
	if !waitTrue(t, 100*time.Second, func() bool { _, err := os.Stat(filepath.Join(dir, "mid-switched")); return err == nil }) {
		t.Fatalf("客户端没有切到新节点\n%s", readFile(dir, "midclient-app.log"))
	}

	// 节点故障后用户自助换节点：节点1 停掉，客户端连不上、刷新订阅，跟到节点2（不等每小时的定时刷新）
	// 直接杀掉（不等停机排空）：换节点要赶在客户端第一次因连不上而刷新订阅之前，否则要再等一分钟
	_ = edges[nodes[0].id].Process.Kill()
	_ = edges[nodes[0].id].Wait()
	delete(edges, nodes[0].id)
	api.call(http.MethodPost, "/api/v1/user/node/", user, map[string]any{"node_id": nodes[1].id}, nil)
	if !waitTrue(t, 30*time.Second, func() bool { return accepts(nodes[1], token) }) {
		t.Fatalf("换节点后节点2 没有跟上分配\n%s", readFile(dir, "node-2.log"))
	}
	writeFile(t, filepath.Join(dir, "mid-killed"), nil)
	if !waitTrue(t, 110*time.Second, func() bool { _, err := os.Stat(filepath.Join(dir, "mid-followed")); return err == nil }) {
		t.Fatalf("节点故障、用户换节点后客户端没有跟过去\n%s", readFile(dir, "midclient-app.log"))
	}
	startNode(nodes[0]) // 后面的停用检查还要用到它

	// 停用账户：节点经 C4 切断
	var me struct {
		ID int `json:"id"`
	}
	api.call(http.MethodGet, "/api/v1/auth/me/", user, nil, &me)
	api.call(http.MethodPatch, fmt.Sprintf("/api/v1/users/%d/", me.ID), admin, map[string]any{"status": false}, nil)
	if !waitTrue(t, 15*time.Second, func() bool { return !accepts(nodes[0], token) && !accepts(nodes[1], token) }) {
		t.Errorf("停用账户后节点仍接受它的 token")
	}
	// 停用账户的 token 应仍是“已知 token”，反复访问不得触发封禁。现状：停用账户时订阅记录一起停用，feed 丢掉
	// 订阅 token 的哈希，节点当成未知 token 计数。（这一步可能让节点1 封掉本机，之后不再用节点1。）
	for i := 0; i < 8; i++ {
		accepts(nodes[0], token)
	}
	if !accepts(nodes[0], adminToken) {
		t.Error("停用账户的 token 反复访问触发了节点封禁")
	}
	writeFile(t, filepath.Join(dir, "mid-disabled"), nil)
	done := make(chan error, 1)
	go func() { done <- client.Wait() }()
	select {
	case err := <-done:
		t.Logf("client role:\n%s", readFile(dir, "role-midclient.log"))
		if err != nil {
			t.Fatalf("client role failed: %v", err)
		}
	case <-time.After(90 * time.Second):
		_ = client.Process.Kill()
		t.Fatalf("client role timed out\n%s", readFile(dir, "role-midclient.log"))
	}
	// 客户端把节点主端口存进配置（node-1 在 2083，不论 QUIC 由哪个端口胜出）；443 的节点不留记录
	if got, want := readFile(dir, filepath.Join("client-data", "node_ports.json")), `{"node1.example.test":2083}`; got != want {
		t.Errorf("节点端口记录 = %q, want %q", got, want)
	}

	// 反向对照（放最后，会让节点2 封掉本机）：未知 token 反复访问后连合法 token 也被拒，证明上面的封禁检查有效。
	if !accepts(nodes[1], adminToken) {
		t.Fatal("节点2 不认管理员 token")
	}
	for i := 0; i < 8; i++ {
		accepts(nodes[1], "unknown-"+hex.EncodeToString(randBytes(16)))
	}
	if accepts(nodes[1], adminToken) {
		t.Error("反复使用未知 token 后节点2 没有封禁：封禁检查失效")
	}
}

// ---------------- 客户端角色（命名空间 C） ----------------

func roleMidClient(t *testing.T) {
	dir := os.Getenv(dirEnv)
	waitLink(t, "veth-ca")
	must(t, "ip", "link", "set", "lo", "up")
	must(t, "ip", "addr", "add", midClientIP+"/24", "dev", "veth-ca")
	must(t, "ip", "link", "set", "veth-ca", "up")
	must(t, "ip", "route", "add", "47.0.0.0/24", "via", midGateway) // 只能到中台与节点
	if c, err := net.DialTimeout("tcp", internetIP+":80", 2*time.Second); err == nil {
		c.Close()
		t.Fatal("client namespace can reach the internet directly; the test would prove nothing")
	}
	cl := startProc(t, dir, "midclient-app", []string{"SSL_CERT_FILE=" + os.Getenv("AERO_E2E_CA"), "AERO_DATA_DIR=" + filepath.Join(dir, "client-data"), "HOME=" + dir},
		filepath.Join(dir, "client"), "-headless", "-mode", "socks", "-listen", socksAddr, "-api", clientAPI, "-sub", os.Getenv("AERO_E2E_SUB"))
	defer func() { _ = cl.Process.Signal(syscall.SIGTERM); _ = cl.Wait() }()
	fail := func(format string, a ...any) {
		t.Helper()
		t.Fatalf(format+"\n--- client ---\n%s", append(a, readFile(dir, "midclient-app.log"))...)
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
	r, err := api.Do(req)
	if err != nil {
		fail("connect: %v", err)
	}
	r.Body.Close()
	if !waitTrue(t, 30*time.Second, func() bool { return clientConnected(api) }) {
		fail("client did not connect")
	}
	if body, err := socksHTTPGet(internetIP + ":80"); err != nil || !strings.Contains(body, "hello-e2e from "+edgeOnB) {
		fail("TCP through tunnel: %q %v", body, err)
	}
	t.Log("TCP through tunnel: ok")
	writeFile(t, filepath.Join(dir, "mid-connected"), nil)
	if !waitTrue(t, 90*time.Second, func() bool { _, err := os.Stat(filepath.Join(dir, "mid-moved")); return err == nil }) {
		fail("orchestrator did not move the account")
	}
	// 旧节点此时已拒绝本账户：流量能通就说明客户端换到了新节点
	if !waitTrue(t, 90*time.Second, func() bool {
		body, err := socksHTTPGet(internetIP + ":80")
		return err == nil && strings.Contains(body, "hello-e2e")
	}) {
		fail("traffic did not recover after the account moved to another node")
	}
	t.Log("client switched to the new node: ok")
	writeFile(t, filepath.Join(dir, "mid-switched"), nil)
	if !waitTrue(t, 60*time.Second, func() bool { _, err := os.Stat(filepath.Join(dir, "mid-killed")); return err == nil }) {
		fail("orchestrator did not stop the node")
	}
	// 此时节点1 已停：流量能通就说明客户端刷新了订阅、换到了节点2
	if !waitTrue(t, 100*time.Second, func() bool {
		body, err := socksHTTPGet(internetIP + ":80")
		return err == nil && strings.Contains(body, "hello-e2e")
	}) {
		fail("traffic did not recover after the node went down and the user switched")
	}
	t.Log("client followed the user's node switch after the node went down: ok")
	writeFile(t, filepath.Join(dir, "mid-followed"), nil)
	if !waitTrue(t, 60*time.Second, func() bool { _, err := os.Stat(filepath.Join(dir, "mid-disabled")); return err == nil }) {
		fail("orchestrator did not disable the account")
	}
	failures := 0 // 连续失败才算切断，单次瞬时错误不算
	if !waitTrue(t, 30*time.Second, func() bool {
		if _, err := socksHTTPGet(internetIP + ":80"); err != nil {
			failures++
		} else {
			failures = 0
		}
		return failures >= 5
	}) {
		fail("traffic still flows after the account was disabled")
	}
	t.Log("traffic stops after account disabled: ok")
}

// ---------------- 工具 ----------------

type midAPI struct {
	t   *testing.T
	dir string
	c   *http.Client
}

// raw 发一个请求；连接失败返回状态码 0。
func (a *midAPI) raw(method, url, token string, body any) (int, []byte) {
	a.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			a.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		a.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := a.c.Do(req)
	if err != nil {
		return 0, []byte(err.Error())
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, []byte(err.Error())
	}
	return resp.StatusCode, out
}

// call 调中台接口（{code,data} 包装），非 200 即失败。
func (a *midAPI) call(method, path, token string, body, data any) {
	a.t.Helper()
	code, out := a.raw(method, "https://"+midDomain+path, token, body)
	if code != 200 && code != 201 {
		a.t.Fatalf("%s %s: %d %s\n%s", method, path, code, out, readFile(a.dir, "mid.log"))
	}
	if data == nil {
		return
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(out, &env); err != nil {
		a.t.Fatalf("%s %s: %v %s", method, path, err, out)
	}
	if err := json.Unmarshal(env.Data, data); err != nil {
		a.t.Fatalf("%s %s: %v %s", method, path, err, out)
	}
}

func (a *midAPI) login(user, pass string) string {
	a.t.Helper()
	var d struct {
		Token string `json:"token"`
	}
	a.call(http.MethodPost, "/api/v1/auth/login/", "", map[string]any{"username": user, "password": pass}, &d)
	if d.Token == "" {
		a.t.Fatalf("login %s: empty token", user)
	}
	return d.Token
}

// probeNode 取节点的直连名单：只有节点认可的 token 能取到，否则与匿名访问一样返回伪装站。
func (a *midAPI) probeNode(n *midNode, token string) string {
	a.t.Helper()
	code, body := a.raw(http.MethodGet, n.url("/api/v1/geodata/direct"), token, nil)
	if code == 0 {
		a.t.Fatalf("probe %s: %s", n.domain, body)
	}
	sum := sha256.Sum256(body)
	return fmt.Sprintf("%d %x", code, sum[:8])
}

func (a *midAPI) nodeUsers(n *midNode, owner string) []string {
	a.t.Helper()
	code, body := a.raw(http.MethodGet, n.url("/admin/v1/users?owner="+owner), n.adminKey, nil)
	var list struct {
		Items []struct {
			Owner    string `json:"owner"`
			Username string `json:"username"`
			Status   string `json:"status"`
		} `json:"items"`
	}
	if code != 200 || json.Unmarshal(body, &list) != nil { // 读不到不能当成“没有用户”
		a.t.Fatalf("%s users: %d %s", n.name, code, body)
	}
	out := []string{}
	for _, u := range list.Items {
		if u.Owner == owner {
			out = append(out, u.Username)
		}
	}
	return out
}

// midFeedRev 以该节点的 feed_key 读中台 feed，返回含 token 哈希的条目的 rev；还没有返回 0。
func (a *midAPI) midFeedRev(n *midNode, token string) int64 {
	a.t.Helper()
	code, body := a.raw(http.MethodGet, "https://"+midDomain+"/v1/edge/feed?since=0", n.feedKey, nil)
	var env struct {
		Payload string `json:"payload"`
	}
	if code != 200 || json.Unmarshal(body, &env) != nil {
		a.t.Fatalf("mid feed: %d %s", code, body)
	}
	raw, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		a.t.Fatal(err)
	}
	var p struct {
		Entries []struct {
			Rev    int64    `json:"rev"`
			Tokens []string `json:"token_sha256"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		a.t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(token))
	for _, e := range p.Entries {
		if slices.Contains(e.Tokens, hex.EncodeToString(sum[:])) {
			return e.Rev
		}
	}
	return 0
}

// waitFeedApplied 等节点应用到含 token 的账户状态：先等中台该条目的 rev 稳定 1 秒，再等节点游标追上。
func (a *midAPI) waitFeedApplied(n *midNode, token string) {
	a.t.Helper()
	var rev int64
	var since time.Time
	if !waitTrue(a.t, 30*time.Second, func() bool {
		if r := a.midFeedRev(n, token); r != rev {
			rev, since = r, time.Now()
		}
		return rev > 0 && time.Since(since) >= time.Second
	}) {
		a.t.Fatalf("中台 feed 里没有这个 token\n%s", readFile(a.dir, "mid.log"))
	}
	if !waitTrue(a.t, 30*time.Second, func() bool {
		code, body := a.raw(http.MethodGet, n.url("/admin/v1/status"), n.adminKey, nil)
		var st struct {
			FeedRev int64 `json:"feed_rev"`
		}
		return code == 200 && json.Unmarshal(body, &st) == nil && st.FeedRev >= rev
	}) {
		a.t.Fatalf("%s 没有应用到 rev %d\n%s", n.name, rev, readFile(a.dir, n.name+".log"))
	}
}

func (a *midAPI) hasLocalUser(n *midNode, name string) bool {
	for _, u := range a.nodeUsers(n, "local") {
		if strings.HasPrefix(u, name) {
			return true
		}
	}
	return false
}

func startProc(t *testing.T, dir, name string, env []string, bin string, args ...string) *exec.Cmd {
	t.Helper()
	logf, err := os.OpenFile(filepath.Join(dir, name+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	return cmd
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, b)
}

// makeDomainCerts 签一张含全部域名的测试证书（测试 CA，经 SSL_CERT_FILE 交给各进程）。
func makeDomainCerts(t *testing.T, dir string, domains []string) (caFile, certFile, keyFile string, roots *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "AERO e2e CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: domains[0]}, DNSNames: domains,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile, certFile, keyFile = filepath.Join(dir, "ca.pem"), filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	writeFile(t, caFile, caPEM)
	writeFile(t, certFile, append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), caPEM...))
	writeFile(t, keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
	roots = x509.NewCertPool()
	roots.AddCert(ca)
	return caFile, certFile, keyFile, roots
}
