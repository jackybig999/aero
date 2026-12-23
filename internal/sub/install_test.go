// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fakeGitHub 让官方源查询落到本地：只有 tag 这一个版本发布过。
func fakeGitHub(t *testing.T, tag string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/jackybig999/aero/releases/tags/"+tag {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"tag_name":"` + tag + `","assets":[{"name":"edge_linux_amd64","browser_download_url":"https://example.com/edge"}]}`))
	}))
	prev := githubAPIBase
	githubAPIBase = srv.URL
	resetSourceCache := func() {
		cachedSourceMu.Lock()
		cachedSourceStatus, cachedSourceTime = SourceStatus{}, time.Time{}
		cachedSourceMu.Unlock()
	}
	resetSourceCache()
	t.Cleanup(func() { githubAPIBase = prev; resetSourceCache(); srv.Close() })
}

// 节点装与中台同版本：中台版本没发布时明确失败，不退回到 latest。
func TestReleaseSourceUsesMidVersion(t *testing.T) {
	fakeGitHub(t, "v9.9.9")
	if src := releaseSource("9.9.9"); !src.HasSource || src.ReleaseTag != "v9.9.9" {
		t.Fatalf("published version: %+v", src)
	}
	if src := releaseSource("9.9.10"); src.HasSource || !strings.Contains(src.Prompt, "v9.9.10") {
		t.Fatalf("unpublished version: %+v", src)
	}
	if src := releaseSource(""); src.HasSource {
		t.Fatalf("empty version: %+v", src)
	}
}

// fakeSSHNode 是只回放命令结果的 SSH 节点：记录收到的每条命令与标准输入。
type fakeSSHNode struct {
	mu     sync.Mutex
	cmds   []string
	inputs map[string]string // 命令 → 标准输入
	run    func(cmd, stdin string) (string, int)
	port   int
}

func (n *fakeSSHNode) ran(part string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := 0
	for _, cmd := range n.cmds {
		if strings.Contains(cmd, part) {
			c++
		}
	}
	return c
}

func (n *fakeSSHNode) input(part string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	for cmd, in := range n.inputs {
		if strings.Contains(cmd, part) {
			return in
		}
	}
	return ""
}

func newFakeSSHNode(t *testing.T, run func(cmd, stdin string) (string, int)) *fakeSSHNode {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n := &fakeSSHNode{run: run, inputs: map[string]string{}, port: l.Addr().(*net.TCPAddr).Port}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				n.serve(c, cfg)
			}()
		}
	}()
	// 指纹库是进程全局的：系统复用端口时，不能让上一个假节点的指纹留着
	forget := func() { _ = sshHostKeys.Forget("127.0.0.1", n.port) }
	forget()
	t.Cleanup(func() { _ = l.Close(); wg.Wait(); forget() })
	return n
}

func (n *fakeSSHNode) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		for req := range creqs {
			var exec struct{ Command string }
			if req.Type != "exec" || ssh.Unmarshal(req.Payload, &exec) != nil {
				_ = req.Reply(false, nil)
				continue
			}
			_ = req.Reply(true, nil)
			in, _ := io.ReadAll(ch)
			n.mu.Lock()
			n.cmds = append(n.cmds, exec.Command)
			n.inputs[exec.Command] = string(in)
			n.mu.Unlock()
			out, code := n.run(exec.Command, string(in))
			_, _ = io.WriteString(ch, out)
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
			_ = ch.Close()
		}
	}
}

// installHarness 搭一套安装流水线：假 SSH 节点、VPS 与端点库、本地官方源、固定 DNS。
type installHarness struct {
	svc  *VPSService
	node *fakeSSHNode
	vps  uint64
}

func newInstallHarness(t *testing.T, run func(cmd, stdin string) (string, int)) *installHarness {
	t.Helper()
	dir := t.TempDir()
	box, err := NewSecretBox(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewFileVPSStore(filepath.Join(dir, "vps.json"), box)
	if err != nil {
		t.Fatal(err)
	}
	eps, err := NewEndpointStore(filepath.Join(dir, "eps.json"))
	if err != nil {
		t.Fatal(err)
	}
	node := newFakeSSHNode(t, run)
	h, err := store.Create(CreateVPSParams{Name: "n1", IP: "127.0.0.1", Domain: "example.com", SSHPort: node.port, SSHUsername: "root", SSHPassword: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewVPSService(store, box, eps)
	svc.SetVersion("9.9.9")
	if err := svc.SetFeedURL("https://mid.example.com/v1/edge/feed"); err != nil {
		t.Fatal(err)
	}
	fakeGitHub(t, "v9.9.9")
	stubResolve(t, "127.0.0.1")
	return &installHarness{svc: svc, node: node, vps: h.ID}
}

func stubResolve(t *testing.T, ips ...string) {
	t.Helper()
	prev := resolveDomain
	resolveDomain = func(context.Context, string) ([]string, error) {
		if len(ips) == 0 {
			return nil, errors.New("no such host")
		}
		return ips, nil
	}
	t.Cleanup(func() { resolveDomain = prev })
}

func (h *installHarness) install(port int) *DeployTask {
	task := globalTaskManager.CreateTask("install", h.vps, "n1", DefaultInstallSteps())
	RunInstallTask(task.ID, h.vps, port, h.svc)
	got, _ := globalTaskManager.Get(task.ID)
	return got
}

func stepOf(t *testing.T, task *DeployTask, key string) DeployStep {
	t.Helper()
	for _, s := range task.Steps {
		if s.Key == key {
			return s
		}
	}
	t.Fatalf("no step %q in %+v", key, task.Steps)
	return DeployStep{}
}

func TestCheckDomainPointsTo(t *testing.T) {
	for _, c := range []struct {
		name     string
		resolved []string
		ok       bool
		want     string
	}{
		{"match", []string{"198.51.100.7"}, true, ""},
		{"unresolved", nil, false, "解析不到"},
		{"other ip", []string{"203.0.113.9"}, false, "不一致"},
		{"extra record", []string{"198.51.100.7", "203.0.113.9"}, false, "不一致"},
		{"cloudflare proxy", []string{"104.16.0.1"}, false, "橙云"},
		{"dual stack compares A only", []string{"198.51.100.7", "2001:db8::7"}, true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubResolve(t, c.resolved...)
			err := checkDomainPointsTo(context.Background(), "example.com", "198.51.100.7")
			if (err == nil) != c.ok || (err != nil && !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("err = %v, want ok=%v containing %q", err, c.ok, c.want)
			}
		})
	}
}

func TestPreflightVerdict(t *testing.T) {
	ready := map[string]string{"UID": "0", "HAS_socat": "yes", "HAS_crontab": "yes", "PORT80": "free", "ACME": "no"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range ready {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for _, c := range []struct {
		name  string
		kv    map[string]string
		email string
		want  []string // 空 = 放行
	}{
		{"can issue", ready, "a@example.com", nil},
		{"not root", with("UID", "1000"), "a@example.com", []string{"root"}},
		{"old node binary", with("EDGE", "yes", "EDGE_VERSION", "1.4.9", "CERT_FILES", "yes"), "a@example.com", []string{"版本过旧"}},
		{"current node binary", with("EDGE", "yes", "EDGE_VERSION", "1.10.0", "CERT_FILES", "yes"), "", nil},
		{"has cert, nothing else needed", with("CERT_FILES", "yes", "PORT80", "busy", "HAS_socat", "no"), "", nil},
		{"all missing listed at once", with("PORT80", "busy", "HAS_socat", "no", "HAS_crontab", "no"), "", []string{"邮箱", "80 端口", "socat", "crontab"}},
		{"acme installed needs no crontab", with("ACME", "yes", "HAS_crontab", "no"), "a@example.com", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := preflightVerdict(c.kv, c.email)
			if (err == nil) != (len(c.want) == 0) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("reason %q lacks %q", err.Error(), w)
				}
			}
		})
	}
}

// 安装前检查不过：任务失败带原因，节点上除了读取环境什么都没做，中台也不登记该节点。
func TestInstallStopsAtPreflight(t *testing.T) {
	h := newInstallHarness(t, func(cmd, _ string) (string, int) {
		return "UID=0\nHAS_socat=no\nHAS_crontab=yes\nPORT80=busy\nACME=no\n", 0
	})
	task := h.install(0)
	step := stepOf(t, task, "preflight")
	if task.Status != "failed" || step.Status != "failed" || !strings.Contains(task.Error, "socat") {
		t.Fatalf("task=%s step=%s err=%q", task.Status, step.Status, task.Error)
	}
	if h.node.ran("edge-install.sh") != 0 || h.node.ran("config set") != 0 {
		t.Fatalf("node was modified: %q", h.node.cmds)
	}
	if _, ok := h.svc.eps.Get(h.vps); ok {
		t.Fatal("endpoint registered for a failed preflight")
	}

	// 域名不指向该 IP：连节点环境都不必读
	stubResolve(t, "203.0.113.9")
	before := h.node.ran("id -u")
	if task := h.install(0); task.Status != "failed" || !strings.Contains(task.Error, "不一致") {
		t.Fatalf("dns mismatch: %s %q", task.Status, task.Error)
	}
	if h.node.ran("id -u") != before {
		t.Fatal("node probed although DNS check failed")
	}
}

// 节点没有证书：经节点的 aero cert 非交互签发并复核；失败原因取签发输出（去掉颜色码）。
func TestEnsureNodeCert(t *testing.T) {
	for _, c := range []struct {
		name, email string
		issueExit   int
		ok          bool
		want        string
		issued      int
	}{
		{"issues", "ops@example.com", 0, true, "签发", 1},
		{"issue fails", "ops@example.com", 1, false, "签发失败：检查 DNS", 1},
		{"no email", "", 0, false, "证书邮箱", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			var issued atomic.Bool
			node := newFakeSSHNode(t, func(cmd, _ string) (string, int) {
				if strings.Contains(cmd, "config ") {
					return "", 0
				}
				if strings.Contains(cmd, "check-cert") {
					if issued.Load() {
						return "CERT_DOMAIN=example.com\nCERT_FOUND=yes\n", 0
					}
					return "CERT_DOMAIN=example.com\nCERT_FOUND=no\n", 0
				}
				if c.issueExit != 0 {
					return "\x1b[31m签发失败：检查 DNS 是否指向本机\x1b[0m\n", c.issueExit
				}
				issued.Store(true)
				return "证书已签发\n", 0
			})
			svc := NewVPSService(nil, nil, nil)
			if err := svc.SetACMEEmail(c.email); err != nil {
				t.Fatal(err)
			}
			client, err := dialSSH(SSHCredentials{Host: "127.0.0.1", Port: node.port, Password: "pw"}, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			detail, err := svc.ensureNodeCert(client, "example.com")
			got := detail
			if err != nil {
				got = err.Error()
			}
			if (err == nil) != c.ok || !strings.Contains(got, c.want) || strings.Contains(got, "\x1b") {
				t.Fatalf("detail=%q err=%v", detail, err)
			}
			if n := node.ran("AERO_YES=1 AERO_EMAIL='ops@example.com' /usr/local/bin/aero cert"); n != c.issued {
				t.Fatalf("aero cert ran %d times, want %d: %q", n, c.issued, node.cmds)
			}
		})
	}
}

func TestSetACMEEmailRejectsShellMetacharacters(t *testing.T) {
	svc := NewVPSService(nil, nil, nil)
	for _, bad := range []string{"a'b@example.com", "a@example.com; reboot", "-o@example.com", "a@", "a b@example.com", "a@example.com\nX=1"} {
		if svc.SetACMEEmail(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := svc.SetACMEEmail("first.last+aero@mail.example.com"); err != nil {
		t.Fatal(err)
	}
}

// fakeEdgeNode 是一台能走完安装流水线的假节点：SSH 回放命令结果，C13 回状态与计量开关。
type fakeEdgeNode struct {
	*installHarness
	checkFails atomic.Bool
	usageOn    atomic.Bool
	port       int
	feedKey    atomic.Value // 节点配置里写入的 feed_key
	status     func() map[string]any

	noCert     atomic.Bool // 节点上没有覆盖域名的证书
	issueFails atomic.Bool // aero cert 签发失败
	certFile   atomic.Bool // edge.json 配了显式 cert_file
	installed  atomic.Bool // 跑过安装脚本且写过配置
}

const fakeNodeClock = int64(1_900_000_000) // 节点时钟（date +%s）

func newFakeEdgeNode(t *testing.T) *fakeEdgeNode {
	t.Helper()
	f := &fakeEdgeNode{}
	ep := fakeEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/admin/v1/status":
			_ = json.NewEncoder(w).Encode(f.status())
		case "/admin/v1/usage-api":
			f.usageOn.Store(true)
			_, _ = w.Write([]byte(`{"enabled":true,"node_id":"n","metering_key":"mk"}`))
		default:
			http.NotFound(w, r)
		}
	})
	f.port = ep.Port
	f.status = func() map[string]any {
		return map[string]any{"version": "9.9.9", "ready": true, "listen_ports": []int{f.port}, "usage_api": f.usageOn.Load(),
			"feed_enabled": true, "feed_last_ok": fakeNodeClock + 1}
	}
	prevWait, prevPoll := accountsWait, accountsPoll
	accountsWait, accountsPoll = 300*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { accountsWait, accountsPoll = prevWait, prevPoll })
	f.installHarness = newInstallHarness(t, func(cmd, stdin string) (string, int) {
		switch {
		case strings.Contains(cmd, "id -u"):
			out := "UID=0\nHAS_socat=yes\nHAS_crontab=yes\nPORT80=free\n"
			if !f.noCert.Load() || f.certFile.Load() {
				out += "CERT_FILES=yes\n"
			}
			if f.installed.Load() {
				out += "EDGE=yes\nEDGE_VERSION=2.2.5\n"
			}
			return out, 0
		case strings.Contains(cmd, "edge-install.sh"):
			// 与 deploy/edge-install.sh 一致：已装节点先检查，不过就还原并失败
			if f.installed.Load() && f.noCert.Load() && !f.certFile.Load() {
				return "FAIL cert         没有证书\n新版本的检查未通过，已还原旧版本\n", 1
			}
		case strings.Contains(cmd, "config get cert_file"):
			if f.certFile.Load() {
				return "/etc/custom/fullchain.pem\n", 0
			}
			return "\n", 0
		case strings.Contains(cmd, "config set admin_key"):
			f.installed.Store(true)
		case strings.Contains(cmd, "config set feed_key"):
			f.feedKey.Store(stdin)
		case strings.Contains(cmd, "check-cert"):
			if f.noCert.Load() {
				return "CERT_FOUND=no\n", 0
			}
			return "CERT_FOUND=yes\n", 0
		case strings.Contains(cmd, "/usr/local/bin/aero cert"):
			if f.issueFails.Load() {
				return "签发失败：80 端口从公网不通\n", 1
			}
			f.noCert.Store(false)
		case strings.Contains(cmd, "aero-edge check "):
			if f.checkFails.Load() {
				return "OK   config       ok\nFAIL port         443 被占用\n", 1
			}
			return "OK   config       ok\n", 0
		case strings.Contains(cmd, "systemctl enable"):
			return "STARTED\n", 0
		case strings.Contains(cmd, "date +%s"):
			return strconv.FormatInt(fakeNodeClock, 10) + "\n", 0
		}
		return "", 0
	})
	return f
}

// 检查不过：任务失败并写明 FAIL 项，节点不算已安装；处理后重试成功，沿用管理密钥并开启计量。
func TestInstallFailedCheckIsReportedAndRetryable(t *testing.T) {
	f := newFakeEdgeNode(t)
	f.checkFails.Store(true)
	task := f.install(f.port)
	if task.Status != "failed" || stepOf(t, task, "verify_health").Status != "failed" || !strings.Contains(task.Error, "443 被占用") {
		t.Fatalf("task=%s err=%q", task.Status, task.Error)
	}
	first, ok := f.svc.eps.Get(f.vps)
	if !ok || first.Installed || len(first.AdminKey) < 32 || first.FeedKeyHash != "" || f.node.ran("config set feed_key") != 0 {
		t.Fatalf("endpoint after failed check: %+v", first)
	}
	if f.usageOn.Load() {
		t.Fatal("usage api enabled although the node never started")
	}

	f.checkFails.Store(false)
	task = f.install(0)
	if task.Status != "success" {
		t.Fatalf("retry: %s %q %v", task.Status, task.Error, task.Logs)
	}
	got, _ := f.svc.eps.Get(f.vps)
	if !got.Installed || got.AdminKey != first.AdminKey || got.Port != f.port || got.MeteringKey != "mk" || got.Version != "9.9.9" {
		t.Fatalf("endpoint after retry: %+v", got)
	}

	// 已装好的节点升级时检查不过：任务失败，但仍记为已安装（否则它的账户会被迁走），
	// 节点上正在运行的进程用的旧 feed_key 仍然有效，这次指定的端口也不记进登记
	if got.FeedKeyHash == "" || got.FeedKeyHash != sha256Hex(f.feedKey.Load().(string)) {
		t.Fatal("feed key hash does not match the key written to the node")
	}
	wrote := f.node.ran("config set feed_key")
	f.checkFails.Store(true)
	if task := f.install(2083); task.Status != "failed" {
		t.Fatalf("upgrade: %s", task.Status)
	}
	after, _ := f.svc.eps.Get(f.vps)
	if !after.Installed || after.MeteringKey != "mk" || after.Port != f.port || after.FeedKeyHash != got.FeedKeyHash {
		t.Fatalf("endpoint after failed upgrade: %+v", after)
	}
	if f.node.ran("config set feed_key") != wrote {
		t.Fatal("feed key rewritten although the node never restarted")
	}
}

// 首装时签发失败，处理后重试：节点上已有程序和配置，须先备好证书再跑安装脚本。
func TestInstallRetryAfterCertFailure(t *testing.T) {
	f := newFakeEdgeNode(t)
	if err := f.svc.SetACMEEmail("ops@example.com"); err != nil {
		t.Fatal(err)
	}
	f.noCert.Store(true)
	f.issueFails.Store(true)
	task := f.install(f.port)
	if task.Status != "failed" || stepOf(t, task, "node_cert").Status != "failed" || !strings.Contains(task.Error, "80 端口从公网不通") {
		t.Fatalf("first: %s %q", task.Status, task.Error)
	}
	f.issueFails.Store(false)
	if task = f.install(0); task.Status != "success" {
		t.Fatalf("retry: %q %v", task.Error, task.Logs)
	}
	allStepsSucceeded(t, task)
}

// 节点用显式 cert_file：不要求邮箱、不代签。
func TestInstallKeepsExplicitCertificate(t *testing.T) {
	f := newFakeEdgeNode(t)
	f.installed.Store(true)
	f.certFile.Store(true)
	f.noCert.Store(true)
	task := f.install(f.port)
	if task.Status != "success" || f.node.ran("/usr/local/bin/aero cert") != 0 {
		t.Fatalf("task=%s err=%q cmds=%q", task.Status, task.Error, f.node.cmds)
	}
}

// 刷新节点期间别处换了 C4 密钥哈希：刷新只写端口、版本、计量字段，不能用旧快照盖回去。
func TestRefreshEndpointKeepsConcurrentFeedKey(t *testing.T) {
	f := newFakeEdgeNode(t)
	if task := f.install(f.port); task.Status != "success" {
		t.Fatalf("install: %q", task.Error)
	}
	base := f.status
	f.status = func() map[string]any {
		if _, _, err := f.svc.eps.Modify(f.vps, func(ep *EndpointInfo) { ep.FeedKeyHash = "rotated" }); err != nil {
			t.Error(err)
		}
		return base()
	}
	got, err := f.svc.RefreshEndpoint(context.Background(), f.vps)
	if err != nil || got.FeedKeyHash != "rotated" {
		t.Fatalf("got %+v err %v", got, err)
	}
}

// 验收：节点要在本次启动之后从中台拉到账户数据；重启后读回的旧时间戳不算。
func TestInstallRequiresFreshAccountFeed(t *testing.T) {
	for _, c := range []struct {
		name    string
		enabled bool
		lastOK  int64
		want    string // 空 = 成功
	}{
		{"pulled after restart", true, fakeNodeClock, ""},
		{"stale value from before restart", true, fakeNodeClock - 60, "还没有从中台成功拉到"},
		{"never pulled", true, 0, "还没有从中台成功拉到"},
		{"feed not enabled", false, 0, "没有开启账户拉取"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeEdgeNode(t)
			base := f.status
			f.status = func() map[string]any {
				m := base()
				m["feed_enabled"], m["feed_last_ok"] = c.enabled, c.lastOK
				return m
			}
			task := f.install(f.port)
			step := stepOf(t, task, "verify_accounts")
			if c.want == "" {
				if task.Status != "success" {
					t.Fatalf("task=%s err=%q", task.Status, task.Error)
				}
				allStepsSucceeded(t, task)
				return
			}
			if task.Status != "failed" || step.Status != "failed" || !strings.Contains(task.Error, c.want) {
				t.Fatalf("task=%s step=%s err=%q, want %q", task.Status, step.Status, task.Error, c.want)
			}
			if h := stepOf(t, task, "verify_health"); h.Status != "success" {
				t.Errorf("verify_health = %q although the service started", h.Status)
			}
		})
	}
}

// 添加 VPS 即自动安装；安装进行中不许删除该 VPS。
func TestCreateVPSStartsInstall(t *testing.T) {
	f := newFakeEdgeNode(t)
	release := make(chan struct{})
	base := f.node.run
	f.node.run = func(cmd, stdin string) (string, int) {
		if strings.Contains(cmd, "edge-install.sh") {
			<-release
		}
		return base(cmd, stdin)
	}
	if err := f.svc.Delete(f.vps); err != nil {
		t.Fatal(err)
	}
	f.svc.SetAutoInstall(true)
	h, err := f.svc.Create(CreateVPSParams{Name: "n2", IP: "127.0.0.1", Domain: "example.com", SSHPort: f.node.port, SSHUsername: "root", SSHPassword: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	taskFor := func() *DeployTask {
		for _, task := range globalTaskManager.List() {
			if task.Kind == "install" && task.VPSID == h.ID && task.VPSName == "n2" {
				return task
			}
		}
		return nil
	}
	task := taskFor()
	if task == nil {
		t.Fatal("no install task after adding a VPS")
	}
	if err := f.svc.Delete(h.ID); !errors.Is(err, errVPSBusy) {
		t.Fatalf("delete during install: %v", err)
	}
	if err := f.svc.UpdateDomain(h.ID, "other.example.com"); !errors.Is(err, errVPSBusy) {
		t.Fatalf("domain change during install: %v", err)
	}
	if _, err := f.svc.StartInstall(h.ID, 0, "n2"); !errors.Is(err, errVPSBusy) {
		t.Fatalf("second install: %v", err)
	}
	close(release)
	deadline := time.Now().Add(10 * time.Second)
	for task = taskFor(); task.Status != "success" && task.Status != "failed"; task = taskFor() {
		if time.Now().After(deadline) {
			t.Fatalf("install did not finish: %+v", task)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if task.Status != "success" {
		t.Fatalf("auto install: %q %v", task.Error, task.Logs)
	}
	// 任务结束后锁要释放
	for f.svc.Delete(h.ID) != nil {
		if time.Now().After(deadline) {
			t.Fatal("VPS still locked after install finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// allStepsSucceeded：任务成功时步骤条上不能留着“等待中”或“执行中”。
func allStepsSucceeded(t *testing.T, task *DeployTask) {
	t.Helper()
	for _, s := range task.Steps {
		if s.Status != "success" {
			t.Errorf("step %s is %q after a successful install", s.Key, s.Status)
		}
	}
}

// 节点上执行的脚本只在真机上跑，这里至少保证 shell 语法正确。
func TestNodeShellScriptsParse(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	if out, err := exec.Command(sh, "-n", "-c", nodePreflightScript).CombinedOutput(); err != nil {
		t.Fatalf("preflight script: %v %s", err, out)
	}
}
