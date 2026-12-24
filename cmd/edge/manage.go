// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

// 节点的安装与运维命令：程序自己安装、升级、卸载，不再有安装脚本。
// 这些都是 root 手工执行（或中台经 SSH 执行）的一次性子命令；常驻服务进程不做任何安装动作。

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	"time"

	"github.com/aero-protocol/aero/internal/edge"
)

const (
	binPath    = "/usr/local/bin/aero-edge"
	aliasPath  = "/usr/local/bin/aero"
	legacyLib  = "/usr/local/lib/aero" // 旧版卸载脚本所在目录
	unitPath   = "/etc/systemd/system/aero-edge.service"
	configPath = "/etc/aero/edge.json"
	dataPath   = "/var/lib/aero"
	acmePath   = "/root/.acme.sh/acme.sh"
	serviceID  = "aero-edge"
)

const unitText = `[Unit]
Description=AERO Edge Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/aero-edge -config /etc/aero/edge.json
# 退出（含崩溃）后还原宿主：删除 edge 自己的转发规则、还原 ip_forward（ADR-0012）
ExecStopPost=/usr/local/bin/aero-edge cleanup-host -config /etc/aero/edge.json
Restart=always
RestartSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
`

const helpText = `AERO 节点命令（aero 与 aero-edge 是同一个程序）
  aero                    功能菜单
  aero setup              配置向导：域名、证书、管理密钥、控制台账号，检查通过后启动
  aero status             服务状态、检查结果、控制台地址
  aero start|stop|restart|logs
  aero update [版本]      升级（或退回指定版本）
  aero uninstall [--purge]
  aero cert               证书：没有时可安装官方 acme.sh 并签发
  aero domain|port [值]   改域名或主端口
  aero key                换管理密钥
  aero tunnel on|off      全局隧道（CONNECT-IP）
  aero cc lossy|cubic     拥塞控制
  aero bw [measure|off|N] 节点出口带宽
  aero warp on|off        出站是否全部走本机 WARP
  aero info | net         节点地址与控制台链接 | TUN 与转发规则
  aero config get|set …   其他配置项
  aero admin init|passwd|rename|show
  aero check
`

var (
	semver   = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	emailRe  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._%+-]*@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)
	errUsage = errors.New("用法错误")
)

// manager 把对宿主的访问集中起来，测试时换掉。
type manager struct {
	root      string // 测试时的文件根目录；生产为空
	run       func(env []string, name string, args ...string) (string, error)
	attach    func(env []string, name string, args ...string) error // 接着当前终端运行
	in        *bufio.Reader
	out       io.Writer
	tty       bool
	getenv    func(string) string
	releases  string // 发布下载地址前缀
	latestAPI string
	client    *http.Client
	pause     time.Duration
	self      string
	port80    func() bool // 80 端口是否空闲
	// writeConfig 在进程内写一项配置，用于不能出现在命令行里的值
	writeConfig func(key, value string) error
}

// isTerminal 报告 f 是不是有人在用的终端。/dev/null 也是字符设备（远程安装用 </dev/null 调用），须排除。
func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(st, null)
}

func newManager() *manager {
	self, err := os.Executable()
	if err != nil {
		self = os.Args[0]
	}
	m := &manager{
		run: func(env []string, name string, args ...string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Env = append(os.Environ(), env...)
			out, err := cmd.CombinedOutput()
			return string(out), err
		},
		attach: func(env []string, name string, args ...string) error {
			cmd := exec.Command(name, args...)
			cmd.Env = append(os.Environ(), env...)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			return cmd.Run()
		},
		in:        bufio.NewReader(os.Stdin),
		out:       os.Stdout,
		tty:       isTerminal(os.Stdin),
		getenv:    os.Getenv,
		releases:  "https://github.com/jackybig999/aero/releases",
		latestAPI: "https://api.github.com/repos/jackybig999/aero/releases/latest",
		client:    &http.Client{Timeout: 5 * time.Minute},
		pause:     time.Second,
		self:      self,
		port80: func() bool {
			l, err := net.Listen("tcp", ":80")
			if err != nil {
				return false
			}
			return l.Close() == nil
		},
	}
	m.writeConfig = func(key, value string) error {
		_, err := edge.ConfigSet(m.path(configPath), key, value)
		return err
	}
	return m
}

// manageCommand 处理运维子命令；不认识的返回 handled=false（交给其他子命令或服务启动）。
func manageCommand(m *manager, args []string) (code int, handled bool) {
	var fn func([]string) error
	switch args[0] {
	case "install":
		fn = func([]string) error { return m.install() }
	case "setup":
		fn = func([]string) error { return m.setup() }
	case "cert":
		fn = func([]string) error { return m.cert() }
	case "status":
		fn = func([]string) error { return m.status() }
	case "start", "restart":
		fn = func([]string) error { return m.restart() }
	case "stop":
		fn = func([]string) error { return m.systemctl("stop", serviceID) }
	case "logs", "log":
		fn = func([]string) error { return m.attach(nil, "journalctl", "-u", serviceID, "-f") }
	case "update":
		fn = m.update
	case "uninstall":
		fn = m.uninstall
	case "warp":
		fn = m.warp
	case "menu":
		fn = func([]string) error { return m.menu() }
	case "domain":
		fn = m.domain
	case "port":
		fn = m.listenPort
	case "tunnel":
		fn = m.tunnel
	case "cc":
		fn = m.congestion
	case "bw":
		if len(args) > 2 { // 带参数的 bw measure 交给 bwCmd
			return 0, false
		}
		fn = m.bandwidth
	case "key":
		fn = func([]string) error { return m.newKey() }
	case "info":
		fn = func([]string) error { return m.info() }
	case "net":
		fn = func([]string) error { return m.net() }
	case "help", "-h", "--help":
		fn = func([]string) error { _, err := io.WriteString(m.out, helpText); return err }
	default:
		return 0, false
	}
	if err := fn(args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		if errors.Is(err, errUsage) {
			return 2, true
		}
		return 1, true
	}
	return 0, true
}

func (m *manager) path(p string) string { return m.root + p }

func (m *manager) exists(p string) bool {
	_, err := os.Stat(m.path(p))
	return err == nil
}

func (m *manager) say(format string, a ...any) { fmt.Fprintf(m.out, format+"\n", a...) }

func (m *manager) needRoot() error {
	if m.root == "" && os.Geteuid() != 0 {
		return errors.New("需要 root 权限")
	}
	return nil
}

// confirm 询问是否继续；AERO_YES=1（自动化）视为同意，没有终端视为不同意。
func (m *manager) confirm(q string) bool {
	if m.getenv("AERO_YES") == "1" {
		return true
	}
	a := strings.ToLower(m.ask(q+" [y/N]: ", ""))
	return a == "y" || a == "yes"
}

// ask 优先取环境变量，其次在终端上询问。
func (m *manager) ask(prompt, env string) string {
	if env != "" {
		if v := strings.TrimSpace(m.getenv(env)); v != "" {
			return v
		}
	}
	if !m.tty {
		return ""
	}
	fmt.Fprint(m.out, prompt)
	line, err := m.in.ReadString('\n')
	if err != nil && line == "" {
		return ""
	}
	return strings.TrimSpace(line)
}

func (m *manager) systemctl(args ...string) error {
	if out, err := m.run(nil, "systemctl", args...); err != nil {
		return fmt.Errorf("systemctl %s: %w %s", strings.Join(args, " "), err, strings.TrimSpace(out))
	}
	return nil
}

func (m *manager) active() bool {
	out, _ := m.run(nil, "systemctl", "is-active", serviceID) // 非 active 时退出码非 0，只看输出
	return strings.TrimSpace(out) == "active"
}

// stable：连续 5 次（间隔 pause）都在运行才算起来了；Restart=always 下崩溃循环会被识破。
func (m *manager) stable() bool {
	ok := 0
	for i := 0; i < 15 && ok < 5; i++ {
		time.Sleep(m.pause)
		if m.active() {
			ok++
		} else {
			ok = 0
		}
	}
	return ok >= 5
}

// edge 调用已安装程序的子命令（它读写自己的配置）。
func (m *manager) edge(args ...string) (string, error) {
	out, err := m.run(nil, m.path(binPath), args...)
	return strings.TrimSpace(out), err
}

func (m *manager) config(sub string, kv ...string) (string, error) {
	args := append([]string{"config", "-config", m.path(configPath), sub}, kv...)
	out, err := m.edge(args...)
	if err != nil {
		return out, fmt.Errorf("config %s %s: %s", sub, kv[0], out)
	}
	return out, nil
}

func (m *manager) get(key string) string {
	v, err := m.config("get", key)
	if err != nil {
		return ""
	}
	return v
}

// ---- 安装与升级 ----

// replaceFile 把 src 复制到 dst 旁边再改名，运行中的旧程序不受影响。
func replaceFile(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// keep 把现有普通文件留一份 .prev；不存在或是符号链接（别名）则跳过。
func (m *manager) keep(paths ...string) (restore func() error, drop func(), err error) {
	var saved []string
	for _, p := range paths {
		st, err := os.Lstat(m.path(p))
		if errors.Is(err, os.ErrNotExist) || (err == nil && !st.Mode().IsRegular()) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if err := replaceFile(m.path(p), m.path(p)+".prev", st.Mode().Perm()); err != nil {
			return nil, nil, fmt.Errorf("保存旧文件 %s: %w", p, err)
		}
		saved = append(saved, p)
	}
	restore = func() error {
		var errs []error
		for _, p := range saved {
			errs = append(errs, os.Rename(m.path(p)+".prev", m.path(p)))
		}
		return errors.Join(errs...)
	}
	drop = func() {
		for _, p := range saved {
			_ = os.Remove(m.path(p) + ".prev") // 残留的 .prev 不影响运行，下次安装覆盖
		}
	}
	return restore, drop, nil
}

func (m *manager) install() error {
	if err := m.needRoot(); err != nil {
		return err
	}
	upgrade := m.exists(binPath) && m.exists(configPath)
	active := m.active()
	for _, d := range []string{filepath.Dir(binPath), filepath.Dir(unitPath)} {
		if err := os.MkdirAll(m.path(d), 0o755); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(m.path(filepath.Dir(configPath)), 0o700); err != nil {
		return err
	}
	restore, drop, err := m.keep(binPath, aliasPath, unitPath)
	if err != nil {
		return err
	}
	rollback := func(cause error) error {
		if rerr := errors.Join(restore(), m.systemctl("daemon-reload")); rerr != nil {
			return errors.Join(cause, fmt.Errorf("还原旧版本失败: %w", rerr))
		}
		return fmt.Errorf("%w（已还原旧版本）", cause)
	}
	if m.self != m.path(binPath) {
		if err := replaceFile(m.self, m.path(binPath), 0o755); err != nil {
			return rollback(fmt.Errorf("安装程序: %w", err))
		}
	}
	_ = os.Remove(m.path(aliasPath)) // 旧版这里是运维脚本
	if err := os.Symlink("aero-edge", m.path(aliasPath)); err != nil {
		return rollback(fmt.Errorf("建立 aero 别名: %w", err))
	}
	if err := os.WriteFile(m.path(unitPath), []byte(unitText), 0o644); err != nil {
		return rollback(fmt.Errorf("写服务单元: %w", err))
	}
	if err := m.systemctl("daemon-reload"); err != nil {
		return rollback(err)
	}

	if !upgrade {
		drop()
		_ = os.RemoveAll(m.path(legacyLib))
		m.say("已安装 AERO 节点 v%s。", edge.Version)
		if m.tty || m.getenv("AERO_DOMAIN") != "" {
			return m.setup()
		}
		m.say("下一步: aero setup")
		return nil
	}

	if out, err := m.edge("check", "-config", m.path(configPath)); err != nil {
		m.say("%s", out)
		if active {
			return rollback(errors.New("新版本的检查未通过，服务保持运行旧进程"))
		}
		// 服务本来就没起来（多半是上次首装没签到证书）：有人在场就接着走向导
		if m.tty || m.getenv("AERO_DOMAIN") != "" {
			drop()
			return m.setup()
		}
		return rollback(errors.New("检查未通过（在终端里执行 aero setup 补齐配置）"))
	}
	m.ensureAdmin()
	if !active {
		m.say("已升级到 v%s；服务原本没在运行，保持停止（需要时: aero start）。", edge.Version)
	} else {
		if err := m.systemctl("restart", serviceID); err != nil || !m.stable() {
			werr := rollback(errors.Join(errors.New("新版本没有稳定运行"), err))
			return errors.Join(werr, m.systemctl("restart", serviceID))
		}
		m.say("已升级到 v%s 并重启服务。", edge.Version)
	}
	drop()
	_ = os.RemoveAll(m.path(legacyLib))
	return nil
}

// ensureAdmin 没有控制台管理员账号时建一个，密码只显示这一次。
func (m *manager) ensureAdmin() {
	if _, err := m.edge("admin", "show", "-config", m.path(configPath)); err == nil {
		return
	}
	out, err := m.edge("admin", "init", "-config", m.path(configPath))
	if err != nil {
		m.say("警告: 控制台管理员账号创建失败（稍后执行 aero admin init）: %s", out)
		return
	}
	m.say("控制台管理员账号（只显示这一次，请保存）:\n%s",
		strings.NewReplacer("ADMIN_USERNAME=", "  用户名: ", "ADMIN_PASSWORD=", "  密码:   ").Replace(out))
}

// ---- 配置向导与证书 ----

func (m *manager) setup() error {
	if err := m.needRoot(); err != nil {
		return err
	}
	domain := m.get("domain")
	if want := strings.TrimSpace(m.getenv("AERO_DOMAIN")); want != "" {
		domain = ""
	}
	if domain == "" {
		if domain = m.ask("节点域名（DNS 已指向本机，Cloudflare 须灰云）: ", "AERO_DOMAIN"); domain == "" {
			return errors.New("没有域名：在终端里运行 aero setup，或设置 AERO_DOMAIN")
		}
		if _, err := m.config("set", "domain", domain); err != nil {
			return err
		}
	}
	if err := m.cert(); err != nil {
		m.say("证书: %v", err)
	}
	if len(m.get("admin_key")) < 32 {
		key, err := m.config("set", "admin_key", "random")
		if err != nil {
			return err
		}
		m.say("管理密钥（只显示这一次，仅供中台与脚本使用）:\n  %s", key)
	}
	if m.get("listen") == "" {
		if _, err := m.config("set", "listen", "443"); err != nil {
			return err
		}
	}
	m.ensureAdmin()
	return m.restart()
}

func (m *manager) cert() error {
	if err := m.needRoot(); err != nil {
		return err
	}
	domain := m.get("domain")
	if domain == "" {
		return errors.New("先设置域名: aero setup")
	}
	if out, _ := m.edge("check-cert", "-domain", domain); strings.Contains(out, "CERT_FOUND=yes") {
		m.say("已有覆盖 %s 的有效证书。", domain)
		return nil
	}
	if !m.exists(acmePath) {
		if !m.confirm("没有证书。安装官方 acme.sh（https://get.acme.sh，会添加自动续期任务）?") {
			return errors.New("已跳过：可自行签发到 acme.sh 或 certbot 的默认目录")
		}
		email := m.ask("Let's Encrypt 账户邮箱: ", "AERO_EMAIL")
		if !emailRe.MatchString(email) {
			return errors.New("邮箱无效（可用 AERO_EMAIL 提供）")
		}
		tmp, err := os.MkdirTemp("", "aero-acme-")
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(tmp) }()
		script := filepath.Join(tmp, "get-acme.sh")
		if err := m.download("https://get.acme.sh", script); err != nil {
			return err
		}
		// 先下载再带参数执行，不经管道拼接 shell。
		if out, err := m.run(nil, "sh", script, "email="+email); err != nil {
			return fmt.Errorf("acme.sh 安装失败: %s", out)
		}
	}
	if !m.confirm("用 80 端口为 " + domain + " 签发 Let's Encrypt 证书?") {
		return errors.New("已跳过签发")
	}
	if _, err := m.run(nil, "socat", "-V"); err != nil {
		return errors.New("acme.sh 签发需要 socat（Debian/Ubuntu: apt install socat）")
	}
	if !m.port80() {
		return errors.New("80 端口被占用，无法签发（AERO 不会停止别的服务）；请改用 DNS 方式自行签发")
	}
	if out, err := m.run(nil, m.path(acmePath), "--issue", "--standalone", "-d", domain, "--keylength", "ec-256", "--server", "letsencrypt"); err != nil {
		return fmt.Errorf("签发失败（检查 DNS 与 80 端口公网可达）: %s", out)
	}
	m.say("证书已签发。")
	return nil
}

// ---- 服务 ----

// restart 检查全部通过才（重新）启动。
func (m *manager) restart() error {
	if err := m.needRoot(); err != nil {
		return err
	}
	if out, err := m.edge("check", "-config", m.path(configPath)); err != nil {
		m.say("%s", out)
		return errors.New("检查未通过，服务未重启")
	}
	if err := m.systemctl("enable", serviceID); err != nil {
		return err
	}
	if err := m.systemctl("restart", serviceID); err != nil {
		return err
	}
	if !m.stable() {
		return errors.New("服务没有稳定运行，查看: aero logs")
	}
	m.say("服务已启动。")
	return nil
}

func (m *manager) status() error {
	state := "未运行"
	if m.active() {
		state = "运行中"
	}
	m.say("版本 %s，服务%s", edge.Version, state)
	out, err := m.edge("check", "-config", m.path(configPath))
	m.say("%s", out)
	if url, uerr := m.edge("console-url", "-config", m.path(configPath)); uerr == nil {
		m.say("控制台: %s", url)
	}
	if user, uerr := m.edge("admin", "show", "-config", m.path(configPath)); uerr == nil {
		m.say("%s", strings.Replace(user, "ADMIN_USERNAME=", "控制台用户名: ", 1))
	}
	if err != nil {
		return errors.New("检查未通过")
	}
	return nil
}

func (m *manager) warp(args []string) error {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		return fmt.Errorf("%w: aero warp on|off（状态见 aero egress show）", errUsage)
	}
	if err := m.needRoot(); err != nil {
		return err
	}
	v := map[string]string{"on": "all", "off": "off"}[args[0]]
	if _, err := m.config("set", "warp", v); err != nil {
		return err
	}
	m.say("已设置，几秒内生效（WARP 不通时自动回落直连）。")
	return nil
}

// ---- 升级与卸载 ----

// hostResidue 判断宿主上是否还留着 edge 的转发规则或状态（查不出时按没有，与“全新安装从未运行过”一致）。
func (m *manager) hostResidue() bool {
	dir := m.get("data_dir")
	if dir == "" {
		dir = dataPath
	}
	if m.exists(dir + "/host-state.json") {
		return true
	}
	if _, err := m.run(nil, "nft", "list", "table", "inet", "aero_edge"); err == nil {
		return true
	}
	for _, cmd := range []string{"iptables-save", "ip6tables-save"} {
		if out, err := m.run(nil, cmd); err == nil && strings.Contains(out, "aero_edge_default") {
			return true
		}
	}
	return false
}

func (m *manager) download(url, dst string) (err error) {
	resp, err := m.client.Get(url)
	if err != nil {
		return fmt.Errorf("下载 %s: %w", url, err)
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载 %s: HTTP %d", url, resp.StatusCode)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := io.Copy(f, io.LimitReader(resp.Body, 200<<20)); err != nil {
		return fmt.Errorf("下载 %s: %w", url, err)
	}
	return nil
}

// fetch 下载指定版本的一个发布文件并按 SHA256SUMS 校验。
func (m *manager) fetch(version, name, dir string) (string, error) {
	base := m.releases + "/download/v" + version + "/"
	sums := filepath.Join(dir, "SHA256SUMS")
	if err := m.download(base+"SHA256SUMS", sums); err != nil {
		return "", err
	}
	dst := filepath.Join(dir, name)
	if err := m.download(base+name, dst); err != nil {
		return "", err
	}
	list, err := os.ReadFile(sums)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(dst)
	if err != nil {
		return "", err
	}
	got := sha256.Sum256(data)
	for _, line := range strings.Split(string(list), "\n") {
		if f := strings.Fields(line); len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			if f[0] != hex.EncodeToString(got[:]) {
				return "", fmt.Errorf("%s 校验失败", name)
			}
			return dst, nil
		}
	}
	return "", fmt.Errorf("SHA256SUMS 里没有 %s", name)
}

func (m *manager) latest() (string, error) {
	resp, err := m.client.Get(m.latestAPI)
	if err != nil {
		return "", fmt.Errorf("查询最新版本: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var rel struct {
		Tag string `json:"tag_name"`
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("查询最新版本: HTTP %d（可指定版本: aero update 版本号）", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return "", fmt.Errorf("查询最新版本: %w", err)
	}
	return strings.TrimPrefix(rel.Tag, "v"), nil
}

// selfInstalling 报告该版本是不是程序自安装的版本（3.1.0 起）；更早的版本用它自己发布页上的安装脚本。
func selfInstalling(v string) bool {
	p := strings.Split(v, ".")
	major, _ := strconv.Atoi(p[0]) // v 已按 semver 校验
	minor, _ := strconv.Atoi(p[1])
	return major > 3 || (major == 3 && minor >= 1)
}

// update 下载目标版本并让新程序自己完成安装（含失败还原）。
func (m *manager) update(args []string) error {
	if err := m.needRoot(); err != nil {
		return err
	}
	var v string
	if len(args) > 0 {
		v = args[0]
	} else {
		latest, err := m.latest()
		if err != nil {
			return err
		}
		v = latest
	}
	if !semver.MatchString(v) {
		return fmt.Errorf("版本号无效: %q", v)
	}
	tmp, err := os.MkdirTemp("", "aero-update-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if !selfInstalling(v) {
		script, err := m.fetch(v, "edge-install.sh", tmp)
		if err != nil {
			return err
		}
		return m.attach([]string{"AERO_VERSION=" + v}, "bash", script)
	}
	bin, err := m.fetch(v, "edge_linux_"+runtime.GOARCH, tmp)
	if err != nil {
		return err
	}
	if out, err := m.run(nil, bin, "-version"); err != nil || !strings.Contains(out, "aero-edge "+v+" ") {
		return fmt.Errorf("下载的程序版本与 %s 不一致: %s", v, strings.TrimSpace(out))
	}
	return m.attach(nil, bin, "install")
}

func (m *manager) uninstall(args []string) error {
	if err := m.needRoot(); err != nil {
		return err
	}
	purge := len(args) > 0 && args[0] == "--purge"
	if !m.confirm("卸载 AERO 节点?") {
		return errors.New("已取消")
	}
	if err := m.systemctl("disable", "--now", serviceID); err != nil {
		m.say("提示: %v", err) // 服务本来就没装好时照样继续清理
	}
	if m.exists(binPath) {
		if out, err := m.edge("cleanup-host", "-config", m.path(configPath)); err != nil {
			if m.hostResidue() {
				return fmt.Errorf("宿主上还有 AERO 的转发规则，已停止卸载（程序与数据未删）: %s", out)
			}
		}
	}
	// 只有终端上明确回答才删数据；自动化（AERO_YES）必须带 --purge。
	if !purge && m.getenv("AERO_YES") != "1" {
		purge = m.confirm("同时删除配置与数据（/etc/aero、/var/lib/aero）?")
	}
	for _, p := range []string{unitPath, aliasPath, binPath} {
		if err := os.Remove(m.path(p)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, p := range []string{unitPath + ".d", legacyLib} {
		if err := os.RemoveAll(m.path(p)); err != nil {
			return err
		}
	}
	if err := m.systemctl("daemon-reload"); err != nil {
		return err
	}
	if purge {
		for _, p := range []string{filepath.Dir(configPath), dataPath} {
			if err := os.RemoveAll(m.path(p)); err != nil {
				return err
			}
		}
	}
	m.say("已卸载。acme.sh 与 WARP 是独立软件，保留不动。")
	return nil
}
