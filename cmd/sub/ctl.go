// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

// 中台的安装与运维命令：程序自己安装、升级、备份、恢复、卸载，不再有安装脚本。
// 这些是 root 手工（或定时器）执行的一次性子命令；常驻服务以专用用户运行，不做任何安装动作。
// 与 cmd/edge/manage.go 做法相同但各自实现：组件之间不共享代码包（check-imports）。

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aero-protocol/aero/internal/ops"
)

const (
	midBin    = "/usr/local/bin/aero-mid"
	midAlias  = "/usr/local/bin/aero-midctl"
	midEtc    = "/etc/aero-mid"
	midEnv    = "/etc/aero-mid/mid.env"
	midTLS    = "/etc/aero-mid/tls"
	midData   = "/var/lib/aero-mid"
	midBackup = "/var/backups/aero-mid"
	midUnits  = "/etc/systemd/system"
	midUser   = "aero-mid"
	legacyDir = "/opt/aero/data" // 1.x 早期以 root 运行的数据目录
	certbot   = "/etc/letsencrypt/live"
	acmeHome  = "/root/.acme.sh"
	stampFmt  = "20060102T150405Z"
)

var midUnitFiles = map[string]string{
	"aero-mid.service": `[Unit]
Description=AERO Midplatform (aero-mid)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=aero-mid
Group=aero-mid
# 域名、证书、端口等由 aero-mid setup 写入 mid.env（MID_PORT、MID_ARGS、可选 SSH_CRED_KEY）
EnvironmentFile=/etc/aero-mid/mid.env
ExecStart=/usr/local/bin/aero-mid -host ${MID_HOST} -port ${MID_PORT} -data /var/lib/aero-mid $MID_ARGS
Restart=always
RestartSec=5
TimeoutStopSec=45
LimitNOFILE=65535
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/aero-mid
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
`,
	"aero-mid-backup.service":   "[Unit]\nDescription=AERO Midplatform database backup\n\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/aero-mid backup\n",
	"aero-mid-backup.timer":     "[Unit]\nDescription=Daily AERO Midplatform database backup\n\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n",
	"aero-mid-certsync.service": "[Unit]\nDescription=Sync TLS certificate for AERO Midplatform\n\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/aero-mid cert-sync\n",
	"aero-mid-certsync.timer":   "[Unit]\nDescription=Daily TLS certificate sync for AERO Midplatform\n\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n",
}

const midEnvTemplate = `# aero-mid setup 会改写 MID_PORT 与 MID_ARGS，其余行保持原样。
MID_HOST=0.0.0.0
MID_PORT=443
MID_ARGS=
# 可选：固定 SSH 凭据与节点管理密钥的主密钥（32 位以上随机串；不写则自动生成 cred.key）。
# 只能在首次启动前设置；已经登记过节点后新增或更换它，原有密文解不开，中台拒绝启动。
#SSH_CRED_KEY=
`

const midHelp = `AERO 中台命令（aero-midctl 与 aero-mid 是同一个程序）
  aero-mid install [--domain 域名 --email 邮箱]   安装或升级
  aero-mid setup --domain 域名 [--email 邮箱] [--port N] [--cert F --key F]
  aero-mid status | start | stop | restart | logs
  aero-mid update [版本] | uninstall [--purge]
  aero-mid backup | backups | restore <时间戳|目录>
  aero-mid keys <输出文件>        导出密钥，离线保存，勿与数据库备份放一起
  aero-mid admin-password | telegram [off] | cert-sync
`

var (
	midSemver  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	midEmail   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._%+-]*@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)
	midDomain  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*\.)+[A-Za-z]{2,63}$`)
	backupJSON = []string{"vps.json", "aero_endpoints.json", "ssh_known_hosts.json"}
)

// midctl 把对宿主的访问集中起来，测试时换掉。
type midctl struct {
	root      string
	run       func(env []string, name string, args ...string) (string, error)
	attach    func(env []string, name string, args ...string) error
	chown     func(path, owner, group string) error
	in        *bufio.Reader
	out       io.Writer
	tty       bool
	getenv    func(string) string
	releases  string
	latestAPI string
	client    *http.Client
	pause     time.Duration
	self      string
	free      func(port int) bool                 // 本机端口是否空闲
	healthy   func(domain string, port int) error // 本机 HTTPS /health 自检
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

func newMidctl() *midctl {
	self, err := os.Executable()
	if err != nil {
		self = os.Args[0]
	}
	return &midctl{
		run: func(env []string, name string, args ...string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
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
		chown: func(path, owner, group string) error {
			u, err := user.Lookup(owner)
			if err != nil {
				return err
			}
			g, err := user.LookupGroup(group)
			if err != nil {
				return err
			}
			uid, uerr := strconv.Atoi(u.Uid)
			gid, gerr := strconv.Atoi(g.Gid)
			if err := errors.Join(uerr, gerr); err != nil {
				return err
			}
			return os.Chown(path, uid, gid)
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
		free: func(port int) bool {
			l, err := net.Listen("tcp", ":"+strconv.Itoa(port))
			if err != nil {
				return false
			}
			return l.Close() == nil
		},
		healthy: localHealth,
	}
}

// localHealth 按域名校验证书，连本机端口。
func localHealth(domain string, port int) error {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12},
	}}
	resp, err := c.Get("https://" + net.JoinHostPort(domain, strconv.Itoa(port)) + "/health")
	if err != nil {
		return err
	}
	if err := resp.Body.Close(); err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// ctlCommand 处理运维子命令；handled=false 表示交给服务程序本身。
func ctlCommand(m *midctl, args []string) (code int, handled bool) {
	var fn func([]string) error
	switch args[0] {
	case "install":
		fn = m.install
	case "setup":
		fn = m.setup
	case "status":
		fn = func([]string) error { return m.status() }
	case "start", "stop", "restart":
		fn = func([]string) error { return m.systemctl(args[0], midUser) }
	case "logs", "log":
		fn = func([]string) error { return m.attach(nil, "journalctl", "-u", midUser, "-n", "80", "-f") }
	case "update":
		fn = m.update
	case "uninstall":
		fn = m.uninstall
	case "backup":
		if slices.Contains(args, "-data") { // 带参数的是实际做备份的那一层（以服务用户运行）
			return 0, false
		}
		fn = func([]string) error { return m.backup() }
	case "backups":
		fn = func([]string) error { return m.backups() }
	case "restore":
		fn = m.restore
	case "keys":
		fn = m.keys
	case "telegram":
		fn = m.telegram
	case "cert-sync":
		fn = func([]string) error { return m.certSync() }
	case "admin-password":
		fn = func([]string) error { return m.adminPassword() }
	case "help", "-h", "--help":
		fn = func([]string) error { _, err := io.WriteString(m.out, midHelp); return err }
	default:
		return 0, false
	}
	if err := fn(args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		return 1, true
	}
	return 0, true
}

// ---- 基础 ----

func (m *midctl) path(p string) string { return m.root + p }

func (m *midctl) exists(p string) bool {
	_, err := os.Stat(m.path(p))
	return err == nil
}

func (m *midctl) say(format string, a ...any) { fmt.Fprintf(m.out, format+"\n", a...) }

func (m *midctl) needRoot() error {
	if m.root == "" && os.Geteuid() != 0 {
		return errors.New("需要 root 权限")
	}
	return nil
}

func (m *midctl) ask(prompt string) string {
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

func (m *midctl) confirm(q string) bool {
	if m.getenv("AERO_YES") == "1" {
		return true
	}
	a := strings.ToLower(m.ask(q + " [y/N]: "))
	return a == "y" || a == "yes"
}

func (m *midctl) systemctl(args ...string) error {
	if out, err := m.run(nil, "systemctl", args...); err != nil {
		return fmt.Errorf("systemctl %s: %w %s", strings.Join(args, " "), err, strings.TrimSpace(out))
	}
	return nil
}

func (m *midctl) state() string {
	out, _ := m.run(nil, "systemctl", "is-active", midUser) // 非 active 时退出码非 0，只看输出
	return strings.TrimSpace(out)
}

// env 读 mid.env 里一个键的最后一次赋值。
func (m *midctl) env(key string) string {
	data, err := os.ReadFile(m.path(midEnv))
	if err != nil {
		return ""
	}
	val := ""
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			val = v
		}
	}
	return val
}

// setEnv 只改给定键所在的行，其余（含注释、SSH_CRED_KEY）保持原样，整文件原子替换。
func (m *midctl) setEnv(kv ...string) error {
	data, err := os.ReadFile(m.path(midEnv))
	if err != nil {
		return fmt.Errorf("读 mid.env: %w", err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	for i := 0; i+1 < len(kv); i += 2 {
		line, found := kv[i]+"="+kv[i+1], false
		for j := range lines {
			if strings.HasPrefix(lines[j], kv[i]+"=") {
				lines[j], found = line, true
			}
		}
		if !found {
			lines = append(lines, line)
		}
	}
	return writeFileMode(m.path(midEnv), []byte(strings.Join(lines, "\n")+"\n"), 0o600)
}

// writeFileMode 同目录临时文件写好再改名。
func writeFileMode(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// dir 建目录并设属主与权限。
func (m *midctl) dir(p string, mode os.FileMode, owner string) error {
	if err := os.MkdirAll(m.path(p), mode); err != nil {
		return err
	}
	if err := os.Chmod(m.path(p), mode); err != nil {
		return err
	}
	return m.chown(m.path(p), owner, midUser)
}

// keep 把现有普通文件留一份 .prev；不存在或是符号链接（别名）则跳过。
func (m *midctl) keep(paths []string) (restore func() error, drop func(), err error) {
	var saved []string
	for _, p := range paths {
		st, err := os.Lstat(m.path(p))
		if errors.Is(err, os.ErrNotExist) || (err == nil && !st.Mode().IsRegular()) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		data, err := os.ReadFile(m.path(p))
		if err != nil {
			return nil, nil, err
		}
		if err := writeFileMode(m.path(p)+".prev", data, st.Mode().Perm()); err != nil {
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

// ---- 安装与升级 ----

func (m *midctl) install(setupArgs []string) error {
	if err := m.needRoot(); err != nil {
		return err
	}
	upgrade := m.exists(midBin) && m.exists(midEnv)
	if !upgrade {
		if old, _ := filepath.Glob(m.path(legacyDir) + "/*.db"); len(old) > 0 {
			return fmt.Errorf("发现旧版数据 %s：直接安装会在空目录里新建数据库。先把旧数据搬到 /var/lib/aero-mid 或改名旧目录", legacyDir)
		}
		// 不是本程序写的服务单元：数据在别处，覆盖它等于换成空库
		unit, err := os.ReadFile(m.path(midUnits + "/aero-mid.service"))
		if err == nil && !strings.Contains(string(unit), "EnvironmentFile="+midEnv) {
			return errors.New("已有别的 aero-mid.service：先备份它指向的数据并移走该单元文件，再安装")
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	active := m.state() == "active"
	// 还没配置过（全新安装，或上次首装在配置这步失败后重跑）且有人在场：问域名与邮箱。
	if len(setupArgs) == 0 && m.tty && !active && m.env("MID_DOMAIN") == "" {
		if domain := m.ask("中台域名（已解析到本机，回车跳过）: "); domain != "" {
			setupArgs = []string{"--domain", domain}
			if email := m.ask("Let's Encrypt 账户邮箱（已有证书可回车跳过）: "); email != "" {
				setupArgs = append(setupArgs, "--email", email)
			}
		}
	}
	if _, err := m.run(nil, "id", midUser); err != nil {
		if out, err := m.run(nil, "useradd", "--system", "--home-dir", midData, "--no-create-home", "--shell", "/usr/sbin/nologin", midUser); err != nil {
			return fmt.Errorf("创建用户 %s: %s", midUser, out)
		}
	}
	for _, d := range []string{filepath.Dir(midBin), midUnits} {
		if err := os.MkdirAll(m.path(d), 0o755); err != nil {
			return err
		}
	}
	for _, d := range []struct {
		path  string
		mode  os.FileMode
		owner string
	}{{midEtc, 0o750, "root"}, {midTLS, 0o750, "root"}, {midData, 0o700, midUser}, {midBackup, 0o700, midUser}} {
		if err := m.dir(d.path, d.mode, d.owner); err != nil {
			return fmt.Errorf("建目录 %s: %w", d.path, err)
		}
	}

	// 新程序先放在旁边：备份要用新版本做（它认得节点清单），且服务用户能执行到。
	staged := m.path(midBin)
	if m.self != m.path(midBin) {
		data, err := os.ReadFile(m.self)
		if err != nil {
			return err
		}
		staged = m.path(midBin) + ".next"
		if err := writeFileMode(staged, data, 0o755); err != nil {
			return fmt.Errorf("放置新程序: %w", err)
		}
		defer func() { _ = os.Remove(staged) }() // 成功时已改名走
	}

	stopped, done := false, false
	defer func() {
		if !done && stopped {
			if err := m.systemctl("start", midUser); err != nil {
				m.say("警告: 服务没能拉起: %v", err)
			}
		}
	}()
	backupDirNow := ""
	if upgrade {
		if active {
			if err := m.systemctl("stop", midUser); err != nil {
				return err
			}
			stopped = true
		}
		if dbs, _ := filepath.Glob(m.path(midData) + "/*.db"); len(dbs) > 0 {
			out, err := m.run(nil, "runuser", "-u", midUser, "--", staged, "backup", "-data", m.path(midData), "-out", m.path(midBackup), "-keep", "14")
			if err != nil {
				return fmt.Errorf("备份失败，已放弃升级（旧版本未改动）: %s", strings.TrimSpace(out))
			}
			lines := strings.Split(strings.TrimSpace(out), "\n")
			backupDirNow = lines[len(lines)-1]
			m.say("已备份到 %s", backupDirNow)
		}
	}

	paths := []string{midBin, midAlias}
	for name := range midUnitFiles {
		paths = append(paths, midUnits+"/"+name)
	}
	restore, drop, err := m.keep(paths)
	if err != nil {
		return err
	}
	rollback := func(cause error) error {
		if rerr := errors.Join(restore(), m.systemctl("daemon-reload")); rerr != nil {
			return errors.Join(cause, fmt.Errorf("还原旧版本失败: %w", rerr))
		}
		return fmt.Errorf("%w（已还原旧版本）", cause)
	}
	if staged != m.path(midBin) {
		if err := os.Rename(staged, m.path(midBin)); err != nil {
			return rollback(err)
		}
	}
	_ = os.Remove(m.path(midAlias)) // 旧版这里是运维脚本
	if err := os.Symlink("aero-mid", m.path(midAlias)); err != nil {
		return rollback(fmt.Errorf("建立 aero-midctl 别名: %w", err))
	}
	for name, text := range midUnitFiles {
		if err := os.WriteFile(m.path(midUnits+"/"+name), []byte(text), 0o644); err != nil {
			return rollback(fmt.Errorf("写服务单元: %w", err))
		}
	}
	if err := m.systemctl("daemon-reload"); err != nil {
		return rollback(err)
	}
	timers := []string{"aero-mid-backup.timer", "aero-mid-certsync.timer"}

	if !upgrade {
		if !m.exists(midEnv) {
			if err := writeFileMode(m.path(midEnv), []byte(midEnvTemplate), 0o600); err != nil {
				return rollback(err)
			}
		}
		// 全新安装也要 --now：只 enable 的话重启机器前定时器不跑，备份与证书同步都停着。
		if err := m.systemctl(append([]string{"enable", "--now"}, timers...)...); err != nil {
			m.say("警告: %v", err)
		}
		drop()
		done = true
		m.say("已安装 AERO 中台 v%s。", Version)
		if len(setupArgs) > 0 {
			return m.setup(setupArgs)
		}
		m.say("下一步: aero-mid setup --domain <中台域名> [--email <邮箱>]")
		return nil
	}

	if err := m.systemctl(append([]string{"enable", "--now"}, timers...)...); err != nil {
		m.say("警告: %v", err)
	}
	if !active {
		drop()
		done = true
		if len(setupArgs) > 0 { // 上次首装在 setup 那步失败后重跑同一行命令：接着配置
			return m.setup(setupArgs)
		}
		m.say("已升级到 v%s；服务原本没在运行，保持停止（需要时: aero-mid start，没配置过: aero-mid setup）。", Version)
		return nil
	}
	if err := m.systemctl("restart", midUser); err != nil || !m.stable() {
		cause := errors.Join(errors.New("新版本没有稳定运行，数据库迁移不会回滚（需要时 aero-mid restore）"), err)
		// 新版本启动时会改写节点清单，旧版本读不了：停掉它，放回升级前的那份。
		serr := m.systemctl("stop", midUser)
		var nerr error
		if data, rerr := os.ReadFile(filepath.Join(backupDirNow, "aero_endpoints.json")); backupDirNow != "" && rerr == nil {
			dst := m.path(midData + "/aero_endpoints.json")
			nerr = errors.Join(writeFileMode(dst, data, 0o600), m.chown(dst, midUser, midUser))
		}
		werr := rollback(cause)
		done = true
		return errors.Join(werr, serr, nerr, m.systemctl("restart", midUser))
	}
	drop()
	done = true
	m.say("已升级到 v%s 并稳定运行。", Version)
	if len(setupArgs) > 0 {
		if err := m.setup(setupArgs); err != nil {
			return fmt.Errorf("程序升级已完成，只有重新配置这一步没成功: %w", err)
		}
	}
	return nil
}

// stable：15 次内连续 5 次“服务在运行且（配了域名时）HTTPS 自检通过”。
func (m *midctl) stable() bool {
	domain := m.env("MID_DOMAIN")
	port, _ := strconv.Atoi(m.env("MID_PORT")) // 读不出时按 443
	if port == 0 {
		port = 443
	}
	ok := 0
	for i := 0; i < 15 && ok < 5; i++ {
		time.Sleep(m.pause)
		if m.state() == "active" && (domain == "" || m.healthy(domain, port) == nil) {
			ok++
		} else {
			ok = 0
		}
	}
	return ok >= 5
}

// ---- 域名与证书 ----

func findCert(root, domain string) (cert, key string, ok bool) {
	for _, c := range [][2]string{
		{acmeHome + "/" + domain + "_ecc/fullchain.cer", acmeHome + "/" + domain + "_ecc/" + domain + ".key"},
		{acmeHome + "/" + domain + "/fullchain.cer", acmeHome + "/" + domain + "/" + domain + ".key"},
		{certbot + "/" + domain + "/fullchain.pem", certbot + "/" + domain + "/privkey.pem"},
	} {
		cs, cerr := os.Stat(root + c[0])
		ks, kerr := os.Stat(root + c[1])
		if cerr == nil && kerr == nil && !cs.IsDir() && !ks.IsDir() {
			return root + c[0], root + c[1], true
		}
	}
	return "", "", false
}

func (m *midctl) issueCert(domain, email string) error {
	if !m.free(80) {
		return errors.New("80 端口被占用，无法签发（不会停止其他服务）；请自行签发后用 --cert/--key 指定")
	}
	if _, err := m.run(nil, "socat", "-V"); err != nil {
		return errors.New("acme.sh 签发需要 socat（Debian/Ubuntu: apt install socat）")
	}
	acme := m.path(acmeHome + "/acme.sh")
	if !m.exists(acmeHome + "/acme.sh") {
		tmp, err := os.MkdirTemp("", "aero-acme-")
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(tmp) }()
		script := filepath.Join(tmp, "get-acme.sh")
		if err := m.download("https://get.acme.sh", script); err != nil {
			return err
		}
		if out, err := m.run(nil, "sh", script, "email="+email); err != nil {
			return fmt.Errorf("acme.sh 安装失败: %s", out)
		}
	}
	if out, err := m.run(nil, acme, "--issue", "--standalone", "-d", domain, "--keylength", "ec-256", "--server", "letsencrypt"); err != nil {
		return fmt.Errorf("签发失败（检查 DNS 与 80 端口公网可达）: %s", out)
	}
	return nil
}

// installCert 内容有变化才复制给服务用户读（中台按文件修改时间热加载）。
func (m *midctl) installCert(cert, key string) (changed bool, err error) {
	for _, f := range [][2]string{{cert, midTLS + "/fullchain.pem"}, {key, midTLS + "/key.pem"}} {
		data, err := os.ReadFile(f[0])
		if err != nil {
			return changed, err
		}
		dst := m.path(f[1])
		if old, err := os.ReadFile(dst); err == nil && string(old) == string(data) {
			continue
		}
		if err := errors.Join(writeFileMode(dst, data, 0o640), m.chown(dst, "root", midUser)); err != nil {
			return changed, fmt.Errorf("复制证书: %w", err)
		}
		changed = true
	}
	return changed, nil
}

func checkPair(cert, key string) error {
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return fmt.Errorf("证书或私钥无效: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("证书无效: %w", err)
	}
	if time.Now().After(leaf.NotAfter) {
		return errors.New("证书已过期")
	}
	return nil
}

func (m *midctl) setup(args []string) error {
	if err := m.needRoot(); err != nil {
		return err
	}
	if !m.exists(midEnv) {
		return errors.New("尚未安装: 先运行 aero-mid install")
	}
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	domain := fs.String("domain", "", "中台域名")
	email := fs.String("email", "", "Let's Encrypt 邮箱（没有证书时签发）")
	port := fs.Int("port", 0, "监听端口")
	cert := fs.String("cert", "", "证书文件")
	key := fs.String("key", "", "私钥文件")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email != "" && !midEmail.MatchString(*email) {
		return fmt.Errorf("邮箱无效: %s", *email)
	}
	if (*cert == "") != (*key == "") {
		return errors.New("--cert 与 --key 必须同时给出")
	}
	given := *cert != ""
	if *domain == "" {
		*domain = m.env("MID_DOMAIN")
	}
	if !midDomain.MatchString(*domain) {
		return errors.New("需要 --domain <中台域名>（已解析到本机）")
	}
	if !given && m.env("MID_DOMAIN") == *domain { // 域名没变：沿用上次指定的证书来源
		c, k := m.env("MID_CERT_SRC"), m.env("MID_KEY_SRC")
		if c != "" && k != "" {
			if _, err := os.Stat(c); err == nil {
				*cert, *key, given = c, k, true
			}
		}
	}
	if *cert == "" {
		c, k, ok := findCert(m.root, *domain)
		if !ok {
			if *email == "" {
				return fmt.Errorf("找不到 %s 的证书：加 --email 由 acme.sh 签发，或用 --cert/--key 指定", *domain)
			}
			if err := m.issueCert(*domain, *email); err != nil {
				return err
			}
			if c, k, ok = findCert(m.root, *domain); !ok {
				return errors.New("签发后仍找不到证书")
			}
		}
		*cert, *key = c, k
	}
	if err := checkPair(*cert, *key); err != nil {
		return err
	}
	current, _ := strconv.Atoi(m.env("MID_PORT")) // 读不出时为 0
	if *port == 0 {
		ours := m.state() == "active" && current == 443
		switch {
		case !ours && !m.free(443):
			*port = 8443
			m.say("本机 443 已被占用（同机有节点？），改用 8443——仅适合测试；正式环境中台请独占一台机器。")
		case current > 0:
			*port = current
		default:
			*port = 443
		}
	}
	if *port < 1 || *port > 65535 {
		return fmt.Errorf("端口无效: %d", *port)
	}
	if _, err := m.installCert(*cert, *key); err != nil {
		return err
	}
	feed := "https://" + *domain
	if *port != 443 {
		feed += ":" + strconv.Itoa(*port)
	}
	feed += "/v1/edge/feed"
	certSrc, keySrc := "", "" // 自动发现的证书按域名重新查找
	if given {
		var err error
		if certSrc, err = filepath.Abs(*cert); err != nil {
			return err
		}
		if keySrc, err = filepath.Abs(*key); err != nil {
			return err
		}
	}
	kv := []string{"MID_CERT_SRC", certSrc, "MID_KEY_SRC", keySrc, "MID_DOMAIN", *domain, "MID_PORT", strconv.Itoa(*port),
		"MID_ARGS", "-tls-cert " + midTLS + "/fullchain.pem -tls-key " + midTLS + "/key.pem -feed-url " + feed}
	if *email != "" {
		kv = append(kv, "AERO_ACME_EMAIL", *email)
	}
	if err := m.setEnv(kv...); err != nil {
		return err
	}
	if err := m.systemctl("enable", midUser); err != nil {
		return err
	}
	if err := m.systemctl("restart", midUser); err != nil {
		return err
	}
	if !m.stable() {
		return errors.New("服务已启动，但 HTTPS 自检未通过（证书、域名或端口），查看: aero-mid logs")
	}
	m.say("中台已运行: https://%s:%d/admin/", *domain, *port)
	m.say("节点账户下发地址: %s", feed)
	return m.adminPassword()
}

func (m *midctl) certSync() error {
	if err := m.needRoot(); err != nil {
		return err
	}
	domain := m.env("MID_DOMAIN")
	if domain == "" {
		return errors.New("尚未 setup")
	}
	cert, key := m.env("MID_CERT_SRC"), m.env("MID_KEY_SRC")
	if cert == "" || key == "" {
		var ok bool
		if cert, key, ok = findCert(m.root, domain); !ok {
			m.say("找不到 %s 的证书，跳过同步", domain)
			return nil
		}
	}
	if _, err := os.Stat(cert); err != nil {
		m.say("证书源文件不存在（%s），跳过同步", cert)
		return nil
	}
	changed, err := m.installCert(cert, key)
	if err == nil && changed {
		m.say("证书已更新。")
	}
	return err
}

// ---- 备份与恢复 ----

func (m *midctl) stamps() []string {
	ents, err := os.ReadDir(m.path(midBackup))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if _, err := time.Parse(stampFmt, e.Name()); err == nil && e.IsDir() {
			out = append(out, e.Name())
		}
	}
	slices.Sort(out)
	return out
}

func (m *midctl) backup() error {
	if err := m.needRoot(); err != nil {
		return err
	}
	keep := m.env("MID_BACKUP_KEEP")
	if keep == "" {
		keep = "14"
	}
	out, err := m.run(nil, "runuser", "-u", midUser, "--", m.path(midBin), "backup", "-data", m.path(midData), "-out", m.path(midBackup), "-keep", keep)
	if err != nil {
		return fmt.Errorf("备份失败（旧备份未动）: %s", strings.TrimSpace(out))
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	dest := lines[len(lines)-1]
	m.say("已备份到 %s", dest)
	// 可选异地推送：mid.env 里 MID_BACKUP_REMOTE=user@host:/path，MID_BACKUP_KEY=私钥路径
	remote := m.env("MID_BACKUP_REMOTE")
	if remote == "" {
		return nil
	}
	ssh := "ssh -o StrictHostKeyChecking=yes -o BatchMode=yes"
	if k := m.env("MID_BACKUP_KEY"); k != "" {
		ssh += " -i " + k
	}
	if out, err := m.run(nil, "rsync", "-a", "-e", ssh, dest, remote+"/"); err != nil {
		return fmt.Errorf("异地推送失败（本机备份已保留）: %s", strings.TrimSpace(out))
	}
	m.say("已推送到 %s", remote)
	return nil
}

func (m *midctl) backups() error {
	s := m.stamps()
	if len(s) == 0 {
		m.say("（没有备份）")
	}
	for _, v := range s {
		m.say("%s", v)
	}
	return nil
}

// restore 用备份覆盖数据库。节点清单以现场为准、只补缺失的：旧清单会让之后装过或升级过的节点对不上 feed_key。
func (m *midctl) restore(args []string) (err error) {
	if err := m.needRoot(); err != nil {
		return err
	}
	if len(args) != 1 {
		return errors.New("用法: aero-mid restore <备份时间戳|备份目录>（aero-mid backups 查看）")
	}
	src := args[0]
	if st, serr := os.Stat(src); serr != nil || !st.IsDir() {
		src = m.path(midBackup) + "/" + args[0]
	}
	dbs, err := filepath.Glob(src + "/*.db")
	if err != nil || len(dbs) == 0 {
		return fmt.Errorf("%s 里没有 *.db", src)
	}
	var fill []string
	for _, j := range backupJSON {
		_, berr := os.Stat(filepath.Join(src, j))
		if berr == nil && !m.exists(midData+"/"+j) {
			fill = append(fill, filepath.Join(src, j))
		}
	}
	files := append(slices.Clone(dbs), fill...)
	if err := ops.VerifyDatabases(files); err != nil {
		return fmt.Errorf("备份没通过完整性检查，当前数据未改动: %w", err)
	}
	m.say("将用 %s 覆盖当前数据库；当前数据库会移到 pre-restore 目录（不删除），现有节点清单保持不动。", src)
	if !m.confirm("继续?") {
		return nil
	}
	// 先停服务（崩溃循环时状态是 activating，也要停），否则它会被拉起来新建空库
	wasRunning := slices.Contains([]string{"active", "activating"}, m.state())
	if err := m.systemctl("stop", midUser); err != nil {
		return err
	}
	if wasRunning {
		defer func() {
			if serr := m.systemctl("start", midUser); serr != nil {
				err = errors.Join(err, serr)
			}
		}()
	}
	keep := m.path(midData) + "/pre-restore-" + time.Now().UTC().Format(stampFmt)
	if err := errors.Join(os.MkdirAll(keep, 0o700), m.chown(keep, midUser, midUser)); err != nil {
		return err
	}
	var moved, placed []string
	undo := func(cause error) error {
		var errs []error
		for _, p := range placed {
			errs = append(errs, os.Remove(p))
		}
		for _, name := range moved {
			errs = append(errs, os.Rename(filepath.Join(keep, name), m.path(midData+"/"+name)))
		}
		return errors.Join(append([]error{fmt.Errorf("恢复失败，已还原（残留在 %s）: %w", keep, cause)}, errs...)...)
	}
	// 库与它的 -wal/-shm 一起移走：旧 WAL 套到恢复出来的库上会损坏数据
	for _, pattern := range []string{"*.db", "*.db-wal", "*.db-shm"} {
		old, err := filepath.Glob(m.path(midData) + "/" + pattern)
		if err != nil {
			return undo(err)
		}
		for _, f := range old {
			if err := os.Rename(f, filepath.Join(keep, filepath.Base(f))); err != nil {
				return undo(err)
			}
			moved = append(moved, filepath.Base(f))
		}
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return undo(err)
		}
		dst := m.path(midData + "/" + filepath.Base(f))
		placed = append(placed, dst)
		if err := errors.Join(writeFileMode(dst, data, 0o600), m.chown(dst, midUser, midUser)); err != nil {
			return undo(err)
		}
	}
	m.say("已恢复；旧数据保留在 %s", keep)
	if len(fill) > 0 {
		m.say("节点清单是从备份补回的：备份之后装过或升级过的节点须逐台重新安装，之后新加的 VPS 须重新添加。")
	}
	return nil
}

// keys 导出数据目录里的密钥文件。
func (m *midctl) keys(args []string) (err error) {
	if err := m.needRoot(); err != nil {
		return err
	}
	if len(args) != 1 {
		return errors.New("用法: aero-mid keys <输出文件>")
	}
	var names []string
	for _, n := range []string{"cred.key", "pay.key", "token-signing.key"} {
		if m.exists(midData + "/" + n) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return errors.New("数据目录里没有密钥文件")
	}
	f, err := os.OpenFile(args[0], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("不覆盖已有文件: %w", err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	defer func() { err = errors.Join(err, tw.Close(), gz.Close(), f.Close()) }()
	for _, n := range names {
		data, err := os.ReadFile(m.path(midData + "/" + n))
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: int64(len(data)), ModTime: time.Now()}); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
	}
	m.say("已导出 %s 到 %s。丢失 cred.key 解不开 SSH 凭据与节点管理密钥；丢失 pay.key 打不开账务库；丢失 token-signing.key 须重装全部节点。", strings.Join(names, " "), args[0])
	return nil
}

// ---- 其他 ----

func (m *midctl) status() error {
	m.say("版本 %s，服务 %s", Version, m.state())
	m.say("域名 %s，端口 %s", m.env("MID_DOMAIN"), m.env("MID_PORT"))
	s := m.stamps()
	last := "无"
	if len(s) > 0 {
		last = s[len(s)-1]
	}
	m.say("备份 %d 份，最近 %s", len(s), last)
	if pair, err := tls.LoadX509KeyPair(m.path(midTLS+"/fullchain.pem"), m.path(midTLS+"/key.pem")); err == nil {
		if leaf, err := x509.ParseCertificate(pair.Certificate[0]); err == nil {
			m.say("证书到期 %s", leaf.NotAfter.Format("2006-01-02"))
		}
	}
	return nil
}

func (m *midctl) adminPassword() error {
	data, err := os.ReadFile(m.path(midData + "/" + adminPasswordFile))
	if errors.Is(err, os.ErrNotExist) {
		m.say("没有初始密码文件（已删除，或设置过 ADMIN_INIT_PASSWORD）。")
		return nil
	}
	if err != nil {
		return err
	}
	m.say("中台管理员的初始用户名 %s、初始密码 %s（在后台改过后即作废，密码文件可删除：%s/%s）", adminUsername, strings.TrimSpace(string(data)), midData, adminPasswordFile)
	return nil
}

func (m *midctl) telegram(args []string) error {
	if err := m.needRoot(); err != nil {
		return err
	}
	token, chat := "", ""
	if len(args) == 0 || args[0] != "off" {
		if m.tty {
			_ = m.attach(nil, "stty", "-echo") // 关不掉回显不影响功能
		}
		token = m.ask("Bot token: ")
		if m.tty {
			_ = m.attach(nil, "stty", "echo")
			m.say("")
		} else {
			line, _ := m.in.ReadString('\n') // 管道输入
			token = strings.TrimSpace(line)
			line, _ = m.in.ReadString('\n')
			chat = strings.TrimSpace(line)
		}
		if m.tty {
			chat = m.ask("管理员 chat id: ")
		}
		tg, err := ops.NewTelegram(token, chat)
		if err != nil {
			return err
		}
		if tg == nil {
			return errors.New("没有输入 token 与 chat id")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := tg.Send(ctx, "AERO 中台\n测试告警：Telegram 配置可用"); err != nil {
			return fmt.Errorf("测试消息没发出去，配置未保存: %w", err)
		}
	}
	if err := m.setEnv("AERO_TG_BOT_TOKEN", token, "AERO_TG_CHAT_ID", chat); err != nil {
		return err
	}
	if err := m.systemctl("restart", midUser); err != nil {
		return err
	}
	m.say("告警设置已保存。")
	return nil
}

func (m *midctl) download(url, dst string) (err error) {
	resp, err := m.client.Get(url)
	if err != nil {
		return fmt.Errorf("下载 %s: %w", url, err)
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载 %s: HTTP %d", url, resp.StatusCode)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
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
func (m *midctl) fetch(version, name, dir string) (string, error) {
	base := m.releases + "/download/v" + version + "/"
	for _, n := range []string{"SHA256SUMS", name} {
		if err := m.download(base+n, filepath.Join(dir, n)); err != nil {
			return "", err
		}
	}
	list, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return "", err
	}
	dst := filepath.Join(dir, name)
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

func (m *midctl) latest() (string, error) {
	resp, err := m.client.Get(m.latestAPI)
	if err != nil {
		return "", fmt.Errorf("查询最新版本: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var rel struct {
		Tag string `json:"tag_name"`
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("查询最新版本: HTTP %d（可指定版本: aero-mid update 版本号）", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return "", fmt.Errorf("查询最新版本: %w", err)
	}
	return strings.TrimPrefix(rel.Tag, "v"), nil
}

// midSelfInstalling：3.1.0 起程序自安装；更早的版本用它发布页上的安装脚本。
func midSelfInstalling(v string) bool {
	p := strings.Split(v, ".")
	major, _ := strconv.Atoi(p[0]) // v 已按 semver 校验
	minor, _ := strconv.Atoi(p[1])
	return major > 3 || (major == 3 && minor >= 1)
}

func (m *midctl) update(args []string) error {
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
	if !midSemver.MatchString(v) {
		return fmt.Errorf("版本号无效: %q", v)
	}
	tmp, err := os.MkdirTemp("", "aero-update-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if !midSelfInstalling(v) {
		script, err := m.fetch(v, "mid-install.sh", tmp)
		if err != nil {
			return err
		}
		return m.attach([]string{"AERO_VERSION=" + v}, "bash", script)
	}
	bin, err := m.fetch(v, "mid_linux_"+runtime.GOARCH, tmp)
	if err != nil {
		return err
	}
	if out, err := m.run(nil, bin, "-version"); err != nil || strings.TrimSpace(out) != "aero-mid "+v {
		return fmt.Errorf("下载的程序版本与 %s 不一致: %s", v, strings.TrimSpace(out))
	}
	return m.attach(nil, bin, "install")
}

func (m *midctl) uninstall(args []string) error {
	if err := m.needRoot(); err != nil {
		return err
	}
	purge := len(args) > 0 && args[0] == "--purge"
	if !m.confirm("卸载 AERO 中台?") {
		return errors.New("已取消")
	}
	if err := m.systemctl("disable", "--now", midUser, "aero-mid-backup.timer", "aero-mid-certsync.timer"); err != nil {
		m.say("提示: %v", err)
	}
	// 只有终端上明确回答才删数据；自动化（AERO_YES）必须带 --purge。
	if !purge && m.getenv("AERO_YES") != "1" {
		purge = m.confirm("同时删除数据、配置与本机备份？此操作不可恢复")
	}
	remove := []string{midBin, midAlias}
	for name := range midUnitFiles {
		remove = append(remove, midUnits+"/"+name)
	}
	for _, p := range remove {
		if err := os.Remove(m.path(p)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := m.systemctl("daemon-reload"); err != nil {
		return err
	}
	if purge {
		for _, p := range []string{midData, midEtc, midBackup} {
			if err := os.RemoveAll(m.path(p)); err != nil {
				return err
			}
		}
		if out, err := m.run(nil, "userdel", midUser); err != nil {
			m.say("提示: 用户 %s 未删除: %s", midUser, strings.TrimSpace(out))
		}
		m.say("已删除程序、数据与配置。")
		return nil
	}
	m.say("已卸载程序；数据、配置与备份保留。")
	return nil
}
