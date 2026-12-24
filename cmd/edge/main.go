// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2025 Aero AI System

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/aero-protocol/aero/internal/edge"
)

func main() {
	if len(os.Args) > 1 {
		if code, handled := manageCommand(newManager(), os.Args[1:]); handled {
			os.Exit(code)
		}
	} else if m := newManager(); filepath.Base(os.Args[0]) == "aero" || m.tty { // 手工直接敲：进菜单，不能启动服务
		code, _ := manageCommand(m, []string{"menu"})
		os.Exit(code)
	}
	if len(os.Args) > 1 && os.Args[1] == "cleanup-host" {
		os.Exit(cleanupHostCmd(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "check-cert" {
		os.Exit(checkCertCmd(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "config" {
		os.Exit(configCmd(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "egress" {
		os.Exit(egressCmd(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "bw" {
		os.Exit(bwCmd(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "console-url" {
		os.Exit(consoleURLCmd(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "check" {
		os.Exit(checkCmd(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		os.Exit(adminCmd(os.Args[2:]))
	}
	showVer := flag.Bool("version", false, "print version and exit")
	listen := flag.String("listen", ":443", "listen address (e.g. :443)")
	domain := flag.String("domain", "", "public domain or SNI")
	token := flag.String("token", "", "initial bootstrap token (auto-generated if empty)")
	certFile := flag.String("cert", "", "path to TLS cert PEM")
	keyFile := flag.String("key", "", "path to TLS key PEM")
	dataDir := flag.String("data-dir", defaultDataDir(), "data directory for users.db and client-sub.json")
	adminKey := flag.String("admin-key", "", "remote Admin API key (X-Aero-Admin-Key)")
	profile := flag.String("profile", "", "performance profile: tiny|small|medium (empty: chosen from the machine's memory, small by default)")
	maxConn := flag.Int("max-conn", 0, "max active tunnels global (0=default)")
	maxConnUser := flag.Int("max-conn-user", 0, "max active tunnels per user token (0=default)")
	rateIP := flag.Int("rate-ip", 0, "max incoming connections/s/IP (0=default)")
	bwUser := flag.Int("bw-user", 0, "max bandwidth bytes/s per user (0=unlimited)")
	bwTotalMbps := flag.Int("bw-total-mbps", 0, "node egress bandwidth in Mbit/s (both directions); >0 enables adaptive fair sharing, admins exempt (0=off)")
	advHost := flag.String("advertise-host", "", "public advertise host in subscription")
	coverName := flag.String("cover-name", "CloudEdge CDN", "cover site title")
	configPath := flag.String("config", "", "path to JSON configuration file")
	warpProxy := flag.String("warp-proxy", "", "WARP egress plugin: local SOCKS5 of the official client, e.g. 127.0.0.1:40000 (empty = off; toggle in console)")
	warpAll := flag.Bool("warp-all", false, "route all outbound traffic via WARP proxy instead of only AI & Google domains")
	globalTUNDevice := flag.String("global-tun", "", "shared TUN device name for CONNECT-IP NAT (e.g. aero-tun0)")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "AERO edge v%s — high-performance protocol edge node\n\n", edge.Version)
		fmt.Fprintf(os.Stderr, "Usage: aero-edge [options]\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() > 0 { // 认不出的命令绝不能按默认配置另起一个服务
		fmt.Fprintf(os.Stderr, "未知命令: %s\n\n%s", flag.Arg(0), helpText)
		os.Exit(2)
	}

	if *showVer {
		fmt.Printf("aero-edge %s (protocol=%s, api_level=%d)\n", edge.Version, edge.Protocol, edge.APILevel)
		return
	}

	raiseFileLimits()

	cfg := edge.ServerConfig{
		Listen:          *listen,
		Domain:          *domain,
		Token:           *token,
		CertFile:        *certFile,
		KeyFile:         *keyFile,
		DataDir:         *dataDir,
		AdminKey:        *adminKey,
		Profile:         *profile,
		MaxConn:         *maxConn,
		MaxConnUser:     *maxConnUser,
		RateIP:          *rateIP,
		BWUser:          *bwUser,
		BWTotalMbps:     *bwTotalMbps,
		AdvertiseHost:   *advHost,
		CoverName:       *coverName,
		WarpProxy:       *warpProxy,
		WarpAll:         *warpAll,
		GlobalTUNDevice: *globalTUNDevice,
	}

	targetConfig := *configPath
	if targetConfig == "" {
		if _, err := os.Stat("/etc/aero/edge.json"); err == nil {
			targetConfig = "/etc/aero/edge.json"
		}
	}

	if targetConfig != "" {
		data, err := os.ReadFile(targetConfig)
		if err != nil {
			log.Fatalf("failed to read config file %s: %v", targetConfig, err)
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			log.Fatalf("failed to parse config file %s: %v", targetConfig, err)
		}
		var raw map[string]any // 读入时的原始内容：启动末尾写回配置时用它判断文件期间有没有被别人改过
		if json.Unmarshal(data, &raw) == nil {
			cfg.ConfigAtLoad = raw
		}
		if *globalTUNDevice != "" {
			cfg.GlobalTUNDevice = *globalTUNDevice
		}
		log.Printf("[CONFIG] loaded configuration from %s", targetConfig)
	}

	// edge 持久化自身配置的路径：显式 --config 或已存在的 /etc/aero/edge.json；
	// 首次以 root 在 Linux 运行时创建 /etc/aero/edge.json。其他情况不持久化。
	switch {
	case targetConfig != "":
		cfg.ConfigPath = targetConfig
	case runtime.GOOS == "linux" && os.Geteuid() == 0:
		cfg.ConfigPath = "/etc/aero/edge.json"
	}

	// 配置没写 profile 时按本机内存自动选档：小内存机器不再默认使用最大的 QUIC 接收窗口与连接上限
	mem := edge.PhysicalMemoryMB()
	if cfg.Profile == "" {
		cfg.Profile = edge.EffectiveProfile("", mem)
		log.Printf("[INIT] profile not set: using %q for %d MB of memory (set \"profile\" in the config to override)", cfg.Profile, mem)
	}
	if lim := edge.ApplyMemoryLimit(mem); lim > 0 {
		log.Printf("[INIT] Go soft memory limit %d MB (75%% of %d MB; set GOMEMLIMIT to override)", lim>>20, mem)
	}

	// Apply profiles if not explicitly overridden
	applyProfileDefaults(&cfg)

	log.Printf("[INIT] starting AERO edge server %s on %s...", edge.Version, cfg.Listen)
	if err := edge.Run(cfg); err != nil {
		log.Fatalf("fatal server error: %v", err)
	}
}

func applyProfileDefaults(cfg *edge.ServerConfig) {
	switch cfg.Profile {
	case "tiny":
		if cfg.MaxConn == 0 {
			cfg.MaxConn = 512
		}
		if cfg.MaxConnUser == 0 {
			cfg.MaxConnUser = 128
		}
		if cfg.RateIP == 0 {
			cfg.RateIP = 50
		}
	case "medium":
		if cfg.MaxConn == 0 {
			cfg.MaxConn = 8192
		}
		if cfg.MaxConnUser == 0 {
			cfg.MaxConnUser = 2048
		}
		if cfg.RateIP == 0 {
			cfg.RateIP = 400
		}
	default: // "small" or custom
		if cfg.MaxConn == 0 {
			cfg.MaxConn = edge.DefaultMaxGlobal
		}
		if cfg.MaxConnUser == 0 {
			cfg.MaxConnUser = edge.DefaultMaxPerTok
		}
		if cfg.RateIP == 0 {
			cfg.RateIP = 200
		}
	}
}

func defaultDataDir() string {
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		return "/var/lib/aero"
	}
	return "./data"
}

const defaultConfigPath = "/etc/aero/edge.json"

// configCmd 实现 `aero-edge config get <key>` 与 `aero-edge config set <key> <value|->`（-config 指定文件；- 从标准输入读取）。
// edge 的配置只经这里修改（校验后原子写入），修改后需 `aero-edge check` 通过再重启服务生效。
func configCmd(args []string) int {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	path := fs.String("config", defaultConfigPath, "edge config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	a := fs.Args()
	switch {
	case len(a) == 2 && a[0] == "get":
		v, err := edge.ConfigGet(*path, a[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, "config:", err)
			return 1
		}
		fmt.Println(v)
	case len(a) == 3 && a[0] == "set":
		val := a[2]
		if val == "-" { // 从标准输入读取（密钥不出现在命令行与进程列表中）
			b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
			if err != nil {
				fmt.Fprintln(os.Stderr, "config:", err)
				return 1
			}
			val = strings.TrimSpace(string(b))
		}
		v, err := edge.ConfigSet(*path, a[1], val)
		if err != nil {
			fmt.Fprintln(os.Stderr, "config:", err)
			return 1
		}
		if a[1] == "admin_key" && a[2] == "random" {
			fmt.Println(v) // 生成的密钥只显示这一次
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: aero-edge config [-config FILE] get <key> | set <key> <value>")
		return 2
	}
	return 0
}

// bwCmd 实现 `aero-edge bw measure [-config FILE] [-force] [-write]`（ADR-0024）：
// 测量本机出口带宽（4 条并发上传，取稳态上行的 90%），输出建议的 bw_total_mbps（Mbit/s）；-write 同时写入配置。
// 节点有流量时拒绝测量，测量期间有人上线立即中止（-force 只跳过开始前的检查）；写入后需 `aero-edge check` 通过再重启服务生效。
func bwCmd(args []string) int {
	if len(args) == 0 || args[0] != "measure" {
		fmt.Fprintln(os.Stderr, "usage: aero-edge bw measure [-config FILE] [-force] [-write]")
		return 2
	}
	fs := flag.NewFlagSet("bw measure", flag.ContinueOnError)
	path := fs.String("config", defaultConfigPath, "edge config file")
	force := fs.Bool("force", false, "skip the idle check before measuring (the abort-on-new-traffic guard stays on)")
	write := fs.Bool("write", false, "write the result to bw_total_mbps in the config file")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *write { // 先确认配置存在、可解析、可写，免得测完 15 秒和 200MB 流量才发现写不进去
		if _, err := edge.ConfigGet(*path, "bw_total_mbps"); err != nil {
			fmt.Fprintln(os.Stderr, "bw:", err)
			return 1
		}
		f, err := os.OpenFile(*path, os.O_WRONLY, 0)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bw: config file is not writable:", err)
			return 1
		}
		_ = f.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	mbps, err := edge.MeasureUplinkMbps(ctx, edge.BWMeasureOptions{
		Force: *force,
		Logf:  func(f string, a ...any) { fmt.Fprintf(os.Stderr, "bw: "+f+"\n", a...) },
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "bw:", err)
		return 1
	}
	fmt.Println(mbps)
	if *write {
		if _, err := edge.ConfigSet(*path, "bw_total_mbps", strconv.Itoa(mbps)); err != nil {
			fmt.Fprintln(os.Stderr, "bw:", err)
			return 1
		}
	}
	return 0
}

// checkCmd 实现 `aero-edge check`：只读检查节点能否（重新）启动并对外服务；有 FAIL 时退出码 1。
func checkCmd(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	path := fs.String("config", defaultConfigPath, "edge config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rc := 0
	for _, it := range edge.CheckNode(*path) {
		fmt.Printf("%-4s %-12s %s\n", it.Level, it.Name, it.Detail)
		if it.Level == "FAIL" {
			rc = 1
		}
	}
	return rc
}

// consoleURLCmd 实现 `aero-edge console-url [-config FILE]`：只读，输出控制台完整网址（含密钥，供 aero status 显示）。
func consoleURLCmd(args []string) int {
	fs := flag.NewFlagSet("console-url", flag.ContinueOnError)
	path := fs.String("config", defaultConfigPath, "edge config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	u, err := edge.ConsoleURLFromConfig(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "console-url:", err)
		return 1
	}
	fmt.Println(u)
	return 0
}

// checkCertCmd 实现 `aero-edge check-cert -domain D`：只读检查系统 acme.sh/certbot 默认位置是否有覆盖 D 的
// 有效证书（与启动时规则相同），以 KEY=VALUE 行输出，供安装前预检。始终退出 0，结果看 CERT_FOUND。
func checkCertCmd(args []string) int {
	fs := flag.NewFlagSet("check-cert", flag.ContinueOnError)
	domain := fs.String("domain", "", "node domain")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	r := edge.CheckSystemCert(*domain)
	yes := map[bool]string{true: "yes", false: "no"}
	fmt.Printf("CERT_DOMAIN=%s\nCERT_FOUND=%s\nACME_SH=%s\nCERTBOT=%s\n", r.Domain, yes[r.Found], yes[r.ACMESh], yes[r.Certbot])
	if r.Found {
		fmt.Printf("CERT_FILE=%s\nCERT_NOT_AFTER=%s\n", r.CertFile, r.NotAfter.UTC().Format(time.RFC3339))
	}
	fmt.Printf("CERT_SEARCHED=%s\n", strings.Join(r.Searched, ","))
	return 0
}

func resolveDataDir(dir, cfg string) (string, error) {
	if dir != "" {
		return dir, nil
	}
	if cfg == "" {
		if _, err := os.Stat(defaultConfigPath); err == nil {
			cfg = defaultConfigPath
		}
	}
	if cfg != "" {
		var c struct {
			DataDir string `json:"data_dir"`
		}
		b, err := os.ReadFile(cfg)
		if err == nil {
			err = json.Unmarshal(b, &c)
		}
		if err != nil {
			return "", fmt.Errorf("read %s: %w", cfg, err)
		}
		dir = c.DataDir
	}
	if dir == "" {
		dir = defaultDataDir()
	}
	return dir, nil
}

// cleanupHostCmd 实现 `aero-edge cleanup-host [-data-dir DIR] [-config FILE]`：edge 停止后还原宿主状态
// （带标记的规则、ip_forward）。供 systemd ExecStopPost 调用（含崩溃），也可手动执行；edge 运行中时拒绝。
// 数据目录与服务一致：-data-dir 优先，其次配置文件的 data_dir（-config 或已存在的 /etc/aero/edge.json），最后默认值。
func cleanupHostCmd(args []string) int {
	fs := flag.NewFlagSet("cleanup-host", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "edge data directory (default: config data_dir, else "+defaultDataDir()+")")
	configPath := fs.String("config", "", "edge config file (default: /etc/aero/edge.json if present)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dir, err := resolveDataDir(*dataDir, *configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cleanup-host: %v\n", err)
		return 1
	}
	if err := edge.CleanupHost(dir); err != nil {
		fmt.Fprintf(os.Stderr, "cleanup-host: %v\n", err)
		return 1
	}
	return 0
}

// egressCmd 实现 `aero-edge egress show|set-final|import`（ADR-0033）：直接读写 edge.json 同目录的 egress.json，
// 运行中的 edge 在 ≤5 秒内热加载；本命令不重启服务。
func egressCmd(args []string) int {
	fs := flag.NewFlagSet("egress", flag.ContinueOnError)
	path := fs.String("config", defaultConfigPath, "edge config file")
	tag := fs.String("tag", "", "import: outbound tag (default: name in the description, else \"proxy\")")
	setFinal := fs.Bool("set-final", false, "import: also make it the default outbound")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	a := fs.Args()
	switch {
	case len(a) == 1 && a[0] == "show":
		out, err := edge.EgressShow(*path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "egress:", err)
			return 1
		}
		fmt.Print(out)
	case len(a) == 2 && a[0] == "set-final":
		if err := edge.EgressSetFinal(*path, a[1]); err != nil {
			fmt.Fprintln(os.Stderr, "egress:", err)
			return 1
		}
	case len(a) == 2 && a[0] == "import":
		ob, err := edge.EgressImport(*path, a[1], *tag, *setFinal)
		if err != nil {
			fmt.Fprintln(os.Stderr, "egress:", err)
			return 1
		}
		fmt.Printf("imported outbound %q (socks %s:%d)\n", ob.Tag, ob.Server, ob.ServerPort)
	default:
		fmt.Fprintln(os.Stderr, "usage: aero-edge egress [-config FILE] show | set-final <tag> | [-tag NAME] [-set-final] import <socks5://host:port | host:port | sing-box/Clash snippet>")
		return 2
	}
	return 0
}
