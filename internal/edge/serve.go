// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2025 Aero AI System

package edge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
)

//go:embed cover.html
var coverHTML []byte

//go:embed cover.css
var coverCSS []byte

// ServerConfig configures the AERO edge server
type ServerConfig struct {
	Listen                     string `json:"listen"`                       // e.g. ":443"
	Domain                     string `json:"domain"`                       // public domain / SNI
	Token                      string `json:"token"`                        // initial auth token (auto if empty)
	CertFile                   string `json:"cert_file"`                    // TLS cert PEM
	KeyFile                    string `json:"key_file"`                     // TLS key PEM
	DataDir                    string `json:"data_dir"`                     // data dir for users.db / client-sub.json
	AdminKey                   string `json:"admin_key"`                    // admin auth key
	Profile                    string `json:"profile"`                      // tiny|small|medium
	MaxConn                    int    `json:"max_conn"`                     // max tunnels global
	MaxConnUser                int    `json:"max_conn_user"`                // max tunnels per user
	RateIP                     int    `json:"rate_ip"`                      // new conns/s/IP
	BWUser                     int    `json:"bw_user"`                      // bytes/s per token
	BWTotalMbps                int    `json:"bw_total_mbps,omitempty"`      // 节点出口可用带宽（Mbit/s，上下行合计）；>0 启用自适应公平（ADR-0024），缺省 0 不启用
	CongestionControl          string `json:"congestion_control,omitempty"` // lossy（默认）|cubic：下行（服务端发送）的 QUIC 拥塞控制，ADR-0019；节点用 aero config set congestion_control cubic 回退
	AdvertiseHost              string `json:"advertise_host"`               // host in subscription
	CoverName                  string `json:"cover_name"`                   // cover site title
	CoverFile                  string `json:"cover_file,omitempty"`         // 自定义伪装页（单个自包含 HTML）的路径；空 = 内置页面
	coverPage                  []byte // 启动时从 CoverFile 读入
	LineType                   string `json:"line_type,omitempty" yaml:"line_type"`
	ISPAffinity                string `json:"isp_affinity,omitempty" yaml:"isp_affinity"`
	IP                         string `json:"ip,omitempty" yaml:"ip"`
	AllowSelfSignedCertForTest bool   `json:"-"`                              // 仅允许单元测试显式开启，生产环境严禁自签
	Role                       string `json:"role,omitempty"`                 // single|ingress|egress, default single
	ExperimentalIngress        bool   `json:"experimental_ingress,omitempty"` // role=ingress 生产不启用（api/dataplane.md §8）：必须显式打开此实验开关才允许启动
	HopCredential              string `json:"hop_credential,omitempty"`       // hop credential for multi-hop (strictly distinct from user token)
	NextHopAddr                string `json:"next_hop_addr,omitempty" yaml:"next_hop_addr"`
	NextHopSNI                 string `json:"next_hop_sni,omitempty" yaml:"next_hop_sni"`
	ECH                        string `json:"ech,omitempty" yaml:"ech"`
	// ECH 服务端（默认关）：开启后启动时生成/加载 ech_keys.json，订阅下发 ECH 配置；外层名必须有有效证书。
	ECHEnabled               bool                          `json:"ech_enabled,omitempty" yaml:"ech_enabled"`
	ECHPublicName            string                        `json:"ech_public_name,omitempty" yaml:"ech_public_name"`
	ECHPublicCertFile        string                        `json:"ech_public_cert,omitempty" yaml:"ech_public_cert"` // 可选；缺省在 acme.sh/certbot 目录里按外层名查找
	ECHPublicKeyFile         string                        `json:"ech_public_key,omitempty" yaml:"ech_public_key"`
	EncryptedClientHelloKeys []tls.EncryptedClientHelloKey `json:"-"` // ECH server keys (never serialised)
	ObfsPassword             string                        `json:"obfs_password,omitempty" yaml:"obfs_password"`
	FallbackObfsPasswords    []string                      `json:"fallback_obfs_passwords,omitempty" yaml:"fallback_obfs_passwords"`
	PaddingJitter            bool                          `json:"padding_jitter,omitempty" yaml:"padding_jitter"`
	AltListenPorts           []int                         `json:"alt_listen_ports,omitempty" yaml:"alt_listen_ports"`
	IPv6Prefix               string                        `json:"ipv6_prefix,omitempty" yaml:"ipv6_prefix"`
	GlobalTUNDevice          string                        `json:"global_tun_device,omitempty" yaml:"global_tun_device"`
	WarpProxy                string                        `json:"warp_proxy,omitempty" yaml:"warp_proxy"`
	WarpAll                  bool                          `json:"warp_all,omitempty" yaml:"warp_all"`
	// C3 签名 token（api/token.md）：开关与 sub 的签发公钥（kid → 32 字节 Ed25519 公钥 base64）。
	AuthSignedToken bool              `json:"auth_signed_token,omitempty" yaml:"auth_signed_token"`
	TokenIssuers    map[string]string `json:"token_issuers,omitempty" yaml:"token_issuers"`
	// C6 只读接口（api/edge-public.yaml）：开关、计量只读密钥（32 字节随机 hex，开启时自动生成并持久化）、
	// 节点稳定标识（不是域名）。关闭时不计量、不生成。
	UsageAPI bool `json:"usage_api,omitempty" yaml:"usage_api"`
	// LogPeerIP 为 true 时日志记录客户端明文源地址；缺省 false，日志只写 peer=<短哈希>（2.1.5-B，peerlog.go）。
	LogPeerIP bool `json:"log_peer_ip,omitempty" yaml:"log_peer_ip"`
	// C4 账户状态拉取（api/sub-revocation.yaml，ADR-0022）：两者都非空时开启；中台不可达时沿用最后状态。
	FeedURL     string `json:"feed_url,omitempty" yaml:"feed_url"`
	FeedKey     string `json:"feed_key,omitempty" yaml:"feed_key"`
	MeteringKey string `json:"metering_key,omitempty" yaml:"metering_key"`
	NodeID      string `json:"node_id,omitempty" yaml:"node_id"`
	// ConnectIP 控制 CONNECT-IP（全局隧道）：未配置时开启，需要 TUN 并修改宿主转发（ADR-0012）；
	// 显式 false 时只提供 TCP/UDP 代理与 DoH，不创建 TUN、不修改宿主（适合没有 TUN 的 VPS）。
	ConnectIP *bool `json:"connect_ip,omitempty" yaml:"connect_ip"`
	// ConnectIPRSessions 是 ai 类每个 QUIC 连接允许的 capsule 会话数（ADR-0023）：0 表示默认（defaultRSessions，
	// 目前为 1，与旧行为相同）；合法范围 1..maxRSessions。
	ConnectIPRSessions int `json:"connect_ip_r_sessions,omitempty" yaml:"connect_ip_r_sessions"`
	// RemoteAdminV1 控制 C13 远程管理接口（api/edge-remote.yaml，ADR-0016）：未配置时开启，显式 false 关闭
	// （用户决定 2026-11-12）。接口仍需管理密钥，未鉴权返回伪装站。
	RemoteAdminV1 *bool `json:"remote_admin_v1,omitempty" yaml:"remote_admin_v1"`
	// UserDefaults 是新建本地用户的缺省值与“即将耗尽”提醒阈值（C13 /admin/v1/user-defaults）；nil 取内置缺省
	// （不限期、不限量、3 台设备、7 天、80%）。
	UserDefaults *UserDefaults `json:"user_defaults,omitempty" yaml:"user_defaults"`
	// DrainTimeoutSec 是收到停止信号后的排空上限（秒，L0 §8.6）；0 表示默认 15 秒。
	DrainTimeoutSec int `json:"drain_timeout,omitempty"`
	// certAutoDiscovered 表示 CertFile/KeyFile 来自系统 acme.sh/certbot 默认位置的自动发现：不写入配置，
	// 每次启动重新查找（换域名、续期换目录后仍然正确）。
	certAutoDiscovered bool
	// echConfigList 是本节点当前的 ECHConfigList（Base64），由 NewServer 在 setupECH 之后填入；
	// 没有 ECH 私钥时为空，订阅里本节点条目的 ech 也就为空。
	echConfigList string
	// ConfigPath 是 edge 持久化自身配置的文件路径，仅由 cmd/edge 显式设置。
	// 为空时 NewServer 不读写任何宿主配置文件（测试与嵌入使用）。
	ConfigPath string `json:"-"`
	// ConfigAtLoad 是 cmd/edge 读入配置文件时的原始内容（键 → 值）。启动末尾写回配置时以它为基准判断“文件在启动期间有没有被别人改过”，
	// 比 NewServer 入口再读一次快照更准（少了从读文件到进入 NewServer 之间的窗口）。nil 时 NewServer 自己在入口读一次。
	ConfigAtLoad map[string]any `json:"-"`
}

// Server is the unified edge server instance
type Server struct {
	cfg              ServerConfig
	validator        *Validator
	tokenStore       *TokenStore
	subStore         *SubStore
	nodeDB           *nodeDB // users.db 的共享连接（tokenStore 与 subStore 都用它）；Close 最后关闭
	instanceID       string  // 节点实例标识（users.db 的 meta），构造时确定、之后只读；C13 状态用
	connLimit        *ConnLimiter
	dialGuard        *DialGuard
	quicServer       *QUICServer
	adminHandler     *AdminHandler
	subHandler       *SubHandler
	geoHandler       *GeoDataHandler
	gameHandler      *GameDataHandler // 游戏名单（C15，ADR-0028）
	consoleHandler   *ConsoleHandler
	metricsCollector *MetricsCollector
	purityEngine     *PurityEngine

	ctx    context.Context
	cancel context.CancelFunc

	certLoader       *DynamicCertLoader
	ech              *echRuntime // ech_enabled=false 时为 nil
	tlsCert          *tls.Certificate
	httpServer       *http.Server
	tcpListener      net.Listener
	quicListener     *quic.Listener
	altQuicListeners []*quic.Listener

	startedAt time.Time

	instanceLock   *instanceLock
	hostStateDir   string                   // 非空：已修改宿主（规则、ip_forward），Close 时按该目录的状态日志还原
	dataDir        string                   // 数据目录（绝对路径）
	usageMeter     *UsageMeter              // 计量；usage_api 或 C4 开启时存在（cfgMu 保护）
	accounts       *AccountTable            // C4 账户状态；nil 表示未开启（ADR-0022）
	feed           *FeedPuller              // C4 拉取器；nil 表示未开启
	usageAPI       atomic.Pointer[usageAPI] // ServeHTTP 并发读取
	usageStop      chan struct{}            // 通知计量落盘协程退出
	usageDone      chan struct{}            // 计量落盘协程已退出
	remoteAdmin    *remoteAdmin             // C13；nil 表示 remote_admin_v1 关闭
	certDiscovered bool                     // 证书来自系统 ACME 默认位置（重新加载时重新查找）
	restartCh      chan struct{}            // C13 重启请求：Run 排空后返回，由服务管理器拉起
	restartOnce    sync.Once
	cfgMu          sync.Mutex // 串行化运行时配置修改与持久化（WARP、计量开关）

	// ready 为真表示可以接流量：Start 完成后置位，排空开始时清除（/readyz）。
	ready atomic.Bool
}

// isLoopbackRemote 判断请求来源是否为本机回环地址。
func isLoopbackRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// MaskToken masks a token for safe logging (never print plaintext tokens)
func MaskToken(t string) string {
	if len(t) <= 8 {
		return "***"
	}
	return t[:4] + "…" + t[len(t)-4:]
}

// maxRSessions 是 connect_ip_r_sessions 的上限：每条会话占一个地址、64KB 缓冲与多个协程（ADR-0023）。
const maxRSessions = 16

// validRSessions 判断 connect_ip_r_sessions 的取值是否合法（0 表示未配置）。
func validRSessions(n int) bool { return n >= 0 && n <= maxRSessions }

// NewServer creates a new Server instance from ServerConfig
// maxBWTotalMbps 是 bw_total_mbps 的上限（Mbit/s，即 1 Tbit/s）：拒绝明显的误配，也保证换算不溢出。
const maxBWTotalMbps = 1_000_000

// bwTotalBytesPerSec 把 bw_total_mbps（Mbit/s）换算成字节/秒（1 Mbit/s = 125000 B/s）；0 表示不启用。
func bwTotalBytesPerSec(mbps int) int { return mbps * 125_000 }

func NewServer(cfg ServerConfig) (*Server, error) {
	// 配置文件在启动入口处的快照：启动末尾要把生效配置写回文件，期间运维（或中台安装流程）可能已改了文件，不能被覆盖回去（见 persistStartupConfig）。
	cfgFileAtStart := cfg.ConfigAtLoad
	if cfgFileAtStart == nil && strings.TrimSpace(cfg.ConfigPath) != "" {
		if m, err := readConfigMap(cfg.ConfigPath); err == nil {
			cfgFileAtStart = m
		}
	}
	if !validRSessions(cfg.ConnectIPRSessions) {
		return nil, fmt.Errorf("invalid connect_ip_r_sessions %d: must be 1..%d (or unset)", cfg.ConnectIPRSessions, maxRSessions)
	}
	if cfg.BWTotalMbps < 0 || cfg.BWTotalMbps > maxBWTotalMbps {
		return nil, fmt.Errorf("invalid bw_total_mbps %d: must be 0 (off) or 1..%d", cfg.BWTotalMbps, maxBWTotalMbps)
	}
	// 自定义伪装页读不出来时退回内置页面而不是拒绝启动：节点可用性优先，`aero-edge check` 会给 WARN。
	if path := strings.TrimSpace(cfg.CoverFile); path != "" {
		page, err := loadCoverFile(path)
		if err != nil {
			log.Printf("[EDGE] [WARN] cover_file unusable, serving the built-in cover page: %v", err)
		}
		cfg.coverPage = page
	}
	// 0. Multi-hop Role 与跳间凭证校验 (P7 规范)
	role := strings.ToLower(strings.TrimSpace(cfg.Role))
	if role == "" {
		role = "single"
	}
	if role != "single" && role != "ingress" && role != "egress" {
		return nil, fmt.Errorf("invalid server role %q: only single, ingress, egress allowed", cfg.Role)
	}
	cfg.Role = role

	if role == "ingress" || role == "egress" {
		if strings.TrimSpace(cfg.HopCredential) == "" {
			return nil, fmt.Errorf("hop credential required: multi-hop role %s requires valid hop credential (hop credential must not be empty and is strictly distinct from user token)", role)
		}
	}
	if (role == "ingress" || role == "egress") && cfg.Token != "" && strings.TrimSpace(cfg.HopCredential) == cfg.Token {
		return nil, fmt.Errorf("hop credential must differ from the user token")
	}
	if role == "ingress" && strings.TrimSpace(cfg.NextHopAddr) == "" {
		return nil, fmt.Errorf("next hop address required: ingress role requires valid next_hop_addr")
	}
	if role == "ingress" && !cfg.ExperimentalIngress {
		// 多跳入口生产已锁定（2026-12-01 用户决定）：默认拒绝启动，避免误配置后把入口暴露成出口。
		return nil, fmt.Errorf("role=ingress is disabled in production (experimental): set experimental_ingress=true to enable")
	}

	if cfg.Listen == "" {
		cfg.Listen = ":443"
	}
	if cfg.DataDir == "" {
		if runtime.GOOS == "linux" && os.Geteuid() == 0 {
			cfg.DataDir = "/var/lib/aero"
		} else {
			cfg.DataDir = "./data"
		}
	}
	absDataDir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		absDataDir = cfg.DataDir
	}
	if err := os.MkdirAll(absDataDir, 0o755); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	// 同一数据目录只允许一个实例（ADR-0005）；构造失败的所有路径都释放锁。
	lock, err := acquireInstanceLock(absDataDir)
	if err != nil {
		return nil, err
	}
	constructed := false
	var ndb *nodeDB // 节点库 users.db：Token 存储与订阅存储共享这一个连接；构造中途失败时在此关闭，成功后由 Server.Close 关
	defer func() {
		if !constructed {
			if ndb != nil {
				_ = ndb.Close()
			}
			_ = lock.release()
		}
	}()

	// 1. Validator & TokenStore（节点库 users.db 的 tokens 表；原 tokens.json）
	validator := NewValidator()
	if ndb, err = openNodeDB(absDataDir); err != nil {
		return nil, fmt.Errorf("open node db: %w", err)
	}
	tokenStore, err := openTokenStoreOn(ndb, absDataDir, validator)
	if err != nil {
		return nil, fmt.Errorf("open token store: %w", err)
	}

	tok := cfg.Token
	if tok == "" {
		if list := tokenStore.List(); len(list) > 0 {
			tok = pickBootstrapToken(list)
		} else {
			var err error
			tok, err = GenerateToken()
			if err != nil {
				return nil, fmt.Errorf("bootstrap token: %w", err)
			}
		}
	}
	if err := tokenStore.Ensure(tok, "default", 365*24*time.Hour); err != nil {
		return nil, fmt.Errorf("ensure token: %w", err)
	}

	// 2. TLS 证书：未显式配置时，从系统 acme.sh / certbot 的默认位置查找（只读）。
	certDiscovered := false
	// 旧版本把自动发现的路径（系统 ACME 默认目录）写进了配置：按自动发现处理，找不到时再退回配置的路径。
	explicitCert, explicitKey := cfg.CertFile, cfg.KeyFile
	if explicitCert != "" && underSystemCertDir(explicitCert) {
		cfg.CertFile, cfg.KeyFile = "", ""
	}
	if cfg.CertFile == "" || cfg.KeyFile == "" {
		dirs := systemCertDirs()
		var found bool
		for _, d := range []string{cfg.Domain, cfg.AdvertiseHost} {
			if d = normalizeCertDomain(d); d == "" {
				continue
			}
			if c, ok := findSystemCert(dirs, d, time.Now()); ok {
				cfg.CertFile, cfg.KeyFile, found = c.CertFile, c.KeyFile, true
				break
			}
		}
		if !found && normalizeCertDomain(cfg.Domain) == "" {
			if c, ok := findSystemCert(dirs, "", time.Now()); ok { // 未配置域名：采用宿主上的有效证书及其域名
				cfg.CertFile, cfg.KeyFile, cfg.Domain, found = c.CertFile, c.KeyFile, c.Domain, true
			}
		}
		if found {
			certDiscovered = true
			cfg.certAutoDiscovered = true
			log.Printf("[EDGE] using system certificate %s (domain %s)", cfg.CertFile, cfg.Domain)
		} else if explicitCert != "" && cfg.CertFile == "" {
			cfg.CertFile, cfg.KeyFile = explicitCert, explicitKey // 默认目录里按域名找不到：沿用配置的路径
		} else if !cfg.AllowSelfSignedCertForTest {
			return nil, errNoSystemCert(normalizeCertDomain(cfg.Domain), dirs)
		}
	}

	var certLoader *DynamicCertLoader
	if cfg.CertFile != "" && cfg.KeyFile != "" {
		c, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load tls cert: %w", err)
		}
		certLoader = NewDynamicCertLoader(cfg.CertFile, cfg.KeyFile, &c)
	} else {
		if !cfg.AllowSelfSignedCertForTest {
			return nil, fmt.Errorf("production edge server strictly requires valid TLS certificate (--cert and --key); self-signed cert is prohibited to prevent active probing")
		}
		dom := cfg.Domain
		if dom == "" {
			dom = "localhost"
		}
		c, err := generateSelfSignedCert(dom)
		if err != nil {
			return nil, fmt.Errorf("generate self-signed cert: %w", err)
		}
		certLoader = NewDynamicCertLoader("", "", c)
	}
	cert := certLoader.CurrentCert()

	// 2a. ECH（默认关）：外层名证书与密钥文件都就绪才继续，缺任何一项启动失败。
	echRT, err := setupECH(&cfg, absDataDir, time.Now())
	if err != nil {
		return nil, err
	}
	if echRT != nil {
		cfg.echConfigList = echRT.keys.ConfigListBase64()
	}

	// 2b. 端口轮试（ADR-0005）：只在启动时选择一次，按契约列表 StandardCandidatePorts 顺序；
	// 选定的地址随配置持久化，下次启动优先沿用。
	if addr, moved := selectListenAddr(cfg.Listen, StandardCandidatePorts, checkPortAvailable); moved {
		log.Printf("[EDGE] [PORT] %s is occupied by another program; using %s", cfg.Listen, addr)
		cfg.Listen = addr
	}
	// 存量配置里的表外端口只告警、照常启动（ADR-0034）
	if _, p, err := net.SplitHostPort(cfg.Listen); err == nil {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && !isTablePort(n) {
			log.Printf("[EDGE] [PORT] [WARN] main port %d is outside the port table; clients and the center cannot find this node on it", n)
		}
	}

	// 2c. AdminKey 自治生成与持久化保底
	if cfg.AdminKey == "" {
		if existingKey := loadExistingAdminKey(cfg.ConfigPath); existingKey != "" {
			cfg.AdminKey = existingKey
		} else {
			key, err := generateSecureAdminKey()
			if err != nil {
				return nil, fmt.Errorf("generate admin key: %w", err)
			}
			cfg.AdminKey = key
			// 不在日志中打印密钥（PROJECT_RULES：密钥与凭据不得写入日志）。
			if cfg.ConfigPath != "" {
				log.Printf("[EDGE] [AUTH] No AdminKey configured; generated one (%s) and stored it in %s", MaskToken(key), cfg.ConfigPath)
			} else {
				log.Printf("[EDGE] [AUTH] No AdminKey configured; generated an ephemeral key (%s). Set --admin-key to make it persistent", MaskToken(key))
			}
		}
	}

	// 3. Subscriptions (sub_meta.json & client-sub.json)
	_, portStr, _ := net.SplitHostPort(cfg.Listen)
	tlsPort, _ := strconv.Atoi(portStr)
	if tlsPort <= 0 {
		tlsPort = 443
	}

	adv := cfg.AdvertiseHost
	if adv == "" {
		adv = cfg.Domain
	}
	if adv == "" {
		adv = "127.0.0.1"
	}

	sni := cfg.Domain
	if sni == "" {
		sni = "localhost"
	}

	if cfg.UsageAPI {
		if err := ensureUsageIdentity(&cfg); err != nil {
			return nil, err
		}
	}

	cfg.Token = tok
	cfg.AdvertiseHost = adv
	cfg.Domain = sni
	subStore, _, err := bootstrapSubscription(cfg, ndb)
	if err != nil {
		return nil, fmt.Errorf("bootstrap subscription: %w", err)
	}
	if err := persistStartupConfig(cfg.ConfigPath, fullConfigUpdates(cfg), cfgFileAtStart); err != nil {
		log.Printf("[EDGE] [WARN] persist config: %v", err)
	}

	// 3b. Sync user tokens from subStore into tokenStore and validator
	syncUserTokensFromSubs(subStore, tokenStore)

	// 4. Traffic & Flow Limiters
	maxConn := cfg.MaxConn
	if maxConn <= 0 {
		maxConn = DefaultMaxGlobal
	}
	maxConnUser := cfg.MaxConnUser
	if maxConnUser <= 0 {
		maxConnUser = DefaultMaxPerTok
	}
	if role == "egress" {
		// 出口收到的 token 都是同一个跳间凭证（所有用户共用）：按 token 计数等于整个入口共用一份名额，
		// 一个用户就能占满。每 token 上限放宽到全局上限，只受全局上限约束；用户级限额在入口执行（api/dataplane.md §8）。
		maxConnUser = maxConn
	}
	connLimit := NewConnLimiter(maxConn, maxConnUser)
	bwLimit := NewFairBandwidthLimiter(cfg.BWUser, bwTotalBytesPerSec(cfg.BWTotalMbps))
	dialGuard := NewDialGuard(256)
	defer func() { // 构造失败的路径上释放出站探测与配置轮询协程
		if !constructed {
			dialGuard.Close()
		}
	}()
	if role == "egress" {
		dialGuard.perTokMax = 256 // 同上：共用凭证下按 token 的拨号上限放宽到并发总量
	}
	if cfg.AllowSelfSignedCertForTest {
		dialGuard.AllowLocal = true
	}

	// 4b. 出站（ADR-0033）：egress.json 存在且有效时以文件为准；没有文件时由旧键 warp_proxy/warp_all 推导
	// （只有“回环 IP:端口 且 warp_all=true”才是接管）。不探测本机端口：本机上任何恰好监听 40000/1080 的服务都不会被当作出口。
	dialGuard.SetWarpProxy(strings.TrimSpace(cfg.WarpProxy), cfg.WarpAll)
	dialGuard.AttachEgressFile(egressConfigPath(cfg.ConfigPath))
	{
		st := dialGuard.router.Status()
		log.Printf("[EGRESS] default outbound %q (source=%s, %d outbound(s)); WARP unreachable => new connections fall back to direct", st.Final, st.Source, len(st.Outbounds))
		if st.ConfigError != "" {
			log.Printf("[EGRESS] [WARN] egress.json is invalid, using the previous/legacy config: %s", st.ConfigError)
		}
	}

	rateLimit := NewRateLimiter(cfg.RateIP)

	// 4b'. C4 账户状态拉取（ADR-0022）：feed_url 与 feed_key 都配置时开启；验签用 token_issuers（与 auth_signed_token 无关）
	var accounts *AccountTable
	var feed *FeedPuller
	if cfg.FeedURL != "" && cfg.FeedKey != "" {
		keys, kerr := parseTokenIssuers(cfg.TokenIssuers)
		if kerr != nil {
			return nil, fmt.Errorf("feed: %w", kerr)
		}
		if accounts, err = NewAccountTable(filepath.Join(absDataDir, "account_state.json")); err != nil {
			return nil, fmt.Errorf("feed: %w", err)
		}
		if feed, err = NewFeedPuller(cfg.FeedURL, cfg.FeedKey, keys, accounts); err != nil {
			return nil, fmt.Errorf("feed: %w", err)
		}
		log.Printf("[FEED] C4 account feed enabled (rev %d loaded from disk)", accounts.Rev())
	} else if accounts, err = NewAccountTable(""); err != nil { // 未开启 C4：只在内存承载本地用户配额
		return nil, err
	}
	accounts.SetLocal(localAccountEntries(subStore.ListUserSubs()))

	// 4c. 计量：usage_api、C4 或本地用户有流量上限时计量（硬限需要本地实时计数，ADR-0022）；usage_api 只控制 C6 接口暴露
	var usageMeter *UsageMeter
	if cfg.UsageAPI || feed != nil || localQuotaConfigured(subStore) {
		usageMeter = OpenUsageMeterOn(ndb)
		defer func() {
			if !constructed {
				_ = usageMeter.Close()
			}
		}()
	}

	// 5. QUIC Server
	ipv6Prefix := strings.TrimSpace(cfg.IPv6Prefix)
	if ipv6Prefix == "" && !cfg.AllowSelfSignedCertForTest {
		if prefix, err := ProbeHostPublicIPv6(); err == nil {
			ipv6Prefix = prefix.String()
			log.Printf("[EDGE] Auto-probed public routed IPv6 prefix on host: %s", ipv6Prefix)
		} else {
			log.Printf("[EDGE] No public IPv6 detected on host (%v); running in IPv4-only mode", err)
		}
	}
	quicServer := NewQUICServerWithIPv6Prefix(validator, connLimit, bwLimit, dialGuard, rateLimit, ipv6Prefix)
	if role == "egress" {
		quicServer.maxUDPPerToken = int(quicServer.maxGlobalUDP)
	}
	quicServer.rSessions = cfg.ConnectIPRSessions
	quicServer.SetServerConfig(&cfg)
	if cfg.AuthSignedToken {
		keys, err := parseTokenIssuers(cfg.TokenIssuers)
		if err != nil {
			quicServer.Close()
			return nil, fmt.Errorf("auth_signed_token: %w", err)
		}
		quicServer.SetTokenVerifier(NewTokenVerifier(keys))
		log.Printf("[AUTH] signed tokens (C3) enabled with %d sub key(s)", len(keys))
	}
	if cfg.AllowSelfSignedCertForTest {
		quicServer.SetAllowLoopbackForTest(true)
	}
	tunDevice := strings.TrimSpace(cfg.GlobalTUNDevice)
	if role == "ingress" {
		// 入口不出网：CONNECT-IP 暂不经入口中继（api/dataplane.md §8），否则 TUN 流量会从入口直接出去，暴露入口为出口。
		tunDevice = ""
		quicServer.connectIPDisabled = true
		log.Printf("[EDGE] role=ingress: CONNECT-IP disabled (no TUN, host untouched); TCP/UDP/DoH are forwarded to %s", cfg.NextHopAddr)
	} else if cfg.ConnectIP != nil && !*cfg.ConnectIP {
		tunDevice = ""
		quicServer.connectIPDisabled = true
		log.Printf("[EDGE] CONNECT-IP disabled by config (connect_ip=false): no TUN, host untouched; TCP/UDP proxy and DoH only")
	} else if tunDevice == "" && runtime.GOOS == "linux" && !cfg.AllowSelfSignedCertForTest {
		tunDevice = "aero-tun0"
	} else if tunDevice == "" && runtime.GOOS == "linux" {
		if _, err := net.InterfaceByName("aero-tun0"); err == nil {
			tunDevice = "aero-tun0"
		}
	}
	hostStateDir := "" // 非空表示已修改宿主，Close 时据此还原
	if tunDevice != "" && runtime.GOOS == "linux" {
		if err := quicServer.AttachGlobalTunnelDeviceByName(context.Background(), tunDevice); err != nil {
			if strings.TrimSpace(cfg.GlobalTUNDevice) != "" || !cfg.AllowSelfSignedCertForTest {
				quicServer.Close()
				return nil, fmt.Errorf("attach global TUN %s failed: %w (CONNECT-IP requires a working TUN; set connect_ip=false to run TCP/UDP proxy only)", tunDevice, err)
			}
			log.Printf("[EDGE] [WARN] Auto-configured global TUN %s could not be attached: %v (CONNECT-IP proxy may be disabled)", tunDevice, err)
		} else {
			log.Printf("[EDGE] Global TUN device %s attached and active for CONNECT-IP data plane", tunDevice)
			// 地址或链路没配好时拒绝启动：否则 CONNECT-IP 照常接受连接，数据面却静默不通。
			if err := ConfigureGlobalTunnelDevice(tunDevice, "10.88.0.1/16", "fd88:ae80::1/64", 1360); err != nil {
				quicServer.Close()
				return nil, fmt.Errorf("configure global TUN %s: %w (set connect_ip=false to run TCP/UDP proxy only)", tunDevice, err)
			}
			// 只有 TUN 就绪后才修改宿主（ADR-0012）；失败时已做的修改由 PrepareHostForTunnel 自行还原。
			// 准备失败时拒绝启动：否则 CONNECT-IP 照常接受连接但出口不通（静默断网）。
			if err := PrepareHostForTunnel(absDataDir, tunDevice); err != nil {
				quicServer.Close()
				return nil, fmt.Errorf("prepare host for CONNECT-IP: %w (set connect_ip=false to run TCP/UDP proxy only)", err)
			}
			hostStateDir = absDataDir
		}
	} else if tunDevice != "" {
		if err := quicServer.AttachGlobalTunnelDeviceByName(context.Background(), tunDevice); err != nil {
			if strings.TrimSpace(cfg.GlobalTUNDevice) != "" {
				quicServer.Close()
				return nil, fmt.Errorf("attach configured global TUN %s: %w", tunDevice, err)
			}
			log.Printf("[EDGE] [WARN] Global TUN %s could not be attached: %v", tunDevice, err)
		}
	}

	// 6. Admin & Sub HTTP Handlers
	adminHandler := NewAdminHandler(cfg.AdminKey, validator, tokenStore, subStore)
	subHandler := &SubHandler{Store: subStore, CoverName: cfg.CoverName, Cover: cfg.coverPage}

	// 7. GeoData Handler
	geoHandler := NewGeoDataHandler(cfg.DataDir)
	gameHandler := NewGameDataHandler(cfg.DataDir)
	// 苹果描述文件：端口取启动时选定的数据面主端口（cfg.Listen 此时已定稿）。
	if _, p, err := net.SplitHostPort(cfg.Listen); err == nil {
		if port, perr := strconv.Atoi(p); perr == nil {
			subHandler.Apple = &AppleRelay{Host: strings.TrimSpace(cfg.Domain), Port: port, Direct: geoHandler.Data}
		}
	}

	// 8. Console, Sysinfo, Purity & WARP Installer (Milestone 3)
	metricsCollector := NewMetricsCollector(2 * time.Second)
	purityEngine := NewPurityEngine(strings.TrimSpace(cfg.WarpProxy)) // A4 起改为按 egress 状态

	ctx, cancel := context.WithCancel(context.Background())

	srv := &Server{
		cfg:              cfg,
		validator:        validator,
		tokenStore:       tokenStore,
		subStore:         subStore,
		nodeDB:           ndb,
		instanceID:       ndb.instanceID,
		connLimit:        connLimit,
		dialGuard:        dialGuard,
		quicServer:       quicServer,
		adminHandler:     adminHandler,
		subHandler:       subHandler,
		geoHandler:       geoHandler,
		gameHandler:      gameHandler,
		metricsCollector: metricsCollector,
		purityEngine:     purityEngine,
		ctx:              ctx,
		cancel:           cancel,
		certLoader:       certLoader,
		ech:              echRT,
		tlsCert:          cert,
		startedAt:        time.Now(),
	}

	consoleHandler := NewConsoleHandler(
		cfg.AdminKey,
		srv,
		dialGuard,
		tokenStore,
		subStore,
		metricsCollector,
		purityEngine,
		srv.serveCover,
	)
	srv.consoleHandler = consoleHandler

	if cfg.ObfsPassword != "" && len(cfg.FallbackObfsPasswords) > 0 {
		RegisterFallbackPasswords(cfg.ObfsPassword, cfg.FallbackObfsPasswords)
	}

	srv.instanceLock = lock
	srv.hostStateDir = hostStateDir
	srv.dataDir = absDataDir
	if key, kerr := loadStatelessResetKey(absDataDir); kerr != nil {
		log.Printf("[EDGE] [WARN] %v；节点重启后客户端要等空闲超时才会重连", kerr)
	} else {
		srv.quicServer.resetKey = key
	}
	adminAccounts := OpenAdminAccountStore(absDataDir)
	subStore.SetAdminAccountSource(adminAccounts)
	if consoleSessions, serr := NewConsoleSessions(absDataDir, adminAccounts); serr != nil {
		log.Printf("[CONSOLE] [WARN] session store unavailable: %v", serr)
	} else {
		consoleHandler.SetSessions(consoleSessions, adminAccounts)
	}
	srv.certDiscovered = certDiscovered
	srv.usageMeter = usageMeter // Start 时启用
	srv.accounts, srv.feed = accounts, feed
	if feed != nil {
		feed.onApplied = quicServer.EnforceNow // 中台侧变化应用后立即断开，不等 5 秒 tick
	}
	quicServer.SetAccountTable(accounts)
	if err := quicServer.rates.attach(ndb); err != nil { // 只影响“最近在线”的显示，不阻止启动
		log.Printf("[EDGE] [WARN] load last_seen: %v", err)
	}
	subHandler.Quota = srv.localQuota
	subHandler.Account = srv.feedAccount
	subStore.SetOnUsersChange(srv.onLocalUsersChange)
	srv.restartCh = make(chan struct{})
	// C13 /admin/v1/*：控制台前端也调用它（会话 token），所以管理密钥有效时总是构造；remote_admin_v1=false 只关闭“管理密钥”这条入口
	// （中台、机器），控制台会话 token 仍可用。管理密钥过短时没有控制台，也没有 C13。
	if trimmedKey := strings.TrimSpace(cfg.AdminKey); len(trimmedKey) >= minAdminKeyLen {
		srv.remoteAdmin = newRemoteAdmin(srv, trimmedKey, cfg.RemoteAdminV1 == nil || *cfg.RemoteAdminV1)
	} else {
		log.Printf("[ADMIN] [WARN] remote management API disabled: admin key shorter than %d characters (run `aero config set admin_key random`, then `aero restart`)", minAdminKeyLen)
	}
	constructed = true
	return srv, nil
}

// localQuotaConfigured 返回是否有本地用户设置了流量上限（需要计量才能执行硬限）。
func localQuotaConfigured(subStore *SubStore) bool {
	for _, u := range subStore.ListUserSubs() {
		if u.TrafficLimitBytes > 0 {
			return true
		}
	}
	return false
}

// meterRequiredLocked 返回 usage_api 关闭时是否仍须计量：C4 或本地流量上限需要本地实时计数（调用方持有 cfgMu）。
func (s *Server) meterRequiredLocked() bool {
	return s.feed != nil || (s.subStore != nil && localQuotaConfigured(s.subStore))
}

// onLocalUsersChange 在本地用户增删改落盘后刷新本地账户条目；新设流量上限而计量未运行时开启计量。
func (s *Server) onLocalUsersChange() {
	if s.accounts == nil || s.subStore == nil {
		return
	}
	s.accounts.SetLocal(localAccountEntries(s.subStore.ListUserSubs()))
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if s.usageMeter != nil || !localQuotaConfigured(s.subStore) {
		return
	}
	if s.nodeDB == nil {
		log.Printf("[QUOTA] [ERROR] local user traffic limit set but metering unavailable: node db closed")
		return
	}
	m := OpenUsageMeterOn(s.nodeDB)
	if s.ready.Load() {
		s.startUsageLocked(m)
	} else {
		s.usageMeter = m // Start 时启动落盘协程
		s.quicServer.SetUsageMeter(m)
	}
	log.Printf("[QUOTA] metering enabled for local user traffic limits")
}

// localQuota 返回本地用户本周期在本节点的真实用量（metered=false 表示未计量）与是否已超额（ADR-0022）。
func (s *Server) localQuota(u UserSub) (used int64, metered, over bool) {
	if s == nil || s.accounts == nil || s.quicServer == nil {
		return 0, false, false
	}
	uid := u.uid()
	over = errors.Is(s.accounts.Check(uid, ""), ErrQuotaExceeded)
	if m := s.quicServer.usageMeter.Load(); m != nil {
		n, ok, err := m.PeriodUsed(uid)
		if err == nil && ok {
			used, metered = n, true
		}
	}
	return used, metered, over
}

// feedAccount 把中台下发的账户当作一个订阅用户，之后的到期、限额、出文档与本地用户同一条路径。
func (s *Server) feedAccount(slug string) (UserSub, bool) {
	e, ok := s.accounts.bySlug(slug)
	if !ok || s.subStore == nil {
		return UserSub{}, false
	}
	u := UserSub{Username: slug, Slug: slug, UID: e.UID, Token: e.Token, ExpireAt: e.ExpireAt,
		TrafficLimitBytes: max(e.Quota.LimitBytes, 0), Servers: s.subStore.serversFor(e.Hosts),
		Failover: len(e.Hosts) > 0, PaidUntil: e.PaidUntil}
	if e.State == acctExpired {
		u.ExpireAt = 1 // 中台已判到期
	}
	return u, true
}

// pickBootstrapToken 在没有配置 token 时从库里已有的非用户 token 里选引导 token：优先标签为 "default" 的，
// 其余按 token 字符串排序取第一个（结果固定，不依赖 map 遍历顺序）。此时用户 token 还没有挂载，list 里只有非用户 token。
func pickBootstrapToken(list []TokenRecord) string {
	best := ""
	for _, r := range list {
		if isUserLabel(r.Label) {
			continue
		}
		if r.Label == "default" && (best == "" || r.Token < best) {
			best = r.Token
		}
	}
	if best != "" {
		return best
	}
	for _, r := range list {
		if !isUserLabel(r.Label) && (best == "" || r.Token < best) {
			best = r.Token
		}
	}
	if best == "" {
		best = list[0].Token
	}
	return best
}

// syncUserTokensFromSubs 启动时按订阅同步用户 token：有效期总是覆盖为订阅当前的
// 到期时间（续费后不会按旧到期时间被断开）；订阅已过期则移除其 token。
// ExpireAt 为 0 表示不限期（与控制台创建用户一致，100 年）。
func syncUserTokensFromSubs(subStore *SubStore, tokenStore *TokenStore) {
	if subStore == nil || tokenStore == nil {
		return
	}
	now := time.Now()
	for _, u := range subStore.ListUserSubs() {
		if u.Token == "" {
			continue
		}
		if u.ExpireAt > 0 && !now.Before(time.Unix(u.ExpireAt, 0)) {
			tokenStore.RemoveUser(u.Token)
			continue
		}
		ttl := 100 * 365 * 24 * time.Hour
		if u.ExpireAt > 0 {
			ttl = time.Unix(u.ExpireAt, 0).Sub(now)
		}
		if err := tokenStore.Add(u.Token, "user:"+u.Slug, ttl); err != nil {
			if errors.Is(err, errTokenClassConflict) {
				log.Printf("[EDGE] [WARN] user %s: its token %s is also a node owner token, so the owner token wins and this user cannot connect with it. Give the user a new token (re-create or rotate)", u.Slug, MaskToken(u.Token))
			} else {
				log.Printf("[EDGE] Warning: failed to sync user token %s (%s): %v", MaskToken(u.Token), u.Slug, err)
			}
		}
	}
}

// CurrentCert returns the active TLS certificate
func (s *Server) CurrentCert() *tls.Certificate {
	if s.certLoader != nil {
		return s.certLoader.CurrentCert()
	}
	return s.tlsCert
}

// Start launches the TCP/TLS and QUIC servers
func (s *Server) Start() error {
	peerLog.SetPlain(s.cfg.LogPeerIP)
	if s.cfg.LogPeerIP {
		log.Printf("[LOG] log_peer_ip=true：日志正在记录明文客户端源地址（aero-edge config set log_peer_ip false 可恢复脱敏）")
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
	}
	if s.certLoader != nil {
		tlsCfg.GetCertificate = s.ech.selectCertificate(s.certLoader.GetCertificate)
	} else if s.tlsCert != nil {
		tlsCfg.Certificates = []tls.Certificate{*s.tlsCert}
	}

	// ECH (Encrypted Client Hello) 阶段四规范：
	// 订阅驱动模式下，服务端 ECH 无须依赖公网 HTTPS RR (Type 65) 记录。
	// 1) Go 工具链版本满足（Go 1.26.0+ 原生 ECH 支持）；
	// 2) 配置中提供了有效的 EncryptedClientHelloKeys。
	// 缺任何一项，服务按普通 TLS 1.3 启动，日志明确打印 "ECH disabled"。禁止填充虚假 ECH 配置或伪造 GREASE。
	if !isGo126OrLater(runtime.Version()) {
		log.Printf("[EDGE] ECH disabled: toolchain version %s does not meet requirement (Go 1.26.0+ required)", runtime.Version())
	} else if len(s.cfg.EncryptedClientHelloKeys) == 0 {
		log.Printf("[EDGE] ECH disabled: no EncryptedClientHelloKeys provided in configuration")
	} else {
		tlsCfg.EncryptedClientHelloKeys = s.cfg.EncryptedClientHelloKeys
		log.Printf("[EDGE] ECH enabled for domain %s (keys count: %d)", s.cfg.Domain, len(s.cfg.EncryptedClientHelloKeys))
	}

	// 1. TCP/TLS 监听。端口已在 NewServer 中按契约列表选定；此处绑定失败直接报错，
	// 不再做第二套回退（由服务管理器重启后重新选择）。
	ln, err := tls.Listen("tcp", s.cfg.Listen, tlsCfg)
	if err != nil {
		return fmt.Errorf("tcp listen %s: %w", s.cfg.Listen, err)
	}
	httpSrv := newHTTPServer(s, tlsCfg)

	// 2. QUIC Listener
	s.quicServer.SetHandler(s)
	quicLn, err := StartQUIC(s.cfg.Listen, tlsCfg, s.quicServer, s.ctx)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("quic listen %s: %w", s.cfg.Listen, err)
	}
	s.tcpListener = ln
	s.httpServer = httpSrv
	s.quicListener = quicLn
	go func() {
		_ = httpSrv.Serve(ln)
	}()
	s.quicServer.startTokenEnforcer()
	s.quicServer.startRateSampler()

	// 2b. Multi-port Hopping Alternative Listeners（严格去重并跳过主端口；独占绑定，被占用的端口直接跳过）
	host := ""
	primaryPort := 0
	if h, pStr, herr := net.SplitHostPort(s.cfg.Listen); herr == nil {
		host = h
		primaryPort, _ = strconv.Atoi(pStr)
	}
	boundPorts := make(map[int]bool)
	if primaryPort > 0 {
		boundPorts[primaryPort] = true
	}
	altPorts := s.cfg.AltListenPorts
	if len(altPorts) == 0 {
		altPorts = StandardCandidatePorts
	}
	for _, port := range altPorts {
		if port <= 0 || port > 65535 || boundPorts[port] {
			continue
		}
		boundPorts[port] = true
		altAddr := net.JoinHostPort(host, strconv.Itoa(port))
		altLn, aerr := StartQUIC(altAddr, tlsCfg, s.quicServer, s.ctx)
		if aerr == nil {
			s.altQuicListeners = append(s.altQuicListeners, altLn)
			log.Printf("[EDGE] QUIC multi-port hopping listener active on %s", altAddr)
		} else {
			log.Printf("[EDGE] [WARN] Failed to bind alt QUIC port %s: %v", altAddr, aerr)
		}
	}

	if s.geoHandler != nil {
		s.geoHandler.StartCronUpdate(s.ctx)
	}
	if s.metricsCollector != nil {
		s.metricsCollector.Start(s.ctx)
	}

	s.cfgMu.Lock()
	if s.usageMeter != nil {
		s.startUsageLocked(s.usageMeter)
	}
	s.cfgMu.Unlock()
	if s.feed != nil {
		go s.feed.Run(s.ctx) // 协程恒为 1，随 s.ctx 退出
	}

	s.ready.Store(true)
	log.Printf("[EDGE] Server started on %s (TLS + QUIC)", s.cfg.Listen)
	log.Printf("[EDGE] Subscriptions ready: Admin(/sub/{admin}{3random}), User(/sub/{username}{6random}) (client-sub: %s/client-sub.json)", s.subStore.Dir())
	log.Printf("[EDGE] Tokens loaded (node db %s, count: %d)", s.tokenStore.Path(), s.tokenStore.v.Count())
	if trimmedKey := strings.TrimSpace(s.cfg.AdminKey); trimmedKey != "" {
		if len(trimmedKey) >= minAdminKeyLen {
			log.Printf("[EDGE] Web Console shell at %s (用户名密码登录；`aero admin show` 查看用户名)", ConsoleShellPath(trimmedKey))
		} else {
			log.Printf("[EDGE] Web Console disabled: admin key shorter than %d characters", minAdminKeyLen)
		}
	} else {
		log.Printf("[EDGE] Web Console disabled: no admin key")
	}

	return nil
}

// ServeHTTP routes HTTP requests to /console, /admin, /sub, /health, /healthz, /assets/*, or Cover page
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 纯正 HTTP/3 门禁：TCP/443 仅作 Web 伪装站点，坚决禁用任何 TCP 代理或回退
	isQUIC := r.Context().Value(quicConnKey{}) != nil
	if r.Method == http.MethodConnect {
		if !isQUIC {
			s.serveMethodNotAllowed(w)
			return
		}
		s.quicServer.ServeDefault(w, r)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/dns-query" {
		if !isQUIC {
			s.serveMethodNotAllowed(w)
			return
		}
		s.quicServer.ServeDefault(w, r)
		return
	}

	if s.usageAPI.Load().TryServe(w, r) { // 未鉴权时返回 false，最终落到伪装站
		return
	}
	if strings.HasPrefix(r.URL.Path, "/admin/v1/") {
		if s.remoteAdmin == nil { // remote_admin_v1 关闭
			s.serveCover(w, r)
		} else {
			s.remoteAdmin.serve(w, r) // 未鉴权时返回伪装站
		}
		return
	}
	// 管理面：控制台外壳与登录走隐藏路径，控制台 API 改认会话 token；
	// 其余旧管理面（/admin*、/health）仍由 legacyAdminGate 校验 admin_key（未鉴权返伪装站）
	if s.consoleHandler != nil && (s.consoleHandler.serveShell(w, r) || s.consoleHandler.serveLogin(w, r)) {
		return
	}
	if isLegacyAdminPath(r.URL.Path) && !s.legacyAdminGate(r) {
		s.serveCover(w, r)
		return
	}
	// 国内直连名单：只给持有效节点 token 的客户端。未带、带错、过期、被封来源一律看到伪装站，
	// 与随机路径同形——这个路径是本系统独有的（仓库公开），无鉴权就能一次 GET 认出节点。
	if s.geoHandler != nil && isGeoDataPath(r.URL.Path) {
		if !s.geoDataAuthorized(r) {
			s.serveCover(w, r)
			return
		}
		if s.geoHandler.TryServe(w, r) {
			return
		}
	}
	// 游戏名单（C15）：鉴权与直连名单完全相同。
	if s.gameHandler != nil && isGameDataPath(r.URL.Path) {
		if !s.geoDataAuthorized(r) {
			s.serveCover(w, r)
			return
		}
		if s.gameHandler.TryServe(w, r) {
			return
		}
	}
	if s.consoleHandler != nil && s.consoleHandler.TryServe(w, r) {
		return
	}
	if s.adminHandler != nil && s.adminHandler.TryServe(w, r) {
		return
	}
	if s.subHandler != nil && s.subHandler.TryServe(w, r) {
		return
	}
	// 探针只对本机开放（PROJECT_RULES 收紧项）；其他来源看到的是伪装站。
	// /healthz：进程存活；/readyz：Start 完成且未在排空中才可接流量（L0 §8.7）。
	if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
		if !isLoopbackRemote(r.RemoteAddr) {
			s.serveCover(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.URL.Path == "/readyz" && !s.ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	}
	if r.URL.Path == "/health" {
		// 鉴权已由 legacyAdminGate 完成
		writeJSON(w, map[string]any{
			"status":     "ok",
			"version":    Version,
			"protocol":   Protocol,
			"uptime_sec": time.Since(s.startedAt).Seconds(),
		})
		return
	}
	// 自定义页面要求自包含：内置样式表各节点相同，不再单独提供（按未知路径处理）。
	if strings.HasPrefix(r.URL.Path, "/assets/") && !s.cfg.customCover() {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(coverCSS)
		return
	}
	s.serveCover(w, r)
}

// isLegacyAdminPath 判断路径是否属于受 admin_key 保护的机器/旧管理面（不含 /console*）。
func isLegacyAdminPath(p string) bool {
	return strings.HasPrefix(p, "/admin") || p == "/health"
}

// legacyAdminGate 对旧管理面做统一鉴权，委托 adminAuth。
func (s *Server) legacyAdminGate(r *http.Request) bool {
	return s.adminAuth(r, s.cfg.AdminKey)
}

// geoDataAuthorized 判断请求是否带了本节点认可的 token（与数据面同一套校验，不绑定连接、不占设备名额）。
// 带了错误 token 计入认证失败封禁；没带 token（旧客户端、扫描器）不计，免得误封；
// 已知 token 的过期、吊销、超额只是拒绝，不计封禁（与数据面 rejectKnownToken 一致，客户端会刷新订阅）。
func (s *Server) geoDataAuthorized(r *http.Request) bool {
	if s.quicServer == nil {
		return false
	}
	ip := remoteIP(r)
	jail := s.quicServer.AuthJail()
	if jail != nil && jail.IsBanned(ip) {
		return false
	}
	token, ok := bearerToken(r)
	if !ok {
		return false
	}
	if _, err := s.quicServer.checkToken(token); err != nil {
		known := errors.Is(err, ErrTokenExpired) || errors.Is(err, ErrTokenRevoked) || errors.Is(err, ErrQuotaExceeded)
		if !known && jail != nil {
			jail.RecordFailure(ip)
		}
		return false
	}
	return true
}

func remoteIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

func (s *Server) isIPBanned(r *http.Request) bool {
	return s.quicServer != nil && s.quicServer.AuthJail() != nil && s.quicServer.AuthJail().IsBanned(remoteIP(r))
}

// adminAuth 对管理面做统一鉴权：key/token 均做 TrimSpace，短于 minAdminKeyLen 拒绝，
// 被封禁 IP 直接拒绝且不比较密钥，带了 Bearer 却错误才计入 AuthFailureJail。
func (s *Server) adminAuth(r *http.Request, key string) bool {
	key = strings.TrimSpace(key)
	if len(key) < minAdminKeyLen {
		return false
	}
	ip := remoteIP(r)
	var jail *AuthFailureJail
	if s.quicServer != nil {
		jail = s.quicServer.AuthJail()
	}
	if jail != nil && jail.IsBanned(ip) {
		return false
	}
	presented := ""
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		got := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		presented = got
		if subtle.ConstantTimeCompare([]byte(got), []byte(key)) == 1 {
			return true
		}
	}
	if presented != "" && jail != nil {
		jail.RecordBearer(ip, presented)
	}
	return false
}

func (s *Server) serveCover(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.cfg.coverBody())
}

// serveMethodNotAllowed 是 TCP/443 对 CONNECT 与 POST /dns-query 的固定回应（纯 HTTP/3 门禁，TCP 不做代理）：
// 405 + Allow + 伪装页正文，像普通网站对不支持的方法的自定义错误页，而不是空 body。
func (s *Server) serveMethodNotAllowed(w http.ResponseWriter) {
	w.Header().Set("Allow", "GET, HEAD")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusMethodNotAllowed)
	_, _ = w.Write(s.cfg.coverBody())
}

// defaultCoverName 是 cover.html 里的站点名；与 cmd/edge 的 -cover-name 默认值一致。
// 伪装页不得出现产品名、版本或“ECH”等字样：主动探测者可以据此批量认出节点。
const defaultCoverName = "CloudEdge CDN"

// renderCover 返回伪装页；name 去掉首尾空白后非空且不同于默认值时替换页面里的站点名（转义后再替换，避免注入 HTML）。
// TCP 与 HTTP/3 两条路径共用，两边看到的页面必须一致。
func renderCover(name string) []byte {
	name = strings.TrimSpace(name)
	if name == "" || name == defaultCoverName {
		return coverHTML
	}
	return bytes.ReplaceAll(coverHTML, []byte(defaultCoverName), []byte(html.EscapeString(name)))
}

// Close gracefully closes all listeners and servers
func (s *Server) Close() {
	if s.cancel != nil {
		s.cancel()
	}
	if s.geoHandler != nil {
		s.geoHandler.Wait() // 后台 geo 刷新协程随 ctx 取消退出；等它退出，之后不会再往数据目录写文件
	}
	if s.quicServer != nil {
		s.quicServer.Close()
	}
	if s.hostStateDir != "" {
		if err := RestoreHost(s.hostStateDir); err != nil {
			log.Printf("[EDGE] [ERROR] restore host state (run `aero-edge cleanup-host`): %v", err)
		}
		s.hostStateDir = ""
	}
	if s.httpServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.httpServer.Shutdown(ctx)
		cancel()
	}
	// 必须在 HTTP 排空之后：排空期间的请求（setUsageAPI/onLocalUsersChange）仍可能新建计量器，放在前面会让它在落盘之后才出现、
	// 往随后关闭的共享库写，最后一次落盘丢失。同一临界区里把 nodeDB 置空，之后迟到的调用只会得到“节点库已关闭”。
	s.cfgMu.Lock()
	s.stopUsageLocked()      // 会话已全部关闭：等落盘协程退出后做最后一次落盘
	if s.quicServer != nil { // 采样协程已在 quicServer.Close 里退出；最近在线再落一次，库在下面才关
		if err := s.quicServer.rates.flush(); err != nil {
			log.Printf("[EDGE] [WARN] persist last_seen on close: %v", err)
		}
	}
	ndb := s.nodeDB
	s.nodeDB = nil
	s.cfgMu.Unlock()
	if s.tcpListener != nil {
		_ = s.tcpListener.Close()
	}
	if s.quicListener != nil {
		_ = s.quicListener.Close()
	}
	for _, altLn := range s.altQuicListeners {
		if altLn != nil {
			_ = altLn.Close()
		}
	}
	s.altQuicListeners = nil
	if s.dialGuard != nil {
		s.dialGuard.Close()
	}
	if s.metricsCollector != nil {
		s.metricsCollector.Stop()
	}
	if s.cfg.ObfsPassword != "" {
		RegisterFallbackPasswords(s.cfg.ObfsPassword, nil)
	}
	if ndb != nil { // 最后关节点库：此时 HTTP 与 QUIC 都已停，不会再有读写
		if err := ndb.Close(); err != nil {
			log.Printf("[EDGE] [WARN] close node db: %v", err)
		}
	}
	if s.instanceLock != nil {
		if err := s.instanceLock.release(); err != nil {
			log.Printf("[EDGE] [WARN] release instance lock: %v", err)
		}
		s.instanceLock = nil
	}
}

// AltAddrs returns addresses of all active alternative QUIC listeners
func (s *Server) AltAddrs() []string {
	var res []string
	for _, ln := range s.altQuicListeners {
		if ln != nil {
			res = append(res, ln.Addr().String())
		}
	}
	return res
}

// Addr returns the QUIC listener address (or TCP listener address if QUIC is nil)
func (s *Server) Addr() string {
	if s.quicListener != nil {
		return s.quicListener.Addr().String()
	}
	if s.tcpListener != nil {
		return s.tcpListener.Addr().String()
	}
	return s.cfg.Listen
}

// QUICServer returns the underlying QUICServer instance
func (s *Server) QUICServer() *QUICServer {
	return s.quicServer
}

// SetNextHopDialerForTest sets custom NextHop TCP dialer on Server's QUICServer
func (s *Server) SetNextHopDialerForTest(d func(nextHopAddr, target, hopCred string) (net.Conn, error)) {
	if s.quicServer != nil {
		s.quicServer.SetNextHopDialerForTest(d)
	}
}

// SetNextHopUDPDialerForTest sets custom NextHop UDP dialer on Server's QUICServer
func (s *Server) SetNextHopUDPDialerForTest(d func(nextHopAddr, target, hopCred string) (net.Conn, error)) {
	if s.quicServer != nil {
		s.quicServer.SetNextHopUDPDialerForTest(d)
	}
}

// Run starts the edge server and blocks until SIGINT/SIGTERM, supporting SIGHUP reloads
func Run(cfg ServerConfig) error {
	server, err := NewServer(cfg)
	if errors.Is(err, ErrNoCertificate) {
		// 未完成证书：不对外监听、不修改宿主，等待运维执行 `aero setup` 后重启（避免服务反复崩溃重启）。
		log.Printf("[EDGE] waiting for setup: %v", err)
		log.Printf("[EDGE] run `aero setup` on this server, then the service is restarted after `aero check` passes")
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		return nil
	}
	if err != nil {
		return err
	}
	if err := server.Start(); err != nil {
		server.Close()
		return err
	}

	// SIGHUP：从节点库重新载入非用户 token（用户 token 由用户库推导，原样保留）
	hupCh := make(chan os.Signal, 1)
	notifyConfigReload(hupCh)
	go func() {
		for range hupCh {
			n, err := server.tokenStore.Reload()
			if err != nil {
				log.Printf("[RELOAD] token reload failed: %v", err)
			} else {
				log.Printf("[RELOAD] tokens reloaded from node db, active tokens: %d", n)
			}
		}
	}()

	// Graceful shutdown on SIGINT / SIGTERM
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	reason := "restart requested via remote admin API"
	select {
	case sig := <-sigCh:
		reason = "signal " + sig.String()
	case <-server.restartCh:
	}
	drain := time.Duration(cfg.DrainTimeoutSec) * time.Second
	if drain <= 0 {
		drain = 15 * time.Second
	}
	log.Printf("[EDGE] %s, draining (up to %v)...", reason, drain)
	ctx, cancel := context.WithTimeout(context.Background(), drain)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Printf("[EDGE] [WARN] shutdown: %v", err)
	}
	log.Printf("[EDGE] Server stopped.")

	return nil
}

func generateSelfSignedCert(domain string) (*tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"AERO Edge Node"},
			CommonName:   domain,
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	if ip := net.ParseIP(domain); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{domain, "localhost"}
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}

	return &tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
	}, nil
}

// DynamicCertLoader manages dynamic certificate reloading based on file ModTime
type DynamicCertLoader struct {
	mu          sync.RWMutex
	certFile    string
	keyFile     string
	certModTime time.Time
	cachedCert  *tls.Certificate
}

// NewDynamicCertLoader creates a new DynamicCertLoader
func NewDynamicCertLoader(certFile, keyFile string, initialCert *tls.Certificate) *DynamicCertLoader {
	var modTime time.Time
	if certFile != "" {
		if fi, err := os.Stat(certFile); err == nil {
			modTime = fi.ModTime()
		}
	}
	return &DynamicCertLoader{
		certFile:    certFile,
		keyFile:     keyFile,
		certModTime: modTime,
		cachedCert:  initialCert,
	}
}

// CurrentCert returns the active cached certificate
func (d *DynamicCertLoader) CurrentCert() *tls.Certificate {
	if d == nil {
		return nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.cachedCert
}

// Files 返回当前证书与私钥路径。
func (d *DynamicCertLoader) Files() (certFile, keyFile string) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.certFile, d.keyFile
}

// Reload 立即从给定路径加载证书（路径可与当前不同）；失败时保持现有证书。
func (d *DynamicCertLoader) Reload(certFile, keyFile string) error {
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("load %s: %w", certFile, err)
	}
	var mod time.Time
	if fi, err := os.Stat(certFile); err == nil {
		mod = fi.ModTime()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.certFile, d.keyFile, d.cachedCert, d.certModTime = certFile, keyFile, &c, mod
	return nil
}

// GetCertificate dynamically returns the certificate, reloading if the certificate file has updated
func (d *DynamicCertLoader) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if d == nil {
		return nil, fmt.Errorf("nil dynamic cert loader")
	}

	d.mu.RLock()
	certFile := d.certFile
	keyFile := d.keyFile
	modTime := d.certModTime
	cached := d.cachedCert
	d.mu.RUnlock()

	// If no certFile is specified (e.g. in-memory test cert), return cached certificate
	if certFile == "" {
		if cached != nil {
			return cached, nil
		}
		return nil, fmt.Errorf("no certificate loaded")
	}

	fi, err := os.Stat(certFile)
	if err != nil {
		// Fallback to cached cert if stat fails to avoid dropping active connections
		if cached != nil {
			return cached, nil
		}
		return nil, fmt.Errorf("stat cert file %s: %w", certFile, err)
	}

	if !fi.ModTime().After(modTime) {
		if cached != nil {
			return cached, nil
		}
	}

	// File updated or no cached cert: reload under write lock
	d.mu.Lock()
	defer d.mu.Unlock()

	if fi.ModTime().After(d.certModTime) || d.cachedCert == nil {
		newCert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			log.Printf("[EDGE] [WARN] Dynamic certificate reload failed for %s (keeping existing cert): %v", certFile, err)
			if d.cachedCert != nil {
				return d.cachedCert, nil
			}
			return nil, fmt.Errorf("reload x509 keypair: %w", err)
		}
		d.cachedCert = &newCert
		d.certModTime = fi.ModTime()
		log.Printf("[EDGE] TLS certificate hot-reloaded successfully from %s (modTime: %v)", certFile, d.certModTime)
	}
	return d.cachedCert, nil
}

func isGo126OrLater(ver string) bool {
	if !strings.HasPrefix(ver, "go") {
		return true
	}
	ver = strings.TrimPrefix(ver, "go")
	parts := strings.Split(ver, ".")
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	if err1 != nil {
		return false
	}
	if major > 1 {
		return true
	}
	if major < 1 {
		return false
	}
	minorStr := parts[1]
	for i, c := range minorStr {
		if c < '0' || c > '9' {
			minorStr = minorStr[:i]
			break
		}
	}
	minor, err2 := strconv.Atoi(minorStr)
	if err2 != nil {
		return false
	}
	return minor >= 26
}

// persistServerConfig 把 updates 合并写入配置文件 path：读取文件当前内容，只更新 updates 中的键
// （值为 nil 表示删除该键），其余键原样保留，因此运维用 `aero-edge config set` 在运行期间写入的新值
// 不会被进程内存里的旧值覆盖。path 为空时不写任何文件。写盘按 L0 §8.8：同目录临时文件、Sync、
// Close、Rename，失败时保留原文件并返回错误；新文件一律 0600（即使旧文件权限更宽，文件含 admin_key）。
func persistServerConfig(path string, updates map[string]any) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	unlock, err := lockConfigFile(path)
	if err != nil {
		return err
	}
	defer unlock()
	existing, err := readConfigMap(path)
	if err != nil {
		return err
	}
	return mergeAndWriteConfig(path, existing, updates)
}

// mergeAndWriteConfig 把 updates 合并进已读出的 existing（值为 nil 的键表示删除）并原子写回；调用方必须已持有配置文件锁。
func mergeAndWriteConfig(path string, existing, updates map[string]any) error {
	for k, v := range updates {
		if v == nil {
			delete(existing, k)
		} else {
			existing[k] = v
		}
	}
	data, err := json.MarshalIndent(existing, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	return writeFileAtomic(path, data, 0o600)
}

// persistStartupConfig 是启动时的“补全写回”：把生效配置合并写进配置文件，但**不覆盖启动期间被改过的键**。
// base 是进程读入配置文件时的内容；某个键在文件里现在的值与 base 里不同（或有无不同），说明启动过程中有人（运维的
// `aero-edge config set`、中台安装/升级流程）改了它——以磁盘上的新值为准，不写回本进程内存里的旧值。
// 否则会出现：升级重启与中台写配置交错时，启动较慢的进程把刚写好的 admin_key、domain 等“还原”成旧值，之后再重启就加载了旧值，
// 中台保存的管理密钥与节点对不上（真机升级 2.1.0 时遇到：中台管理接口被判“密钥失效”）。
// 比较与写回在同一把文件锁内、只读一次文件：先比较后再读一次的做法在毫秒级交错时仍会被覆盖（真机复现过）。
// base 为 nil 时退化为无条件合并。
func persistStartupConfig(path string, updates map[string]any, base map[string]any) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	if base == nil {
		return persistServerConfig(path, updates)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	unlock, err := lockConfigFile(path)
	if err != nil {
		return err
	}
	defer unlock()
	existing, err := readConfigMap(path)
	if err != nil {
		return err
	}
	kept := make(map[string]any, len(updates))
	for k, v := range updates {
		cur, has := existing[k]
		was, had := base[k]
		if has != had || (has && !reflect.DeepEqual(cur, was)) {
			log.Printf("[EDGE] config key %q was changed on disk while starting; keeping the new value", k)
			continue
		}
		kept[k] = v
	}
	return mergeAndWriteConfig(path, existing, kept)
}

// fullConfigUpdates 返回启动时要持久化的完整生效配置（键名与 ServerConfig 的 json tag 一致）。
// 仅启动路径使用（此时内存配置刚由该文件读入）；运行期的单项修改只传自己改动的键。
func fullConfigUpdates(cfg ServerConfig) map[string]any {
	u := map[string]any{
		// 旧版本写入的键名与读取时的 json tag 不一致，重启后证书路径丢失；统一改为 tag 名。
		"cert": nil,
		"key":  nil,
		// 显式写入：否则运行时关闭无法持久化
		"usage_api":  cfg.UsageAPI,
		"warp_proxy": cfg.WarpProxy,
		"warp_all":   cfg.WarpAll,
	}
	set := func(k, v string) {
		if v != "" {
			u[k] = v
		}
	}
	set("listen", cfg.Listen)
	set("domain", cfg.Domain)
	if cfg.certAutoDiscovered { // 自动发现的证书不写死；同时清除旧版本写入的同类路径
		u["cert_file"], u["key_file"] = nil, nil
	} else {
		set("cert_file", cfg.CertFile)
		set("key_file", cfg.KeyFile)
	}
	set("data_dir", cfg.DataDir)
	set("admin_key", cfg.AdminKey)
	set("token", cfg.Token)
	set("metering_key", cfg.MeteringKey)
	set("node_id", cfg.NodeID)
	return u
}

// replaceFileAtomic 用同目录临时文件替换 target（L0 §8.8）；target 已存在时沿用其权限，否则用 perm。
func replaceFileAtomic(target string, data []byte, perm os.FileMode) error {
	if info, err := os.Stat(target); err == nil {
		perm = info.Mode().Perm()
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat %s: %w", target, err)
	}
	return writeFileAtomic(target, data, perm)
}

// writeFileAtomic 用同目录临时文件替换 target，新文件权限固定为 perm。
func writeFileAtomic(target string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(target), ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmp := f.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod temp: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp: %w", err)
	}
	if err := os.Rename(tmp, target); err != nil {
		return fmt.Errorf("replace %s: %w", target, err)
	}
	committed = true
	if d, err := os.Open(filepath.Dir(target)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// selectListenAddr 返回实际监听地址：requested 可用则保留；否则按 candidates 顺序取第一个
// 可用端口（主机部分不变）。全部不可用时返回 requested 与 false，由后续绑定报错。
func selectListenAddr(requested string, candidates []int, available func(string) bool) (string, bool) {
	if available(requested) {
		return requested, false
	}
	host, portStr, err := net.SplitHostPort(requested)
	if err != nil {
		return requested, false
	}
	for _, cand := range candidates {
		if strconv.Itoa(cand) == portStr {
			continue
		}
		addr := net.JoinHostPort(host, strconv.Itoa(cand))
		if available(addr) {
			return addr, true
		}
	}
	return requested, false
}

// checkPortAvailable 预检目标地址是否未被占用 (TCP与UDP双栈均空闲)
func checkPortAvailable(addr string) bool {
	if addr == "" {
		return false
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = ln.Close()

	uconn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return false
	}
	_ = uconn.Close()
	return true
}

// generateSecureAdminKey 生成 128 位随机管理密钥（32 个十六进制字符）。随机源失败时
// 返回错误，不退化为可预测的值（L0 §7.4）。
func generateSecureAdminKey() (string, error) {
	k, err := randomHexBytes(16)
	if err != nil {
		return "", fmt.Errorf("read crypto random: %w", err)
	}
	return k, nil
}

// ensureUsageIdentity 为 usage_api 生成缺失的计量只读密钥（32 字节随机，hex）与节点标识；
// 随后由 persistServerConfig 持久化，重启后保持不变（否则 sub 的拉取会失效）。
func ensureUsageIdentity(cfg *ServerConfig) error {
	if cfg.MeteringKey == "" {
		k, err := randomHexBytes(32)
		if err != nil {
			return fmt.Errorf("generate metering key: %w", err)
		}
		cfg.MeteringKey = k
	} else if len(cfg.MeteringKey) < 64 {
		return fmt.Errorf("metering_key must be at least 64 hex characters (32 bytes)")
	}
	if cfg.NodeID == "" {
		id, err := randomHexBytes(8)
		if err != nil {
			return fmt.Errorf("generate node id: %w", err)
		}
		cfg.NodeID = "node-" + id
	}
	return nil
}

// nodeStatus 供 C6 /v1/status：就绪状态与在线会话；每用户只给出 uid 与连接数（无地址、无目的地）。
func (s *Server) nodeStatus() nodeStatus {
	total, byUID := s.quicServer.connTracker.Sessions()
	st := nodeStatus{Version: Version, Ready: s.ready.Load(), ActiveSessions: total}
	for uid, n := range byUID {
		st.SessionsByUID = append(st.SessionsByUID, uidSession{UID: uid, Sessions: n})
	}
	sort.Slice(st.SessionsByUID, func(i, j int) bool { return st.SessionsByUID[i].UID < st.SessionsByUID[j].UID })
	if fs := s.quicServer.bandwidthLimiter.FairStats(); fs.TotalRate > 0 {
		const mbps = 1e6 / 8 // bytes/s → Mbit/s
		st.Bandwidth = &bandwidthStatus{
			TotalMbps: fs.TotalRate / mbps, Congested: fs.Congested, AggregateMbps: fs.AggRate / mbps, ActiveUsers: fs.ActiveUsers,
		}
	}
	return st
}

// randomHexBytes 返回 n 字节密码学随机数的十六进制编码。
func randomHexBytes(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// loadExistingAdminKey 从显式配置文件中装载已存在的 admin_key；path 为空时不读取。
func loadExistingAdminKey(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return ""
	}
	if k, ok := m["admin_key"].(string); ok && strings.TrimSpace(k) != "" {
		return strings.TrimSpace(k)
	}
	return ""
}

// Shutdown 优雅停机（L0 §8.6）：先清除 readiness（/readyz 503，/healthz 仍 200），
// 再向已鉴权的在线连接发送 CONNECTION_CLOSE，使客户端立即重连而不是等待空闲超时，
// 最后释放全部资源。ctx 为排空上限；超时则直接 Close 并返回 ctx 的错误。
func (s *Server) Shutdown(ctx context.Context) error {
	s.ready.Store(false)
	done := make(chan int, 1)
	go func() {
		n := 0
		if s.quicServer != nil {
			n = s.quicServer.connTracker.CloseAllForShutdown()
		}
		done <- n
	}()
	var err error
	select {
	case n := <-done:
		log.Printf("[EDGE] drain: notified %d client connection(s)", n)
	case <-ctx.Done():
		err = ctx.Err()
		log.Printf("[EDGE] [WARN] drain timed out: %v", err)
	}
	s.Close()
	return err
}

// newHTTPServer 构造 TCP/443 的 HTTP 服务（伪装页、订阅、控制台、geodata）。
// 超时：ReadHeaderTimeout 同时限制 TLS 握手；ReadTimeout 限制整个请求（含请求体）的读取，这里的请求都很小；
// IdleTimeout 限制 keep-alive 空闲连接——不设的话，完成一次请求后挂着不动的连接会永久占用 fd 与 goroutine。
// 不设 WriteTimeout：geodata 等响应可能较大，慢速下载不应被截断。
func newHTTPServer(h http.Handler, tlsCfg *tls.Config) *http.Server {
	return &http.Server{
		Handler:           h,
		TLSConfig:         tlsCfg,
		ErrorLog:          newScrubLogger(peerLog, nil), // net/http 的 "TLS handshake error from <ip>:<port>" 等会带源地址
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}
