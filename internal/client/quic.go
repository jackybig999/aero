// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/cryptobyte"
)

var (
	pinsMu  sync.RWMutex
	pinsSet = make(map[string]struct{})

	globalSessionCache = tls.NewLRUClientSessionCache(128)

	factoryMu               sync.RWMutex
	globalPacketConnFactory PacketConnFactory
)

// PacketConnFactory 物理底层 UDP Socket 工厂函数
type PacketConnFactory func(ctx context.Context, network string) (net.PacketConn, error)

// SetPacketConnFactory 注册底层物理接口绑定的 UDP Socket 工厂
func SetPacketConnFactory(f PacketConnFactory) {
	factoryMu.Lock()
	defer factoryMu.Unlock()
	globalPacketConnFactory = f
}

// AddPins 添加 SPKI 钉扎
func AddPins(pins ...string) {
	pinsMu.Lock()
	defer pinsMu.Unlock()
	for _, p := range pins {
		p = strings.TrimSpace(p)
		if p != "" {
			pinsSet[p] = struct{}{}
		}
	}
}

// ClearPins 清空 SPKI 钉扎
func ClearPins() {
	pinsMu.Lock()
	defer pinsMu.Unlock()
	pinsSet = make(map[string]struct{})
}

// GetPinsCount 获取当前激活的 SPKI 钉扎数量（用于状态诊断与单元测试）
func GetPinsCount() int {
	pinsMu.RLock()
	defer pinsMu.RUnlock()
	return len(pinsSet)
}

// GetPins 获取当前注册的全部 SPKI 钉扎快照
func GetPins() []string {
	pinsMu.RLock()
	defer pinsMu.RUnlock()
	pins := make([]string, 0, len(pinsSet))
	for p := range pinsSet {
		pins = append(pins, p)
	}
	return pins
}

// CertSPKI 计算证书 RawSubjectPublicKeyInfo 的 SHA-256 Base64
func CertSPKI(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// MakeVerifyPeerCertificate 构造严格证书校验器：
// 1. 系统根证书先校验（若上层未构建 verifiedChains 则强制执行系统根证书链校验）；
// 2. 支持对物理节点主机名或 SNI 双向合规校验（防伪装 SNI 导致合法证书被误阻断）；
// 3. 系统根证书校验通过后，若配置了 SPKI 钉扎，进一步核对 SPKI 钉扎；
// 4. 全部条件满足才放行，绝不跳过 CA 校验。
func MakeVerifyPeerCertificate(serverName string, nodeHost ...string) func([][]byte, [][]*x509.Certificate) error {
	altHost := ""
	if len(nodeHost) > 0 {
		altHost = nodeHost[0]
	}
	return func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("tls: no certificates presented by peer")
		}

		certs := make([]*x509.Certificate, 0, len(rawCerts))
		for _, raw := range rawCerts {
			cert, err := x509.ParseCertificate(raw)
			if err != nil {
				return fmt.Errorf("tls: failed to parse certificate: %w", err)
			}
			certs = append(certs, cert)
		}

		leaf := certs[0]

		// 1. 系统根证书先校验
		if len(verifiedChains) == 0 {
			intermediates := x509.NewCertPool()
			for i := 1; i < len(certs); i++ {
				intermediates.AddCert(certs[i])
			}

			// 首先尝试以 serverName 校验系统 CA
			opts := x509.VerifyOptions{
				DNSName:       serverName,
				Intermediates: intermediates,
			}
			var err error
			verifiedChains, err = leaf.Verify(opts)

			// 若存在节点真实域名且 serverName 匹配失败，尝试以 altHost 校验系统 CA
			if err != nil && altHost != "" && altHost != serverName {
				opts2 := x509.VerifyOptions{
					DNSName:       altHost,
					Intermediates: intermediates,
				}
				var err2 error
				verifiedChains, err2 = leaf.Verify(opts2)
				if err2 == nil {
					err = nil
				}
			}

			if err != nil {
				return fmt.Errorf("tls: system CA verification failed: %w", err)
			}
		}

		// 2. 核对 SPKI 钉扎
		pinsMu.RLock()
		hasPins := len(pinsSet) > 0
		if hasPins {
			leafSPKI := CertSPKI(leaf)
			_, ok := pinsSet[leafSPKI]
			pinsMu.RUnlock()
			if !ok {
				targetName := serverName
				if altHost != "" {
					targetName = fmt.Sprintf("%s/%s", serverName, altHost)
				}
				return fmt.Errorf("tls: SPKI pin mismatch for %s", targetName)
			}
			return nil
		}
		pinsMu.RUnlock()

		return nil
	}
}

// TransportConfig QUIC 传输配置
type TransportConfig struct {
	Address           string
	TLSServerName     string
	TLSConfig         *tls.Config
	Enable0RTT        bool
	MaxStreams        int64
	IdleTimeout       time.Duration
	ConnectTimeout    time.Duration
	RemoteUDPAddr     *net.UDPAddr      // 已解析物理目标地址，避免二次裸查
	PacketConnFactory PacketConnFactory // 可选针对单次传输定制的底层工厂
	ECHConfigList     []byte            // 仅在订阅或配置显式携带 ECH 配置列表时生效
	ObfsPassword      string
	PaddingJitter     bool
	AltPorts          []int // 多端口跳频备选端口 (Multi-port Hopping)
}

var (
	quicDialHookMu sync.RWMutex
	quicDialHook   func(ctx context.Context, pconn net.PacketConn, remoteAddr net.Addr, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error)
)

var (
	quicRaceDialHookMu sync.RWMutex
	quicRaceDialHook   func(ctx context.Context, port int) (*quic.Conn, error)
)

// setQUICRaceDialHookForTest 注入多端口竞速（alt_ports）中单个端口的拨号逻辑，仅供测试。
func setQUICRaceDialHookForTest(fn func(ctx context.Context, port int) (*quic.Conn, error)) {
	quicRaceDialHookMu.Lock()
	defer quicRaceDialHookMu.Unlock()
	quicRaceDialHook = fn
}

func loadQUICRaceDialHook() func(ctx context.Context, port int) (*quic.Conn, error) {
	quicRaceDialHookMu.RLock()
	defer quicRaceDialHookMu.RUnlock()
	return quicRaceDialHook
}

// SetQUICDialHook 允许单元测试注入自定义 QUIC 拨号逻辑 (如模拟 UDP 阻断)
func SetQUICDialHook(fn func(ctx context.Context, pconn net.PacketConn, remoteAddr net.Addr, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error)) {
	quicDialHookMu.Lock()
	defer quicDialHookMu.Unlock()
	quicDialHook = fn
}

// DefaultTransportConfig 构造默认传输配置，锁定物理域名 SNI
func DefaultTransportConfig(addr, sni string) *TransportConfig {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil && h != "" {
		host = h
	}
	// 方案 A：物理域名 SNI 锁死为节点真实 host，杜绝伪装 SNI 破坏 TLS 链
	if net.ParseIP(host) == nil && host != "" {
		sni = host
	}

	return &TransportConfig{
		Address:        addr,
		TLSServerName:  sni,
		Enable0RTT:     false,
		MaxStreams:     100,
		IdleTimeout:    90 * time.Second,
		ConnectTimeout: 10 * time.Second,
	}
}

// defaultTLSConfig 构造默认 TLS 配置（生产强制严格验证证书）
func defaultTLSConfig(serverName string, nodeHost ...string) *tls.Config {
	cfg := &tls.Config{
		ServerName:            serverName,
		MinVersion:            tls.VersionTLS13,
		NextProtos:            []string{"h3"},
		ClientSessionCache:    globalSessionCache,
		InsecureSkipVerify:    false, // 显式设为 false，禁止跳过系统根证书校验
		VerifyPeerCertificate: MakeVerifyPeerCertificate(serverName, nodeHost...),
	}
	return cfg
}

// configureSPKIPinning 动态为 TLSConfig 注入 SPKI 钉扎校验 (NEW-07)
func configureSPKIPinning(tlsConf *tls.Config, pins []string) {
	if tlsConf == nil || len(pins) == 0 {
		return
	}
	origVerify := tlsConf.VerifyPeerCertificate
	tlsConf.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if origVerify != nil {
			if err := origVerify(rawCerts, verifiedChains); err != nil {
				return err
			}
		} else if len(rawCerts) == 0 {
			return errors.New("tls: no certificates presented by peer")
		}
		if len(rawCerts) == 0 {
			return errors.New("tls: no certificates presented by peer")
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("tls: failed to parse certificate: %w", err)
		}
		actualPin := CertSPKI(cert)
		for _, p := range pins {
			if actualPin == strings.TrimSpace(p) {
				return nil
			}
		}
		return fmt.Errorf("SPKI_PIN_MISMATCH: server pin %q not in trusted pins", actualPin)
	}
}

// Client QUIC 连接客户端
type Client struct {
	conn       *quic.Conn
	config     *TransportConfig
	actualPort int
	lastActive atomic.Int64

	// transport 与 pconn 由 Dial 创建并归 Client 所有；quic-go 不会关闭调用方传入的
	// Conn，Close 必须自行释放，否则每次重连泄漏一个 UDP socket 与其后台协程。
	transport *quic.Transport
	pconn     net.PacketConn
	closeOnce sync.Once
	closeErr  error
}

// ActualPort 返回当前连接实际建立的物理端口
func (c *Client) ActualPort() int {
	if c == nil {
		return 0
	}
	return c.actualPort
}

// 保活间隔范围：每条连接在 [min, max] 内随机取一个值，避免所有客户端按同一固定周期发心跳（时间序列上的规律特征）。
// 上限要小于 10 秒：节点重启后，空闲客户端靠下一个心跳换回 stateless reset 才知道旧连接已失效。
const (
	keepAlivePeriodMin = 5 * time.Second
	keepAlivePeriodMax = 9 * time.Second
)

// keepAlivePeriod 返回本次拨号使用的保活间隔，范围 [keepAlivePeriodMin, keepAlivePeriodMax)。
func keepAlivePeriod() time.Duration {
	return keepAlivePeriodMin + rand.N(keepAlivePeriodMax-keepAlivePeriodMin)
}

// ECH 被拒后的重试（RFC 9849 §6.1.6）：订阅里的 ECH 配置过期（服务端换了密钥或外层名）时，握手会以外层名完成，
// 客户端验证外层名证书后得到 *tls.ECHRejectionError，其中带服务端当前的 retry 配置。
//
// 规则：
//   - 只用 retry 配置重试一次；仍失败按失败返回。
//   - 服务端没给 retry 配置（不支持 ECH）也按失败返回，**绝不回退明文 SNI**——那会把节点名发给网络上所有人。
//   - 成功后记住“订阅里的旧配置 → retry 配置”，同一节点之后的拨号直接用新配置；订阅刷新出不同的配置时丢弃记住的值。
//   - 只记在内存里，重启后第一次拨号会再被拒一次、再重试一次（多一个往返，不需要持久化订阅）。
type echOverride struct{ base, retry []byte }

type echOverrideTable struct {
	mu sync.Mutex
	m  map[string]echOverride
}

const echOverrideMax = 64 // 节点数量有限，仍设上限避免无界增长

var echOverrides = &echOverrideTable{}

func (t *echOverrideTable) lookup(host string, base []byte) ([]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	o, ok := t.m[host]
	if !ok {
		return nil, false
	}
	if !bytes.Equal(o.base, base) { // 订阅已经换了配置：记住的映射失效
		delete(t.m, host)
		return nil, false
	}
	return o.retry, true
}

func (t *echOverrideTable) remember(host string, base, retry []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = make(map[string]echOverride)
	}
	if _, ok := t.m[host]; !ok && len(t.m) >= echOverrideMax {
		for k := range t.m { // 随便丢一条：只是缓存，丢了最多多重试一次
			delete(t.m, k)
			break
		}
	}
	t.m[host] = echOverride{base: append([]byte(nil), base...), retry: append([]byte(nil), retry...)}
}

func (t *echOverrideTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}

func (t *echOverrideTable) reset() {
	t.mu.Lock()
	t.m = nil
	t.mu.Unlock()
}

// echConfigPublicName 解析一份 ECHConfig（含 version 与 length 头），返回其 public_name；格式不对或版本不认识返回 false。
func echConfigPublicName(cfg []byte) (string, bool) {
	s := cryptobyte.String(cfg)
	var version uint16
	var contents cryptobyte.String
	if !s.ReadUint16(&version) || !s.ReadUint16LengthPrefixed(&contents) || !s.Empty() || version != 0xfe0d {
		return "", false
	}
	var id, maxLen uint8
	var kem uint16
	var pub, suites, name cryptobyte.String
	if !contents.ReadUint8(&id) || !contents.ReadUint16(&kem) || !contents.ReadUint16LengthPrefixed(&pub) ||
		!contents.ReadUint16LengthPrefixed(&suites) || !contents.ReadUint8(&maxLen) || !contents.ReadUint8LengthPrefixed(&name) {
		return "", false
	}
	return strings.ToLower(string(name)), true
}

// splitECHConfigList 把 ECHConfigList 拆成一份份 ECHConfig（各自含 version 与 length 头）。
func splitECHConfigList(list []byte) ([][]byte, bool) {
	s := cryptobyte.String(list)
	var body cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&body) || !s.Empty() {
		return nil, false
	}
	var out [][]byte
	for !body.Empty() {
		var version uint16
		var contents cryptobyte.String
		start := body
		if !body.ReadUint16(&version) || !body.ReadUint16LengthPrefixed(&contents) {
			return nil, false
		}
		out = append(out, append([]byte(nil), start[:4+len(contents)]...))
	}
	return out, true
}

// acceptableRetryECH 从服务端给的 retry 配置里挑出可信的部分：只保留 public_name 与当前配置里某一份相同的 ECHConfig，
// 重新组成 ECHConfigList；没有可用的返回 nil。
//
// 为什么要限制 public_name：被拒的握手只验证了“外层名证书有效”，持有任意有效外层名证书又在路径上的人，
// 可以下发自己的 retry 配置，借此读到之后的内层名（节点名）。换外层名时服务端保留旧密钥继续解密（S4a），
// 所以真正需要走 retry 的场景里外层名并没有变；外层名变了的 retry 本来就走不通（服务端只能出示新外层名的证书，
// 客户端按旧外层名校验会失败），限制它不损失任何功能。
func acceptableRetryECH(current, retry []byte) []byte {
	curCfgs, ok := splitECHConfigList(current)
	if !ok {
		return nil
	}
	allowed := map[string]bool{}
	for _, c := range curCfgs {
		if n, ok := echConfigPublicName(c); ok {
			allowed[n] = true
		}
	}
	retryCfgs, ok := splitECHConfigList(retry)
	if !ok {
		return nil
	}
	b := cryptobyte.NewBuilder(nil)
	kept := 0
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, c := range retryCfgs {
			if n, ok := echConfigPublicName(c); ok && allowed[n] {
				b.AddBytes(c)
				kept++
			}
		}
	})
	if kept == 0 {
		return nil
	}
	return b.BytesOrPanic()
}

// shouldRetryECH 报告拿到的 retry 配置值不值得重试：必须非空，且与刚用过的配置不同（相同说明服务端异常，重试只会死循环）。
func shouldRetryECH(current, retry []byte) bool {
	return len(retry) > 0 && !bytes.Equal(current, retry)
}

func echOverrideKey(address string) string {
	h := address
	if host, _, err := net.SplitHostPort(address); err == nil {
		h = host
	}
	return strings.ToLower(h)
}

// Dial 建立 QUIC 连接。带 ECH 配置的节点在配置过期被拒时，用服务端给的 retry 配置重试一次（见 echOverride 的说明）。
// 不论成败，返回时 cfg.ECHConfigList 都还原为调用时的值（订阅里的配置）：Client 持有 cfg 并在重连时复用，
// 重连再走一遍 Dial，由 echOverrides 决定用哪份配置。
func Dial(ctx context.Context, cfg *TransportConfig) (*Client, error) {
	if err := checkDeviceKick(); err != nil {
		return nil, err
	}
	if len(cfg.ECHConfigList) == 0 {
		return dialOnce(ctx, cfg)
	}
	key := echOverrideKey(cfg.Address)
	base := append([]byte(nil), cfg.ECHConfigList...) // 订阅里的原配置
	defer func() { cfg.ECHConfigList = base }()
	if retry, ok := echOverrides.lookup(key, base); ok {
		cfg.ECHConfigList = retry
	}
	cl, err := dialOnce(ctx, cfg)
	if err == nil {
		logECHInUse(cl)
		return cl, nil
	}
	var rej *tls.ECHRejectionError
	if !errors.As(err, &rej) {
		return nil, err
	}
	retry := acceptableRetryECH(base, rej.RetryConfigList)
	if retry == nil || !shouldRetryECH(cfg.ECHConfigList, retry) {
		return nil, err
	}
	cfg.ECHConfigList = retry
	cl, err2 := dialOnce(ctx, cfg)
	if err2 != nil {
		return nil, fmt.Errorf("retry with the ECH config provided by the server failed: %w", err2)
	}
	echOverrides.remember(key, base, retry)
	logECHInUse(cl)
	return cl, nil
}

// logECHInUse 记一行日志说明这条连接是否经 ECH 建立（运维核对 ECH 是否生效用；不含密钥与配置内容）。
func logECHInUse(cl *Client) {
	if cl == nil || cl.conn == nil {
		return
	}
	log.Printf("[QUIC] ECH in use: accepted=%v", cl.conn.ConnectionState().TLS.ECHAccepted)
}

// dialOnce 做一次拨号（含多端口竞速）。
func dialOnce(ctx context.Context, cfg *TransportConfig) (*Client, error) {
	if cfg.TLSConfig == nil {
		nodeHost := ""
		if h, _, err := net.SplitHostPort(cfg.Address); err == nil {
			nodeHost = h
		} else {
			nodeHost = cfg.Address
		}
		cfg.TLSConfig = defaultTLSConfig(cfg.TLSServerName, nodeHost)
	}

	// 客户端仅在订阅或配置显式携带 ECH 配置列表时，才设置 EncryptedClientHelloConfigList
	if len(cfg.ECHConfigList) > 0 {
		cfg.TLSConfig.EncryptedClientHelloConfigList = cfg.ECHConfigList
	}

	quicConfig := &quic.Config{
		MaxIncomingStreams:             cfg.MaxStreams,
		MaxIncomingUniStreams:          cfg.MaxStreams,
		HandshakeIdleTimeout:           cfg.ConnectTimeout,
		MaxIdleTimeout:                 cfg.IdleTimeout,
		Allow0RTT:                      cfg.Enable0RTT,
		EnableDatagrams:                true,
		DisablePathMTUDiscovery:        false,
		KeepAlivePeriod:                keepAlivePeriod(),
		InitialStreamReceiveWindow:     16 * 1024 * 1024,
		MaxStreamReceiveWindow:         32 * 1024 * 1024,
		InitialConnectionReceiveWindow: 32 * 1024 * 1024,
		MaxConnectionReceiveWindow:     64 * 1024 * 1024,
		InitialPacketSize:              0,
		CongestionControl:              congestionControl(), // ADR-0019：默认对随机丢包不敏感的发送方
	}

	factory := cfg.PacketConnFactory
	if factory == nil {
		factoryMu.RLock()
		factory = globalPacketConnFactory
		factoryMu.RUnlock()
	}

	if factory == nil {
		return nil, fmt.Errorf("physical packet conn factory not registered")
	}
	if cfg.RemoteUDPAddr == nil {
		return nil, fmt.Errorf("RemoteUDPAddr is required for quic dial %s", cfg.Address)
	}
	network := "udp4"
	isIPv6Outer := false
	if cfg.RemoteUDPAddr.IP.To4() == nil {
		network = "udp6"
		isIPv6Outer = true
	}
	pconn, perr := factory(ctx, network)
	if perr != nil {
		return nil, fmt.Errorf("factory physical packet conn: %w", perr)
	}
	udpAddr := cfg.RemoteUDPAddr

	if cfg.ObfsPassword != "" {
		salConn := NewSalamanderPacketConn(pconn, cfg.ObfsPassword, cfg.PaddingJitter)
		salConn.SetOuterIPv6(isIPv6Outer)
		salConn.SetActivePMTU(1360)
		pconn = salConn
	}

	actualPort := 0
	if udpAddr != nil {
		actualPort = udpAddr.Port
	}

	quicDialHookMu.RLock()
	hook := quicDialHook
	quicDialHookMu.RUnlock()
	if hook != nil {
		conn, err := hook(ctx, pconn, udpAddr, cfg.TLSConfig, quicConfig)
		if err != nil && len(cfg.AltPorts) > 0 && udpAddr != nil {
			for _, altPort := range cfg.AltPorts {
				if altPort <= 0 || altPort == udpAddr.Port {
					continue
				}
				altAddr := &net.UDPAddr{IP: udpAddr.IP, Port: altPort, Zone: udpAddr.Zone}
				altConn, aerr := hook(ctx, pconn, altAddr, cfg.TLSConfig, quicConfig)
				if aerr == nil {
					conn = altConn
					err = nil
					actualPort = altPort
					log.Printf("[QUIC] Multi-port hopping (hook): primary port %d failed, connected via alt port %d", udpAddr.Port, altPort)
					cfg.RemoteUDPAddr.Port = altPort
					host, _, splitErr := net.SplitHostPort(cfg.Address)
					if splitErr == nil {
						cfg.Address = net.JoinHostPort(host, strconv.Itoa(altPort))
					}
					break
				}
			}
		}
		if err != nil {
			_ = pconn.Close()
			return nil, fmt.Errorf("quic dial %s: %w", cfg.Address, err)
		}
		client := &Client{
			conn:       conn,
			config:     cfg,
			actualPort: actualPort,
			pconn:      pconn,
		}
		client.lastActive.Store(time.Now().UnixMilli())
		startQUICStats(conn, "client", actualPort)
		return client, nil
	}

	candidatePorts := []int{udpAddr.Port}
	for _, altPort := range cfg.AltPorts {
		if altPort > 0 && altPort != udpAddr.Port {
			candidatePorts = append(candidatePorts, altPort)
		}
	}

	tr := &quic.Transport{Conn: pconn}
	var conn *quic.Conn
	var err error

	if len(candidatePorts) == 1 {
		if cfg.Enable0RTT {
			conn, err = tr.DialEarly(ctx, udpAddr, cfg.TLSConfig, quicConfig)
		} else {
			conn, err = tr.Dial(ctx, udpAddr, cfg.TLSConfig, quicConfig)
		}
	} else {
		// RFC 8305 Happy Eyeballs 并发阶梯竞速 (Ladder Delay: 200ms)
		raceCtx, raceCancel := context.WithCancel(ctx)
		defer raceCancel()

		type dialRes struct {
			conn *quic.Conn
			port int
			err  error
		}
		resCh := make(chan dialRes, len(candidatePorts))
		// launched/finished 只在本循环中读写：全部已发起且全部已返回结果时即判定失败，
		// 不依赖发送方 defer 的执行时机。
		launched, finished := 0, 0

		launchDial := func(port int) {
			launched++
			go func() {
				targetAddr := &net.UDPAddr{IP: udpAddr.IP, Port: port, Zone: udpAddr.Zone}
				var c *quic.Conn
				var dErr error
				if raceHook := loadQUICRaceDialHook(); raceHook != nil {
					c, dErr = raceHook(raceCtx, port)
				} else if cfg.Enable0RTT {
					c, dErr = tr.DialEarly(raceCtx, targetAddr, cfg.TLSConfig, quicConfig)
				} else {
					c, dErr = tr.Dial(raceCtx, targetAddr, cfg.TLSConfig, quicConfig)
				}
				// resCh 容量不小于候选端口数，发送永不阻塞；无论结果如何一律发送，
				// 由赢家产生后的排空协程接收并关闭非赢家连接，避免 KeepAlive 让其泄漏。
				if dErr == nil {
					resCh <- dialRes{conn: c, port: port}
				} else {
					resCh <- dialRes{err: dErr, port: port}
				}
			}()
		}

		// drainLosers 在竞速结束后接收尚未收取的结果，关闭所有成功但落选的连接。
		// pending 是调用时已发起但结果尚未被主循环接收的拨号数；之后不会再发起新拨号。
		drainLosers := func(pending int) {
			if pending <= 0 {
				return
			}
			go func() {
				for i := 0; i < pending; i++ {
					if r := <-resCh; r.conn != nil {
						_ = r.conn.CloseWithError(0, "race lost")
					}
				}
			}()
		}

		// 启动主端口 (443) 尝试
		launchDial(candidatePorts[0])
		attemptIdx := 1
		ladderTicker := time.NewTicker(200 * time.Millisecond)
		defer ladderTicker.Stop()

		var firstErr error

		for {
			select {
			case <-ctx.Done():
				raceCancel()
				drainLosers(launched - finished)
				_ = tr.Close()
				_ = pconn.Close()
				return nil, ctx.Err()

			case <-ladderTicker.C:
				if attemptIdx < len(candidatePorts) {
					launchDial(candidatePorts[attemptIdx])
					attemptIdx++
				} else {
					ladderTicker.Stop()
				}

			case res := <-resCh:
				finished++
				if res.conn != nil {
					raceCancel()
					drainLosers(launched - finished)
					conn = res.conn
					actualPort = res.port
					if res.port != udpAddr.Port {
						log.Printf("[QUIC] Multi-port hopping (RFC 8305): primary port %d failed/slow, connected via alt port %d", udpAddr.Port, res.port)
						cfg.RemoteUDPAddr.Port = res.port
						host, _, splitErr := net.SplitHostPort(cfg.Address)
						if splitErr == nil {
							cfg.Address = net.JoinHostPort(host, strconv.Itoa(res.port))
						}
					}
					err = nil
					goto dialDone
				} else {
					if firstErr == nil {
						firstErr = res.err
					}
					// 若当前尝试已失败，且后续端口尚未启动，立即启动下一个备用端口（不等满 200ms）
					if attemptIdx < len(candidatePorts) {
						launchDial(candidatePorts[attemptIdx])
						attemptIdx++
					} else if finished == launched {
						err = fmt.Errorf("all %d candidate ports failed, primary error: %w", len(candidatePorts), firstErr)
						goto dialDone
					}
				}
			}
		}
	}

dialDone:
	if err != nil {
		_ = tr.Close()
		_ = pconn.Close()
		return nil, fmt.Errorf("quic dial %s: %w", cfg.Address, err)
	}

	client := &Client{
		conn:       conn,
		config:     cfg,
		actualPort: actualPort,
		transport:  tr,
		pconn:      pconn,
	}
	client.lastActive.Store(time.Now().UnixMilli())
	startQUICStats(conn, "client", actualPort)
	watchDeviceKick(conn)
	checkNodePort(cfg.Address, conn.RemoteAddr(), actualPort)
	return client, nil
}

// Conn returns the underlying quic.Conn.
func (c *Client) Conn() *quic.Conn {
	if c == nil {
		return nil
	}
	return c.conn
}

// Stream 统一流接口
type Stream interface {
	io.ReadWriteCloser
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

// OpenStream 打开双向流
func (c *Client) OpenStream(ctx context.Context) (Stream, error) {
	if c == nil || c.conn == nil {
		return nil, errors.New("client connection closed")
	}
	c.lastActive.Store(time.Now().UnixMilli())
	stream, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("open stream: %w", err)
	}
	return &quicStreamWrapper{stream: stream}, nil
}

// Close 关闭 QUIC 连接，并释放 Dial 创建的 Transport 与 UDP socket（可重复调用）。
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		if c.conn != nil {
			c.closeErr = c.conn.CloseWithError(0, "client closed")
		}
		if c.transport != nil {
			if err := c.transport.Close(); err != nil && c.closeErr == nil {
				c.closeErr = err
			}
		}
		if c.pconn != nil {
			if err := c.pconn.Close(); err != nil && c.closeErr == nil && !errors.Is(err, net.ErrClosed) {
				c.closeErr = err
			}
		}
	})
	return c.closeErr
}

// LocalAddr 本地地址
func (c *Client) LocalAddr() net.Addr {
	if c.conn != nil {
		return c.conn.LocalAddr()
	}
	return nil
}

// RemoteAddr 远程地址
func (c *Client) RemoteAddr() net.Addr {
	if c.conn != nil {
		return c.conn.RemoteAddr()
	}
	return nil
}

type quicStreamWrapper struct {
	stream *quic.Stream
}

func (s *quicStreamWrapper) Read(p []byte) (int, error)  { return s.stream.Read(p) }
func (s *quicStreamWrapper) Write(p []byte) (int, error) { return s.stream.Write(p) }
func (s *quicStreamWrapper) Close() error                { return s.stream.Close() }

func (s *quicStreamWrapper) SetDeadline(t time.Time) error {
	return s.stream.SetDeadline(t)
}
func (s *quicStreamWrapper) SetReadDeadline(t time.Time) error {
	return s.stream.SetReadDeadline(t)
}
func (s *quicStreamWrapper) SetWriteDeadline(t time.Time) error {
	return s.stream.SetWriteDeadline(t)
}

// ISessionPool 会话池抽象接口
type ISessionPool interface {
	Get(ctx context.Context, cfg *TransportConfig) (*Client, error)
	Remove(addr string)
	Reset()
}

// SessionPool 维护多路复用连接池
type SessionPool struct {
	mu      sync.Mutex
	clients map[string]*Client
}

// GlobalSessionPool 全局会话池
var GlobalSessionPool = NewSessionPool()

// NewSessionPool 创建会话池
func NewSessionPool() *SessionPool {
	return &SessionPool{clients: make(map[string]*Client)}
}

// Get 获取可用客户端或创建新连接
func (p *SessionPool) Get(ctx context.Context, cfg *TransportConfig) (*Client, error) {
	p.mu.Lock()
	c, ok := p.clients[cfg.Address]
	if ok && c != nil && c.conn != nil && c.conn.Context().Err() == nil {
		p.mu.Unlock()
		return c, nil
	}
	if ok && c != nil {
		_ = c.Close()
		delete(p.clients, cfg.Address)
	}
	p.mu.Unlock()

	origAddr := cfg.Address
	newClient, err := Dial(ctx, cfg)
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if origAddr != cfg.Address {
		delete(p.clients, origAddr)
	}
	if existing, ok := p.clients[cfg.Address]; ok && existing != nil && existing.conn != nil && existing.conn.Context().Err() == nil {
		_ = newClient.Close()
		return existing, nil
	}
	if old, ok := p.clients[cfg.Address]; ok && old != nil {
		_ = old.Close()
	}
	p.clients[cfg.Address] = newClient
	return newClient, nil
}

// Remove 仅在底层物理连接彻底损坏断开时移除
func (p *SessionPool) Remove(addr string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c, ok := p.clients[addr]; ok {
		if c != nil {
			_ = c.Close()
		}
		delete(p.clients, addr)
	}
}

// Reset 清空会话池全部连接（切节点或断开时使用）
func (p *SessionPool) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for addr, c := range p.clients {
		if c != nil {
			_ = c.Close()
		}
		delete(p.clients, addr)
	}
}

// DrainGraceful 平滑排空全部客户端连接（旧客户端在超时后真正关闭，锁不覆盖超时时间）
func (p *SessionPool) DrainGraceful(drainTimeout time.Duration) {
	p.mu.Lock()
	oldClients := make([]*Client, 0, len(p.clients))
	for addr, c := range p.clients {
		if c != nil {
			oldClients = append(oldClients, c)
		}
		delete(p.clients, addr)
	}
	p.mu.Unlock()

	if len(oldClients) > 0 {
		time.AfterFunc(drainTimeout, func() {
			for _, c := range oldClients {
				_ = c.Close()
			}
		})
	}
}
