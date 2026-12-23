// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// 国内直连规则（域名 + 网段）由服务端节点提供，客户端下载后在本地匹配，不依赖第三方源：
//   - 来源：订阅里的节点（edge）的 GET /api/v1/geodata/direct，带 ETag，304 表示已是最新；
//   - 本地：落盘到数据目录 geodata_direct.txt；启动时先加载上次的副本，再后台刷新；
//   - 生效：先校验与构建索引，成功后先落盘再替换，失败不动现有规则。
const (
	geoDataFileName = "geodata_direct.txt"
	geoDataETagName = "geodata_direct.etag"
	geoDataAPIPath  = "/api/v1/geodata/direct"

	// 规则文件约 1.5 MB（gzip 后约 0.5 MB），慢链路上 30 秒读不完，放宽到 2 分钟
	geoPerTryLimit = 2 * time.Minute
	geoMaxSources  = 5 // 一次同步最多尝试的节点数

	// 节点主端口之外的候选端口用短时限（估算，未实测）：被丢包或阻断时不能一个端口耗掉十几秒
	geoAltDialTimeout  = 2500 * time.Millisecond
	geoAltReplyTimeout = 5 * time.Second // TLS 握手、响应头各自的时限
)

// 同步节奏。声明为变量只是为了让测试缩短等待；生产不修改。
var (
	geoSyncInterval = 24 * time.Hour // 成功后的刷新间隔
	geoFirstDelay   = 3 * time.Second
	geoRetryMin     = time.Minute
	geoRetryMax     = 2 * time.Hour
	geoNoSourceWait = 10 * time.Second // 订阅尚未载入时的轮询间隔
)

// geoRootCAsForTest 仅测试使用：自签证书的根池；为 nil（生产）时不改变任何行为，设置后仍做完整的证书与主机名校验，只是信任的根不同。
var geoRootCAsForTest atomic.Pointer[x509.CertPool]

var (
	errNoGeoSource = errors.New("no geodata source: subscription has no node yet")
	errGeoBusy     = errors.New("geodata sync already in progress")
)

// geoSource 是一个可下载规则的地址。
type geoSource struct {
	url        string
	serverName string // TLS ServerName；空表示沿用 URL 主机
	nodeHost   string // 节点真实域名（证书校验的备用名）
	dialAddr   string // 非空时固定拨号到该 host:port（节点 IP），否则按 URL 主机解析
	token      string // 该节点的 token；节点的名单接口只给持有效 token 的客户端，没有 token 看到的是伪装站
	ech        []byte // 订阅里该节点的 ECH 配置（按节点地址取，不是按主机名）；非空时请求带 ECH，节点名不再明文出现
	echKey     string // 与 Dial 相同的 echOverrides 键（节点地址的主机名）
	alt        bool   // 同一节点在主端口之外的候选端口（geoPortVariants 展开）
}

// geoAuthHeader 返回请求该来源时的 Authorization 头；没有 token 或来源不是 https 时返回空串（不把凭据发到明文链路）。
func geoAuthHeader(src geoSource) string {
	if src.token == "" || !strings.HasPrefix(src.url, "https://") {
		return ""
	}
	return "Bearer " + src.token
}

// splitHostPortDefault 拆出 host 与端口，缺端口时默认 443。
func splitHostPortDefault(addr string) (string, string) {
	if h, p, err := net.SplitHostPort(addr); err == nil {
		return h, p
	}
	return strings.Trim(addr, "[]"), "443"
}

// geoURLHost 拼 URL 里的 host[:port]：默认端口 443 省略（这样节点来源与订阅主机来源指向同一主机时能去重），
// IPv6 字面量加方括号。
func geoURLHost(host, port string) string {
	if port == "" || port == "443" {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

// geoPortVariants 把节点来源按端口展开：原端口在前，其余按固定端口表（ADR-0005、ADR-0034）。
// 订阅不带端口时地址里只有缺省的 443，节点实际可能监听在表内的别的端口上。
// 非节点来源（显式 URL、订阅主机）不展开。
func geoPortVariants(src geoSource) []geoSource {
	out := []geoSource{src}
	u, err := url.Parse(src.url)
	if src.nodeHost == "" || err != nil {
		return out
	}
	main := u.Port()
	if main == "" {
		main = "443"
	}
	for _, p := range append([]int{subDefaultPort}, StandardCandidatePorts...) {
		port := strconv.Itoa(p)
		if port == main {
			continue
		}
		v := src
		v.alt = true
		v.url = "https://" + geoURLHost(u.Hostname(), port) + u.Path
		if src.dialAddr != "" {
			ip, _ := splitHostPortDefault(src.dialAddr)
			v.dialAddr = net.JoinHostPort(ip, port)
		}
		out = append(out, v)
	}
	return out
}

// expandGeoPorts 先排所有来源的原端口，再排各节点的候选端口：前面的节点连不上时，不能让它的
// 一长串候选端口用光同步时限，轮不到后面健康的节点。
func expandGeoPorts(srcs []geoSource) []geoSource {
	out := append([]geoSource(nil), srcs...)
	for _, s := range srcs {
		out = append(out, geoPortVariants(s)[1:]...)
	}
	return out
}

// geoSources 返回按优先级排列的下载来源：
//  1. 显式设置的 URL（测试与自定义）——只用它；
//  2. 订阅中的节点，当前节点优先，最多 geoMaxSources 个；
//  3. 订阅链接所在主机（兼容旧部署，中台若提供同名接口）。
func (e *Engine) geoSources() []geoSource {
	e.mu.RLock()
	explicit := e.geoDataURL
	applied := e.appliedSub
	subURL := e.savedSubURL
	active := e.activeAddr
	e.mu.RUnlock()

	if explicit != "" {
		return []geoSource{{url: explicit}}
	}

	var out []geoSource
	seen := make(map[string]bool)
	add := func(s geoSource) {
		if len(out) < geoMaxSources && !seen[s.url] {
			seen[s.url] = true
			out = append(out, s)
		}
	}

	if applied != nil {
		servers := append([]ServerConfig(nil), applied.Servers...)
		sort.SliceStable(servers, func(i, j int) bool {
			return servers[i].Address == active && servers[j].Address != active
		})
		for _, s := range servers {
			host, port := splitHostPortDefault(s.Address)
			if s.Host != "" {
				host = s.Host
			}
			if host == "" {
				continue
			}
			src := geoSource{
				url:        "https://" + geoURLHost(host, port) + geoDataAPIPath,
				serverName: s.SNI,
				nodeHost:   host,
				token:      s.Token,
			}
			if src.token == "" && applied.Tokens != nil {
				src.token = applied.Tokens[s.Address]
			}
			if c := applied.ECHConfigs[s.Address]; len(c) > 0 { // 按节点地址取：Host 与 Address 的主机部分可能不同
				src.ech, src.echKey = c, echOverrideKey(s.Address)
			}
			if src.serverName == "" {
				src.serverName = host
			}
			if s.IP != "" {
				src.dialAddr = net.JoinHostPort(s.IP, port)
			}
			add(src)
		}
	}

	if subURL != "" {
		if u, err := url.Parse(subURL); err == nil && u.Hostname() != "" {
			host := u.Hostname()
			port := u.Port()
			if port == "" || port == "443" || port == "80" {
				if cached, ok := GetCachedSubPort(host); ok && cached > 0 {
					port = strconv.Itoa(cached)
				}
			}
			if port == "" || port == "80" {
				port = "443"
			}
			add(geoSource{url: "https://" + geoURLHost(host, port) + geoDataAPIPath})
		}
	}
	return out
}

// geoDataDir 返回规则文件所在目录。
func geoDataDir() string { return GetDataDir() }

// geoCurrentETag 返回用于条件请求的 ETag。只有“内存里已有下发规则且磁盘副本存在”时才发送，
// 否则会因 304 而得不到规则。
func (e *Engine) geoCurrentETag() string {
	if e.splitEngine == nil || !e.splitEngine.HasDirectRules() {
		return ""
	}
	dir := geoDataDir()
	if b, err := os.ReadFile(filepath.Join(dir, geoDataETagName)); err == nil {
		if t := strings.TrimSpace(string(b)); t != "" {
			if _, serr := os.Stat(filepath.Join(dir, geoDataFileName)); serr == nil {
				return t
			}
		}
	}
	if existing, err := os.ReadFile(filepath.Join(dir, geoDataFileName)); err == nil && len(existing) > 0 {
		sum := sha256.Sum256(existing)
		return `"` + hex.EncodeToString(sum[:]) + `"`
	}
	return ""
}

func (e *Engine) setGeoStatus(updated time.Time, errMsg string) {
	e.geoStatMu.Lock()
	defer e.geoStatMu.Unlock()
	if !updated.IsZero() {
		e.geoUpdated = updated
	}
	e.geoLastErr = errMsg
}

func (e *Engine) geoStatus() (int64, string) {
	e.geoStatMu.Lock()
	defer e.geoStatMu.Unlock()
	var ts int64
	if !e.geoUpdated.IsZero() {
		ts = e.geoUpdated.Unix()
	}
	return ts, e.geoLastErr
}

// LoadGeoDataFromDisk 读取上次下载并落盘的规则并生效。文件不存在不是错误（仅用内置规则）。
func (e *Engine) LoadGeoDataFromDisk() (int, error) {
	if e.splitEngine == nil {
		return 0, errors.New("split engine not initialized")
	}
	path := filepath.Join(geoDataDir(), geoDataFileName)
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("open geodata: %w", err)
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, geoDataMaxBytes+1))
	if err != nil {
		return 0, fmt.Errorf("read geodata: %w", err)
	}
	if len(body) > geoDataMaxBytes {
		return 0, fmt.Errorf("geodata file exceeds %d bytes limit", geoDataMaxBytes)
	}
	idx := buildDirectIndex(body)
	if idx.count == 0 {
		if idx.rejected != "" {
			return 0, fmt.Errorf("geodata file rejected: %s", idx.rejected)
		}
		return 0, errors.New("geodata file has no valid rules")
	}
	e.splitEngine.installDirect(idx)
	if fi, err := f.Stat(); err == nil {
		e.setGeoStatus(fi.ModTime(), "")
	}
	e.refreshTunRoutes() // 直连网段变了：TUN 路由要同步，否则新直连地址仍被路由进 TUN
	return idx.count, nil
}

// fetchGeoSource 向一个来源发条件请求。返回 (body, etag, notModified, err)。
func (e *Engine) fetchGeoSource(ctx context.Context, src geoSource, currentETag string) ([]byte, string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.url, nil)
	if err != nil {
		return nil, "", false, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("User-Agent", "AeroClient/2.0")
	if auth := geoAuthHeader(src); auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if currentETag != "" {
		req.Header.Set("If-None-Match", currentETag)
	}

	// 必须经 DialPhysicalDirect 走物理网卡，防止 TUN 路由环路；节点地址已在路由规划的 Bypass 中。
	var tlsCfg *tls.Config
	if src.serverName != "" {
		tlsCfg = defaultTLSConfig(src.serverName, src.nodeHost) // 与数据面一致的严格证书校验与钉扎
		tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	} else {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	if pool := geoRootCAsForTest.Load(); pool != nil { // 仅测试：自签证书的根池，仍做完整的证书与主机名校验
		tlsCfg.RootCAs = pool
	}
	// 订阅里有该节点的 ECH 配置时带上（节点域名不再明文出现在 SNI 里）；被拒时的处理见 doWithECH
	var transports []*http.Transport
	defer func() {
		for _, t := range transports {
			t.CloseIdleConnections()
		}
	}()
	resp, err := doWithECH(src.echKey, src.ech, func(list []byte) (*http.Response, error) {
		tc := tlsCfg.Clone()
		if len(list) > 0 {
			tc.EncryptedClientHelloConfigList = list
			tc.ClientSessionCache = nil // 不与别的连接共用会话缓存：缓存以 ServerName 为键，ECH 连接的票据不应被不带 ECH 的连接恢复
		}
		handshake, header := 10*time.Second, 10*time.Second
		if src.alt {
			handshake, header = geoAltReplyTimeout, geoAltReplyTimeout
		}
		tr := &http.Transport{
			Proxy: nil,
			DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
				if src.dialAddr != "" {
					addr = src.dialAddr
				}
				if src.alt {
					var cancel context.CancelFunc
					c, cancel = context.WithTimeout(c, geoAltDialTimeout)
					defer cancel()
				}
				return DialPhysicalDirect(c, network, addr)
			},
			TLSClientConfig:       tc,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          2,
			IdleConnTimeout:       10 * time.Second,
			TLSHandshakeTimeout:   handshake,
			ResponseHeaderTimeout: header,
			ExpectContinueTimeout: 1 * time.Second,
		}
		transports = append(transports, tr)
		client := &http.Client{
			Transport: tr,
			Timeout:   geoPerTryLimit,
			// 不跟随重定向：规则来源固定，避免被带到别处
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		return client.Do(req)
	})
	if err != nil {
		return nil, "", false, fmt.Errorf("network: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil, "", true, nil
	case http.StatusOK:
	default:
		return nil, "", false, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	// 伪装站或错误页会以 200 返回 HTML：拒绝，不能当规则
	if ct := strings.ToLower(resp.Header.Get("Content-Type")); strings.Contains(ct, "text/html") {
		return nil, "", false, errors.New("response is HTML, not a rule list")
	}

	// 限制响应体上限，超限直接报错，不落盘也不替换现有规则
	body, err := io.ReadAll(io.LimitReader(resp.Body, geoDataMaxBytes+1))
	if err != nil {
		return nil, "", false, fmt.Errorf("read body: %w", err)
	}
	if len(body) > geoDataMaxBytes {
		return nil, "", false, fmt.Errorf("body exceeds %d bytes limit", geoDataMaxBytes)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		sum := sha256.Sum256(body)
		etag = `"` + hex.EncodeToString(sum[:]) + `"`
	}
	return body, etag, false, nil
}

// writeGeoFileAtomic 在同目录写临时文件再改名，避免半写入的规则文件。
func writeGeoFileAtomic(dir, name string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, name+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(dir, name)); err != nil {
		return err
	}
	ok = true
	return nil
}

// SyncGeoData 从服务端节点同步最新直连规则。返回 (下发规则条数, 是否有更新, 错误)；引擎内规则总数见状态里的 geo_rule_count。
// 依次尝试各来源，第一个成功即止；全部失败时现有规则保持不变。
func (e *Engine) SyncGeoData(ctx context.Context) (int, bool, error) {
	// 同步互斥：已有同步在进行（后台自动同步最长数分钟）就直接返回，
	// 不排队等锁，也不改动状态（否则等到锁时 ctx 早已过期，会把刚成功的状态写成超时错误）。
	e.geoSyncOnce.Do(func() { e.geoSyncSem = make(chan struct{}, 1) })
	select {
	case e.geoSyncSem <- struct{}{}:
		defer func() { <-e.geoSyncSem }()
	default:
		return 0, false, errGeoBusy
	}

	if e.splitEngine == nil {
		return 0, false, errors.New("split engine not initialized")
	}
	srcs := e.geoSources()
	if len(srcs) == 0 {
		e.setGeoStatus(time.Time{}, errNoGeoSource.Error())
		return 0, false, errNoGeoSource
	}

	currentETag := e.geoCurrentETag()
	var failures []string
	// 候选端口的失败不记进 failures（多半只是端口没开），否则界面上的错误信息会被放大约十倍
	fail := func(src geoSource, reason string) {
		if !src.alt {
			failures = append(failures, fmt.Sprintf("%s: %s", src.url, reason))
		}
	}
	for _, src := range expandGeoPorts(srcs) {
		if ctx.Err() != nil {
			failures = append(failures, ctx.Err().Error())
			break
		}
		body, etag, notModified, err := e.fetchGeoSource(ctx, src, currentETag)
		if err != nil {
			fail(src, err.Error())
			continue
		}
		if notModified {
			e.setGeoStatus(time.Now(), "")
			return e.splitEngine.DirectRuleCount(), false, nil
		}

		// 先校验：解析后没有任何有效规则就拒绝，绝不用空数据冲掉现有规则
		idx := buildDirectIndex(body)
		if idx.count == 0 {
			reason := "no valid rules in response"
			if idx.rejected != "" {
				reason = "response rejected: " + idx.rejected
			}
			fail(src, reason)
			continue
		}
		// 再落盘，成功后才替换内存中的规则
		dir := geoDataDir()
		if err := writeGeoFileAtomic(dir, geoDataFileName, body, 0o644); err != nil {
			e.setGeoStatus(time.Time{}, "write geodata: "+err.Error())
			return 0, false, fmt.Errorf("write geodata: %w", err)
		}
		if err := writeGeoFileAtomic(dir, geoDataETagName, []byte(etag), 0o644); err != nil {
			log.Printf("[GEODATA] write etag failed (next sync will refetch): %v", err)
		}
		e.splitEngine.installDirect(idx)
		e.setGeoStatus(time.Now(), "")
		log.Printf("[GEODATA] updated: %d rules from %s", idx.count, src.url)
		// 直连网段变了：TUN 路由要同步。此前只换了名单，路由还是按旧名单规划的，新增的直连网段仍被路由进 TUN，
		// 数据泵又把“直连”目标的包丢掉，这一批站点成了黑洞，直到重连（连接后约 3 秒的自动同步每次都会触发）。
		// 放在设置状态之后：路由刷新要几百毫秒，不能拖住“同步成功”的状态。
		e.refreshTunRoutes()
		return idx.count, true, nil
	}

	msg := strings.Join(failures, "; ")
	e.setGeoStatus(time.Time{}, msg)
	return 0, false, fmt.Errorf("geodata sync failed: %s", msg)
}

// geoNextDelay 计算下一次同步前的等待：从未成功则很快开始，否则到“上次成功 + 24h”。
func (e *Engine) geoNextDelay() time.Duration {
	e.geoStatMu.Lock()
	last := e.geoUpdated
	e.geoStatMu.Unlock()
	if last.IsZero() {
		return geoFirstDelay
	}
	if d := time.Until(last.Add(geoSyncInterval)); d > geoFirstDelay {
		return d
	}
	return geoFirstDelay
}

// StartGeoDataAutoSync 加载上次落盘的规则并启动后台同步：首次尽快（需订阅里已有节点），之后每 24h；
// 失败按 1 分钟起指数退避到 2 小时。协程随 Engine.Close 退出；重复调用无效。
func (e *Engine) StartGeoDataAutoSync() {
	e.geoAutoOnce.Do(func() {
		// 应急开关：设置 AERO_DISABLE_GEODATA=1 则不加载、不下载服务端下发的直连规则，只用内置规则。
		// 用于排查网络问题时隔离这一功能。
		if os.Getenv("AERO_DISABLE_GEODATA") == "1" {
			log.Printf("[GEODATA] disabled by AERO_DISABLE_GEODATA=1; using built-in rules only")
			return
		}
		if n, err := e.LoadGeoDataFromDisk(); err != nil {
			log.Printf("[GEODATA] load local copy failed: %v", err)
		} else if n > 0 {
			log.Printf("[GEODATA] loaded local copy: %d rules", n)
		} else {
			// 没有本地副本：隧道起来后第一次同步会重排路由（排查“每次启动都重排”时看这行）
			log.Printf("[GEODATA] no local copy in %s; using built-in rules until the first sync", geoDataDir())
		}

		if n, err := e.reloadGameRules(); err != nil {
			log.Printf("[GAMEDATA] load local copy failed: %v", err)
		} else if n > 0 {
			log.Printf("[GAMEDATA] loaded local copy: %d rules", n)
		}

		ctx := e.daemonCtx
		if ctx == nil {
			return
		}
		gameDone := e.startGameRulesAutoSync(ctx) // 游戏名单（C15）有自己的循环、退避与超时，与直连名单互不影响
		done := make(chan struct{})
		e.geoLoopDone = done
		go func() {
			defer close(done)
			defer func() { <-gameDone }() // geoLoopDone 关闭时两个循环都已退出（等待它的测试与关闭逻辑据此恢复共享变量）
			next := e.geoNextDelay()
			backoff := geoRetryMin
			for {
				t := time.NewTimer(next)
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-t.C:
				}
				if len(e.geoSources()) == 0 { // 订阅还没载入：稍后再看
					next = geoNoSourceWait
					continue
				}
				sctx, cancel := context.WithTimeout(ctx, geoPerTryLimit*geoMaxSources)
				_, _, err := e.SyncGeoData(sctx)
				cancel()
				if errors.Is(err, errGeoBusy) { // 界面刚好在同步：稍后再来，不计入失败退避
					next = geoRetryMin
					continue
				}
				if err != nil {
					log.Printf("[GEODATA] sync failed (retry in %v): %v", backoff, err)
					next = backoff
					if backoff *= 4; backoff > geoRetryMax {
						backoff = geoRetryMax
					}
					continue
				}
				backoff = geoRetryMin
				next = geoSyncInterval
			}
		}()
	})
}
