// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// 出站配置 egress.json（ADR-0033）：sing-box 出站写法的子集，服务端只认识“出站”，不认识 WARP。
//
//	{"outbounds":[{"type":"direct","tag":"direct"},
//	              {"type":"socks","tag":"warp","server":"127.0.0.1","server_port":40000}],
//	 "route":{"final":"direct"}}
//
// final 是出站 tag：direct = 关闭（VPS 的 IP 直连），warp = 接管。tag 只是名字，拨号代码不得依赖它。
// 本文件只管配置的解析、校验、读写、热加载与旧键迁移；拨号接线在后续步骤（A2/A3）。

const (
	egressTypeDirect = "direct"
	egressTypeSocks  = "socks"

	egressMaxOutbounds = 16
	egressMaxFileBytes = 64 << 10
	egressFileName     = "egress.json"
	// egressPollInterval 是热加载的轮询间隔：改文件后最迟这么久生效（用户要求 ≤5 秒）。
	egressPollInterval = 2 * time.Second
)

var egressTagRe = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

// EgressOutbound 是一个出站。direct 不带 server 字段；socks 的 server 目前只允许回环 IP 字面量（本地插件）。
type EgressOutbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Server     string `json:"server,omitempty"`
	ServerPort int    `json:"server_port,omitempty"`
}

// EgressRoute 只有 final：未来要加规则时再扩展（未知字段现在会被拒绝，不会被静默忽略）。
type EgressRoute struct {
	Final string `json:"final"`
}

// EgressConfig 是整份出站配置。
type EgressConfig struct {
	Outbounds []EgressOutbound `json:"outbounds"`
	Route     EgressRoute      `json:"route"`
}

// Validate 严格校验：未知类型、悬空 final、重名 tag、远端 socks 代理等一律拒绝。
func (c *EgressConfig) Validate() error {
	if c == nil {
		return errors.New("egress config is nil")
	}
	if len(c.Outbounds) == 0 {
		return errors.New("egress: outbounds is empty")
	}
	if len(c.Outbounds) > egressMaxOutbounds {
		return fmt.Errorf("egress: too many outbounds (%d > %d)", len(c.Outbounds), egressMaxOutbounds)
	}
	seen := make(map[string]struct{}, len(c.Outbounds))
	hasDirect := false
	for i, ob := range c.Outbounds {
		if !egressTagRe.MatchString(ob.Tag) {
			return fmt.Errorf("egress: outbounds[%d]: tag must match [a-z0-9_-]{1,32}", i)
		}
		if _, dup := seen[ob.Tag]; dup {
			return fmt.Errorf("egress: outbounds[%d]: duplicate tag %q", i, ob.Tag)
		}
		seen[ob.Tag] = struct{}{}
		// tag "direct" 保留给 direct 类型：契约与界面按“final=direct 即关闭”解读，不能让 socks 出站顶着这个名字。
		if ob.Tag == "direct" && ob.Type != egressTypeDirect {
			return fmt.Errorf("egress: outbounds[%d]: tag \"direct\" is reserved for type direct", i)
		}
		switch ob.Type {
		case egressTypeDirect:
			if ob.Server != "" || ob.ServerPort != 0 {
				return fmt.Errorf("egress: outbound %q: direct must not have server/server_port", ob.Tag)
			}
			hasDirect = true
		case egressTypeSocks:
			if err := validateLocalSocks(ob); err != nil {
				return err
			}
		default:
			return fmt.Errorf("egress: outbound %q: unknown type %q (only direct, socks)", ob.Tag, ob.Type)
		}
	}
	if !hasDirect {
		return errors.New("egress: at least one direct outbound is required (fallback target)")
	}
	if c.Route.Final == "" {
		return errors.New("egress: route.final is empty")
	}
	if _, ok := seen[c.Route.Final]; !ok {
		return fmt.Errorf("egress: route.final %q is not a known outbound tag", c.Route.Final)
	}
	return nil
}

// validateLocalSocks：server 必须是回环 IP 字面量（不接受主机名，避免解析绕过）；远端出站另行放开并要求凭据。
func validateLocalSocks(ob EgressOutbound) error {
	ip, err := netip.ParseAddr(ob.Server)
	if err != nil || !ip.Unmap().IsLoopback() {
		return fmt.Errorf("egress: outbound %q: socks server must be a loopback IP literal", ob.Tag)
	}
	if ob.ServerPort < 1 || ob.ServerPort > 65535 {
		return fmt.Errorf("egress: outbound %q: server_port must be 1-65535", ob.Tag)
	}
	return nil
}

// Outbound 按 tag 查出站。
func (c *EgressConfig) Outbound(tag string) (EgressOutbound, bool) {
	if c != nil {
		for _, ob := range c.Outbounds {
			if ob.Tag == tag {
				return ob, true
			}
		}
	}
	return EgressOutbound{}, false
}

// DirectTag 返回第一个 direct 出站的 tag（回落目标）；校验通过的配置一定有。
func (c *EgressConfig) DirectTag() string {
	if c != nil {
		for _, ob := range c.Outbounds {
			if ob.Type == egressTypeDirect {
				return ob.Tag
			}
		}
	}
	return ""
}

// Marshal 输出带缩进的 JSON（保存前先 Validate）。
func (c *EgressConfig) Marshal() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal egress config: %w", err)
	}
	return append(b, '\n'), nil
}

// ParseEgressConfig 严格解析：未知字段、尾随内容、超大文件都报错，然后做 Validate。
func ParseEgressConfig(data []byte) (*EgressConfig, error) {
	if len(data) > egressMaxFileBytes {
		return nil, fmt.Errorf("egress: file too large (%d > %d bytes)", len(data), egressMaxFileBytes)
	}
	if err := checkExactEgressKeys(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c EgressConfig
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("egress: parse: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("egress: parse: unexpected trailing content")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// checkExactEgressKeys 要求字段名与 sing-box 一样严格区分大小写：encoding/json 匹配字段名不分大小写，
// DisallowUnknownFields 拦不住 "Final"、"Server_Port"、"OUTBOUNDS"，这里先按精确键名检查一遍。
func checkExactEgressKeys(data []byte) error {
	check := func(raw json.RawMessage, where string, allowed ...string) (map[string]json.RawMessage, error) {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("egress: parse %s: %w", where, err)
		}
		for k := range m {
			ok := false
			for _, a := range allowed {
				if k == a {
					ok = true
					break
				}
			}
			if !ok {
				return nil, fmt.Errorf("egress: unknown field %q in %s", k, where)
			}
		}
		return m, nil
	}
	top, err := check(data, "config", "outbounds", "route")
	if err != nil {
		return err
	}
	if raw, ok := top["route"]; ok {
		if _, err := check(raw, "route", "final"); err != nil {
			return err
		}
	}
	if raw, ok := top["outbounds"]; ok {
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return fmt.Errorf("egress: parse outbounds: %w", err)
		}
		for i, it := range items {
			if _, err := check(it, fmt.Sprintf("outbounds[%d]", i), "type", "tag", "server", "server_port"); err != nil {
				return err
			}
		}
	}
	return nil
}

// egressConfigPath 返回与 edge.json 同目录的 egress.json 路径；edgeConfigPath 为空返回空（不使用文件）。
func egressConfigPath(edgeConfigPath string) string {
	edgeConfigPath = strings.TrimSpace(edgeConfigPath)
	if edgeConfigPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(edgeConfigPath), egressFileName)
}

// ReadEgressFile 读取并解析 egress.json，同时返回原始字节（供热加载比较）。文件不存在时错误满足 os.IsNotExist。
func ReadEgressFile(path string) (*EgressConfig, []byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, egressMaxFileBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", path, err)
	}
	c, err := ParseEgressConfig(data)
	return c, data, err
}

// LegacyEgress 由旧配置键 warp_proxy/warp_all 推导出站配置（ADR-0033 §3.2；这是“旧 AI 配置都按新规则执行”的解读）：
//   - 代理为回环地址且 all=true → 接管（final=warp）；线上 VPS 现状属于这一类，升级后必须仍是接管。
//   - 代理为回环地址且 all=false（旧“仅 AI”）→ 关闭，但保留 warp 出站，方便之后一键接管。
//   - 代理为空 → 只有 direct，关闭。
//   - 代理非空却不是回环 IP:端口 → 无法按新规则接管，推导为关闭并返回警告（不静默放行到远端代理）。
func LegacyEgress(warpProxy string, warpAll bool) (*EgressConfig, []string) {
	cfg := &EgressConfig{
		Outbounds: []EgressOutbound{{Type: egressTypeDirect, Tag: "direct"}},
		Route:     EgressRoute{Final: "direct"},
	}
	warpProxy = strings.TrimSpace(warpProxy)
	if warpProxy == "" {
		return cfg, nil
	}
	ob, err := legacyProxyOutbound(warpProxy)
	if err != nil {
		return cfg, []string{fmt.Sprintf("legacy warp_proxy %q ignored (%v): treated as direct", warpProxy, err)}
	}
	cfg.Outbounds = append(cfg.Outbounds, ob)
	if warpAll {
		cfg.Route.Final = ob.Tag
	}
	return cfg, nil
}

func legacyProxyOutbound(proxy string) (EgressOutbound, error) {
	host, portStr, err := net.SplitHostPort(proxy)
	if err != nil {
		return EgressOutbound{}, errors.New("not host:port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return EgressOutbound{}, errors.New("bad port")
	}
	ob := EgressOutbound{Type: egressTypeSocks, Tag: "warp", Server: host, ServerPort: port}
	if err := validateLocalSocks(ob); err != nil {
		return EgressOutbound{}, errors.New("not a loopback IP:port")
	}
	return ob, nil
}

// SaveEgressConfig 校验后原子写 egress.json。lockPath 是 edge.json 的路径：在它的文件锁内完成“镜像旧键 → 写 egress.json”，
// 与 persistServerConfig、`aero-edge config set` 互斥（lockPath 为空时锁 egress.json 自己）。
// mirror 非空时把这些键合并写进 edge.json（兼容期镜像 warp_proxy/warp_all，防止降级后接管静默变成关闭）。
// 顺序：先镜像旧键、再写 egress.json。两步之间崩溃时两边会暂时不一致：切到接管时，旧键已是接管、egress.json 仍是旧值（新版本按旧值，降级后是接管）；
// 切到关闭时，旧键已是关闭、egress.json 仍是接管（新版本仍是接管，降级后是关闭）。重试同一操作即可收敛；调用方不得在已持有 edge.json 锁时调用（锁不可重入）。
// 任何校验失败都不改动任何文件。
func SaveEgressConfig(lockPath, egressPath string, cfg *EgressConfig, mirror map[string]any) error {
	data, err := cfg.Marshal()
	if err != nil {
		return err
	}
	egressPath = strings.TrimSpace(egressPath)
	lockPath = strings.TrimSpace(lockPath)
	if egressPath == "" {
		return errors.New("egress: empty path")
	}
	if lockPath == "" {
		if len(mirror) > 0 {
			// 镜像旧键是兼容期的安全网（防止降级后接管静默变关闭），没有 edge.json 路径就不能静默丢掉
			return errors.New("egress: mirror keys given but edge config path is empty")
		}
		lockPath = egressPath
	}
	if err := os.MkdirAll(filepath.Dir(egressPath), 0o755); err != nil {
		return fmt.Errorf("create egress dir: %w", err)
	}
	unlock, err := lockConfigFile(lockPath)
	if err != nil {
		return err
	}
	defer unlock()
	if len(mirror) > 0 && lockPath != egressPath {
		existing, err := readConfigMap(lockPath)
		if err != nil {
			return err
		}
		if err := mergeAndWriteConfig(lockPath, existing, mirror); err != nil {
			return fmt.Errorf("mirror legacy keys: %w", err)
		}
	}
	return writeFileAtomic(egressPath, data, 0o600)
}

// egressSource 表示当前生效配置的来源。
type egressSource int

const (
	egressSourceLegacy egressSource = iota // 由旧键推导（没有可用的 egress.json）
	egressSourceFile                       // 来自 egress.json
)

// egressStore 持有当前生效的出站配置，读取无锁（拨号路径用），Reload 在后台或 Start 时调用。
type egressStore struct {
	path         string
	legacy       func() (proxy string, all bool)
	pollInterval time.Duration

	cur atomic.Pointer[egressState]

	mu       sync.Mutex // 串行化 Reload，保护以下字段
	lastRaw  []byte     // 上一次读到的文件原始内容（nil 表示文件不存在）
	lastGood *EgressConfig
	lastErr  string
	lastWarn string

	stop      chan struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once
	startOnce sync.Once
}

type egressState struct {
	cfg *EgressConfig
	src egressSource
	err string
}

// newEgressStore 构造；legacy 返回当前旧键 warp_proxy/warp_all（没有文件时据此推导）。path 为空表示不使用文件。
func newEgressStore(path string, legacy func() (string, bool)) *egressStore {
	if legacy == nil {
		legacy = func() (string, bool) { return "", false }
	}
	s := &egressStore{path: path, legacy: legacy, pollInterval: egressPollInterval, stop: make(chan struct{})}
	c, _ := LegacyEgress("", false)
	s.cur.Store(&egressState{cfg: c, src: egressSourceLegacy})
	return s
}

// setPath 设置 egress.json 路径（服务启动时由配置文件位置决定）；之后的 Reload/Start 才会读取它。
func (s *egressStore) setPath(path string) {
	s.mu.Lock()
	s.path = path
	s.lastRaw, s.lastGood = nil, nil
	s.mu.Unlock()
}

// Current 返回当前生效配置与来源；返回的配置不得修改。
func (s *egressStore) Current() (*EgressConfig, egressSource) {
	st := s.cur.Load()
	return st.cfg, st.src
}

// LastError 返回最近一次加载 egress.json 的错误（空串表示没有问题）。
func (s *egressStore) LastError() string { return s.cur.Load().err }

// Reload 读取 egress.json 并更新当前配置：
//   - 文件有效 → 以文件为准；
//   - 文件不存在 → 由旧键推导；
//   - 文件存在但无效 → 沿用上一份可用配置（没有则由旧键推导），并记录错误。
//
// 内容没变时不重复解析、不重复打日志。
func (s *egressStore) Reload() {
	s.mu.Lock()
	defer s.mu.Unlock()

	var raw []byte
	var fileCfg *EgressConfig
	var fileErr error
	exists := false
	if s.path != "" {
		fileCfg, raw, fileErr = ReadEgressFile(s.path)
		if fileErr != nil && os.IsNotExist(fileErr) {
			fileErr = nil
		} else {
			exists = true
		}
	}

	if exists && s.lastGood != nil && raw != nil && s.lastRaw != nil && bytes.Equal(raw, s.lastRaw) {
		return // 内容没变，当前状态（有效，或无效但沿用上一份可用配置并已记录错误）仍然适用
	}

	switch {
	case !exists:
		proxy, all := s.legacy()
		c, warns := LegacyEgress(proxy, all)
		warn := strings.Join(warns, "; ")
		if warn != "" && warn != s.lastWarn {
			log.Printf("[EGRESS] [WARN] %s", warn)
		}
		s.lastWarn = warn
		s.lastRaw, s.lastGood = nil, nil
		s.cur.Store(&egressState{cfg: c, src: egressSourceLegacy})
	case fileErr == nil:
		if s.lastGood == nil || s.cur.Load().src != egressSourceFile || s.cur.Load().cfg.Route.Final != fileCfg.Route.Final {
			log.Printf("[EGRESS] loaded %s (final=%s)", egressFileName, fileCfg.Route.Final)
		}
		s.lastRaw, s.lastGood = raw, fileCfg
		s.cur.Store(&egressState{cfg: fileCfg, src: egressSourceFile})
	default:
		msg := fileErr.Error()
		if prev := s.cur.Load(); prev.err != msg {
			log.Printf("[EGRESS] [WARN] %s is invalid, keeping the previous usable config: %v", egressFileName, fileErr)
		}
		s.lastRaw = raw
		if s.lastGood != nil {
			s.cur.Store(&egressState{cfg: s.lastGood, src: egressSourceFile, err: msg})
		} else {
			proxy, all := s.legacy()
			c, _ := LegacyEgress(proxy, all)
			s.cur.Store(&egressState{cfg: c, src: egressSourceLegacy, err: msg})
		}
	}
}

// Start 同步加载一次，然后启动后台轮询（改文件后最迟 pollInterval 生效）。Close 后协程退出。
func (s *egressStore) Start() {
	s.startOnce.Do(func() {
		s.Reload()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			t := time.NewTicker(s.pollInterval)
			defer t.Stop()
			for {
				select {
				case <-s.stop:
					return
				case <-t.C:
					s.Reload()
				}
			}
		}()
	})
}

// Close 停止后台轮询并等待协程退出，可重复调用。
func (s *egressStore) Close() {
	s.closeOnce.Do(func() { close(s.stop) })
	s.wg.Wait()
}
