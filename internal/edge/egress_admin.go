// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"time"
)

// 出站的运行期管理（ADR-0033 §3、§5）：读状态、切换默认出站。写入统一走 SaveEgressConfig：
// 同一把 edge.json 文件锁内“镜像旧键 → 写 egress.json”，兼容期内降级回 2.1.x 时接管不会静默变成关闭。

var (
	errEgressUnknownTag = errors.New("egress: unknown outbound tag")
	errEgressTargetDown = errors.New("egress: outbound is not reachable")
)

// egressView 是 C13 `/admin/v1/egress` 与 `status.egress` 的响应（api/edge-remote.yaml EgressState）。不含任何凭据与目标地址。
type egressView struct {
	Final         string           `json:"final"`
	Active        string           `json:"active"`
	Healthy       bool             `json:"healthy"`
	DegradedSince int64            `json:"degraded_since"`
	LastError     string           `json:"last_error"`
	Source        string           `json:"source"`
	ConfigError   string           `json:"config_error"`
	Outbounds     []egressOutState `json:"outbounds"`
}

type egressOutState struct {
	Tag        string `json:"tag"`
	Type       string `json:"type"`
	Server     string `json:"server,omitempty"`
	ServerPort int    `json:"server_port,omitempty"`
}

func (s *Server) egressView() egressView {
	st := s.dialGuard.router.Status()
	out := egressView{Final: st.Final, Active: st.Active, Healthy: st.Healthy, DegradedSince: st.DegradedSince,
		LastError: st.LastError, Source: st.Source, ConfigError: st.ConfigError, Outbounds: make([]egressOutState, 0, len(st.Outbounds))}
	for _, ob := range st.Outbounds {
		out.Outbounds = append(out.Outbounds, egressOutState{Tag: ob.Tag, Type: ob.Type, Server: ob.Server, ServerPort: ob.ServerPort})
	}
	return out
}

// takeover 报告当前默认出站是否是代理出站（旧模型里的“接管”）。
func (st egressView) takeover() bool {
	for _, ob := range st.Outbounds {
		if ob.Tag == st.Final {
			return ob.Type == egressTypeSocks
		}
	}
	return false
}

func cloneEgress(c *EgressConfig) *EgressConfig {
	return &EgressConfig{Outbounds: append([]EgressOutbound(nil), c.Outbounds...), Route: c.Route}
}

// takeoverTarget 是“接管”切到的出站：优先 tag 为 warp 的 socks 出站，其次第一个 socks 出站；都没有则返回按官方默认
// （127.0.0.1:40000）构造的 warp 出站，exists=false 表示它还不在配置里、接管时需要新增。
func takeoverTarget(c *EgressConfig) (ob EgressOutbound, exists bool) {
	if o, ok := c.Outbound("warp"); ok && o.Type == egressTypeSocks {
		return o, true
	}
	if o, ok := firstSocks(c); ok {
		return o, true
	}
	host, portStr, _ := net.SplitHostPort(warpLocalProxy)
	port, _ := strconv.Atoi(portStr)
	return EgressOutbound{Type: egressTypeSocks, Tag: "warp", Server: host, ServerPort: port}, false
}

// takeoverReachable 检查“接管”实际会切到的那个出站是否连得上（旧开关、控制台与 C13 共用）。
func (s *Server) takeoverReachable() bool {
	cur, _ := s.dialGuard.store.Current()
	ob, _ := takeoverTarget(cur)
	return egressReachable(socksAddr(ob))
}

func firstSocks(c *EgressConfig) (EgressOutbound, bool) {
	for _, ob := range c.Outbounds {
		if ob.Type == egressTypeSocks {
			return ob, true
		}
	}
	return EgressOutbound{}, false
}

// egressReachable 只做 TCP 连通性检查（不发 SOCKS 数据）：切换到代理出站前拒绝明显连不上的目标。
func egressReachable(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 350*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// egressTargetReachable 判断切到 final 后是否可用：direct 恒可用，代理出站要求其地址能连上。
func (s *Server) egressTargetReachable(final string) (known, ok bool) {
	cur, _ := s.dialGuard.store.Current()
	ob, found := cur.Outbound(final)
	if !found {
		return false, false
	}
	if ob.Type != egressTypeSocks {
		return true, true
	}
	return true, egressReachable(socksAddr(ob))
}

// SetEgressFinal 切换默认出站（route.final）。出站列表不变。
func (s *Server) SetEgressFinal(final string) error {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cur, _ := s.dialGuard.store.Current()
	if _, ok := cur.Outbound(final); !ok {
		return fmt.Errorf("%w %q", errEgressUnknownTag, final)
	}
	next := cloneEgress(cur)
	next.Route.Final = final
	return s.applyEgressLocked(next)
}

// SetWarpEgress 是旧开关的兼容别名（Deprecated，ADR-0033 §3.2）：enabled 且 all → 接管（takeoverTarget：优先 tag 为 warp 的 socks 出站，
// 其次第一个 socks 出站，都没有就按官方默认 127.0.0.1:40000 新增名为 warp 的出站）；其余（含旧“仅 AI”）→ 关闭。
func (s *Server) SetWarpEgress(enabled, all bool) error {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cur, _ := s.dialGuard.store.Current()
	next := cloneEgress(cur)
	if enabled && all {
		ob, exists := takeoverTarget(next)
		if !exists {
			next.Outbounds = append(next.Outbounds, ob)
		}
		next.Route.Final = ob.Tag
	} else {
		next.Route.Final = next.DirectTag()
	}
	return s.applyEgressLocked(next)
}

// applyEgressLocked 校验、落盘（含旧键镜像）并让路由器立即生效；调用方持有 s.cfgMu，且**不得**已持有 edge.json 文件锁。
func (s *Server) applyEgressLocked(c *EgressConfig) error {
	if err := c.Validate(); err != nil {
		return err
	}
	fin, _ := c.Outbound(c.Route.Final)
	mirror := egressMirror(c)
	if s.cfg.ConfigPath != "" {
		if err := SaveEgressConfig(s.cfg.ConfigPath, egressConfigPath(s.cfg.ConfigPath), c, mirror); err != nil {
			return fmt.Errorf("persist egress setting: %w", err)
		}
		s.dialGuard.store.Reload()
	} else {
		// 没有配置文件（嵌入/测试）：只在内存里按旧键生效
		s.dialGuard.SetWarpProxy(mirror["warp_proxy"].(string), mirror["warp_all"].(bool))
	}
	s.cfg.WarpProxy, s.cfg.WarpAll = mirror["warp_proxy"].(string), mirror["warp_all"].(bool)
	log.Printf("[EGRESS] default outbound set to %q (%s)", c.Route.Final, fin.Type)
	return nil
}
