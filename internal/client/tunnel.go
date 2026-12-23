// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync/atomic"
	"time"
)

var (
	activeEdgeAddr     atomic.Pointer[string]
	activeEdgeToken    atomic.Pointer[string]
	activeEdgeSNI      atomic.Pointer[string]
	activeEdgeIP       atomic.Pointer[net.IP]
	activeEdgeECH      atomic.Pointer[[]byte]
	activeEdgeAltPorts atomic.Pointer[[]int]
	activeEdgePinSPKI  atomic.Pointer[[]string]
)

func init() {
	empty := ""
	activeEdgeAddr.Store(&empty)
	activeEdgeToken.Store(&empty)
	activeEdgeSNI.Store(&empty)
}

// SetActiveEdge 设置当前激活节点的拨号信息
func SetActiveEdge(addr, tok, sni string, ip net.IP, ech ...[]byte) {
	activeEdgeAddr.Store(&addr)
	activeEdgeToken.Store(&tok)
	activeEdgeSNI.Store(&sni)
	if ip != nil {
		ipCopy := append(net.IP(nil), ip.To4()...)
		activeEdgeIP.Store(&ipCopy)
	} else {
		activeEdgeIP.Store(nil)
	}
	if len(ech) > 0 && len(ech[0]) > 0 {
		echCopy := append([]byte(nil), ech[0]...)
		activeEdgeECH.Store(&echCopy)
	} else {
		activeEdgeECH.Store(nil)
	}
}

// SetActiveEdgeAltPorts 设置当前激活节点的备用轮试端口池
func SetActiveEdgeAltPorts(ports []int) {
	if len(ports) > 0 {
		pCopy := append([]int(nil), ports...)
		activeEdgeAltPorts.Store(&pCopy)
	} else {
		activeEdgeAltPorts.Store(nil)
	}
}

// SetActiveEdgePinSPKI 设置当前激活节点的 SPKI 钉扎列表
func SetActiveEdgePinSPKI(pins []string) {
	if len(pins) > 0 {
		pCopy := append([]string(nil), pins...)
		activeEdgePinSPKI.Store(&pCopy)
	} else {
		activeEdgePinSPKI.Store(nil)
	}
}

func getActivePinSPKI() []string {
	p := activeEdgePinSPKI.Load()
	if p != nil && *p != nil {
		return append([]string(nil), (*p)...)
	}
	return nil
}

func getActiveEdgeAltPorts() []int {
	p := activeEdgeAltPorts.Load()
	if p != nil && *p != nil {
		return append([]int(nil), (*p)...)
	}
	return nil
}

func getActiveEdgeECH() []byte {
	echP := activeEdgeECH.Load()
	if echP != nil && *echP != nil {
		return append([]byte(nil), (*echP)...)
	}
	return nil
}

func getActiveEdge() (string, string, string, net.IP) {
	addrP := activeEdgeAddr.Load()
	tokP := activeEdgeToken.Load()
	sniP := activeEdgeSNI.Load()
	ipP := activeEdgeIP.Load()
	addr, tok, sni := "", "", ""
	var ip net.IP
	if addrP != nil {
		addr = *addrP
	}
	if tokP != nil {
		tok = *tokP
	}
	if sniP != nil {
		sni = *sniP
	}
	if ipP != nil && *ipP != nil {
		ip = append(net.IP(nil), (*ipP)...)
	}
	return addr, tok, sni, ip
}

// TunnelClient 客户端隧道管理器
type TunnelClient struct {
	pool        ISessionPool
	splitEngine *SplitEngine
	ctx         context.Context
	cancel      context.CancelFunc
	sessionMgr  *SessionManager
}

// SetSessionManager binds a SessionManager to TunnelClient
func (tc *TunnelClient) SetSessionManager(mgr *SessionManager) {
	tc.sessionMgr = mgr
}

// NewTunnelClient 创建隧道客户端
func NewTunnelClient(pool ISessionPool, split *SplitEngine) *TunnelClient {
	if pool == nil {
		pool = GlobalSessionPool
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &TunnelClient{
		pool:        pool,
		splitEngine: split,
		ctx:         ctx,
		cancel:      cancel,
	}
}

// Close 关闭隧道客户端
func (tc *TunnelClient) Close() {
	if tc.cancel != nil {
		tc.cancel()
	}
}

func (tc *TunnelClient) getActiveQUICClient(ctx context.Context) (*Client, error) {
	addr, _, sni, ip := getActiveEdge()
	if addr == "" {
		return nil, fmt.Errorf("no active edge address configured")
	}
	cfg := DefaultTransportConfig(addr, sni)
	ech := getActiveEdgeECH()
	if len(ech) > 0 {
		cfg.ECHConfigList = ech
	}
	if altPorts := getActiveEdgeAltPorts(); len(altPorts) > 0 {
		cfg.AltPorts = altPorts
	}
	port := 443
	if _, portStr, err := net.SplitHostPort(addr); err == nil {
		if p, perr := strconv.Atoi(portStr); perr == nil && p > 0 {
			port = p
		}
	}
	if ip != nil {
		cfg.RemoteUDPAddr = &net.UDPAddr{IP: ip, Port: port}
	}
	client, err := tc.pool.Get(ctx, cfg)
	if err != nil {
		return nil, err
	}

	if client.ActualPort() > 0 && client.ActualPort() != port {
		h, _, _ := net.SplitHostPort(addr)
		alignedAddr := net.JoinHostPort(h, strconv.Itoa(client.ActualPort()))
		tokP := activeEdgeToken.Load()
		tok := ""
		if tokP != nil {
			tok = *tokP
		}
		SetActiveEdgeAltPorts(portsAfterHop(port, getActiveEdgeAltPorts(), client.ActualPort()))
		if len(ech) > 0 {
			SetActiveEdge(alignedAddr, tok, sni, ip, ech)
		} else {
			SetActiveEdge(alignedAddr, tok, sni, ip)
		}
	}

	return client, nil
}

// DialTCP 拨号建立经由 AERO 隧道的 TCP 业务流连接
func (tc *TunnelClient) DialTCP(ctx context.Context, target string) (net.Conn, error) {
	if tc != nil && tc.splitEngine != nil {
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			host = target
		}
		ip := net.ParseIP(host)
		if tc.splitEngine.Match(host, ip) == DIRECT {
			return DialPhysicalDirect(ctx, "tcp", target)
		}
	}

	if tc.sessionMgr != nil {
		return tc.sessionMgr.DialTCP(ctx, target)
	}

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		}

		_, err := tc.getActiveQUICClient(ctx)
		if err != nil {
			lastErr = err
			continue
		}

		return nil, fmt.Errorf("session manager required for MASQUE CONNECT")
	}

	return nil, fmt.Errorf("dial TCP %s failed (after max 1 retry): %w", target, lastErr)
}
