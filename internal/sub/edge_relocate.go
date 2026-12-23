// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package sub

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"
)

// 节点主端口变了（端口被别的程序占用时 edge 自动轮换，或运维改了配置）时，中台按固定端口表找回它（ADR-0034）。
// 两个时间都是估算值，未实测。
const (
	relocateEvery    = 10 * time.Minute // 每个节点两次扫描的最小间隔：节点整机故障时不能每次调用都扫一遍
	relocateTryLimit = 3 * time.Second  // 各端口并发探测，整轮扫描也以此为限
	relocateReserve  = 5 * time.Second  // 调用方有时限时，首次调用至少给扫描与重试留出这么多
)

// call 以管理密钥调用节点 C13；连不上、或登记端口上应答的不是节点时按端口表找，找到则更新登记端口并重试
// 一次（ep 随之更新）。节点只有主端口监听 TCP，别的端口上多试不会让它多记鉴权失败。
func (s *EndpointStore) call(ctx context.Context, ep *EndpointInfo, method, path string, in, out any) error {
	first, cancel := ctx, context.CancelFunc(func() {})
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) > relocateReserve {
		first, cancel = context.WithDeadline(ctx, dl.Add(-relocateReserve))
	}
	err := edgeAPI(first, *ep, method, path, in, out)
	cancel()
	// errEdgeAPIUnavailable：登记端口可能已被同域名证书的别的网站占用
	if !errors.Is(err, errEdgeUnreachable) && !errors.Is(err, errEdgeAPIUnavailable) {
		return err
	}
	if !s.relocate(ctx, ep) {
		return err
	}
	return edgeAPI(ctx, *ep, method, path, in, out)
}

// relocate 在端口表里并发找节点的管理接口；写回了新的登记端口才返回 true（ep 随之更新）。
func (s *EndpointStore) relocate(ctx context.Context, ep *EndpointInfo) bool {
	if !ep.Installed || ep.AdminKey == "" || ctx.Err() != nil || !s.claimRelocate(ep.VPSID, time.Now()) {
		return false
	}
	port, ok := findNodePort(ctx, *ep)
	if !ok {
		if ctx.Err() != nil { // 调用方放弃了，没扫完：不占这次间隔
			s.releaseRelocate(ep.VPSID)
		}
		return false
	}
	// 登记实际应答的端口（节点自报的监听端口在端口映射的机器上与外部端口不同）
	moved, err := s.SetPort(ep.VPSID, ep.Port, port)
	if err != nil {
		log.Printf("[EDGE] vps %d: store new port %d: %v", ep.VPSID, port, err)
		return false
	}
	if !moved { // 扫描期间节点被卸载或端口已被别处更新：不对旧快照重试
		return false
	}
	log.Printf("[EDGE] vps %d: main port moved from %d to %d", ep.VPSID, ep.Port, port)
	ep.Port = port
	return true
}

// findNodePort 并发请求端口表里其余端口的 status（协程数不超过端口表长度），返回第一个答得上来的；
// 找到后取消其余请求，全部协程退出才返回。
func findNodePort(ctx context.Context, ep EndpointInfo) (int, bool) {
	scan, cancel := context.WithTimeout(ctx, relocateTryLimit)
	defer cancel()
	results := make(chan int)
	sent := 0
	for _, p := range portsFrom(ep.Port) {
		if p == ep.Port {
			continue
		}
		try := ep
		try.Port = p
		sent++
		go func() {
			var st edgeRemoteStatus
			if err := edgeAPI(scan, try, http.MethodGet, "/admin/v1/status", nil, &st); err != nil {
				results <- 0
				return
			}
			results <- try.Port
		}()
	}
	found := 0
	for range sent {
		if p := <-results; p > 0 && found == 0 {
			found = p
			cancel()
		}
	}
	return found, found > 0
}

func (s *EndpointStore) claimRelocate(vpsID uint64, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if last, ok := s.relocated[vpsID]; ok && now.Sub(last) < relocateEvery {
		return false
	}
	if s.relocated == nil {
		s.relocated = make(map[uint64]time.Time)
	}
	s.relocated[vpsID] = now
	return true
}

func (s *EndpointStore) releaseRelocate(vpsID uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.relocated, vpsID)
}

// SetPort 只改节点的登记端口，且仅当它仍是 from 时：扫描期间节点可能已被卸载或重装，不能整条覆盖回去。
// 返回是否真的改了。
func (s *EndpointStore) SetPort(vpsID uint64, from, to int) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.items[vpsID]
	if !ok || !ep.Installed || ep.Port != from {
		return false, nil
	}
	ep.Port, ep.UpdatedAt = to, time.Now()
	s.items[vpsID] = ep
	if err := s.persistLocked(); err != nil {
		return false, err
	}
	return true, nil
}
