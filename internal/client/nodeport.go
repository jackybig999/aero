// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 节点端口记忆（ADR-0005、ADR-0034）：订阅不带端口，客户端先用缺省 443，不通就按端口表试；确认下来的节点
// 主端口按主机名存盘，下次直接用。节点在整张端口表上都收 UDP，只有主端口收 TCP，所以 QUIC 拨通后以 TCP 为准
// （否则 443 只要慢一拍，别的端口胜出就会被记住）：胜出端口的 TCP 不通，就按端口表逐个试。
// 记录里只有非 443 的端口表内端口。
const (
	nodePortsFile      = "node_ports.json"
	nodePortTCPTimeout = 2 * time.Second // 每个端口；估算，未实测
)

var (
	nodePortsMu    sync.Mutex
	nodePortChecks = map[string]bool{} // 正在确认的主机，每个主机同时最多一个协程
)

func loadNodePortsLocked() map[string]int {
	ports := map[string]int{}
	b, err := os.ReadFile(filepath.Join(GetDataDir(), nodePortsFile))
	if err != nil {
		return ports // 没有记录（或读不了）就按缺省端口试，拨通后重写
	}
	if err := json.Unmarshal(b, &ports); err != nil {
		log.Printf("[PORT] ignoring unreadable %s: %v", nodePortsFile, err)
		return map[string]int{}
	}
	if ports == nil { // 文件内容是 null
		ports = map[string]int{}
	}
	return ports
}

func rememberedPort(host string) int {
	nodePortsMu.Lock()
	defer nodePortsMu.Unlock()
	return loadNodePortsLocked()[strings.ToLower(host)]
}

// checkNodePort 在 QUIC 拨通后异步确认并记录节点主端口；缺省 443 且本来就没有记录时什么都不做。
func checkNodePort(addr string, remote net.Addr, port int) {
	udp, ok := remote.(*net.UDPAddr)
	host, _, err := net.SplitHostPort(addr)
	if !ok || err != nil || host == "" || !isNodeTablePort(port) {
		return
	}
	host = strings.ToLower(host)
	if port == subDefaultPort && rememberedPort(host) == 0 {
		return
	}
	nodePortsMu.Lock()
	busy := nodePortChecks[host]
	nodePortChecks[host] = true
	nodePortsMu.Unlock()
	if busy {
		return
	}
	go func() {
		defer func() {
			nodePortsMu.Lock()
			delete(nodePortChecks, host)
			nodePortsMu.Unlock()
		}()
		confirmNodePort(context.Background(), host, udp.IP, port)
	}()
}

// confirmNodePort 找节点主端口并记录：先试 QUIC 胜出的 won，再按端口表试，443 放最后（节点让出 443 时，那上面
// 多半是别的网站）。只做 TCP 建连，不做 TLS 握手，不暴露节点域名。一个都连不上时（TCP 被挡）保留原记录。
func confirmNodePort(ctx context.Context, host string, ip net.IP, won int) {
	candidates := append([]int{won}, StandardCandidatePorts...)
	candidates = append(candidates, subDefaultPort)
	for i, port := range candidates {
		if i > 0 && port == won {
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, nodePortTCPTimeout)
		conn, err := DialPhysicalDirect(dctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
		cancel()
		if err == nil {
			_ = conn.Close()
			rememberNodePort(net.JoinHostPort(host, "0"), port)
			return
		}
	}
}

func isNodeTablePort(p int) bool {
	return p == subDefaultPort || slices.Contains(StandardCandidatePorts, p)
}

// rememberNodePort 写入 addr（host:port，只用其中的主机名）的节点主端口；port 为 443 时删除记录。
func rememberNodePort(addr string, port int) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" || !isNodeTablePort(port) {
		return
	}
	host = strings.ToLower(host)
	nodePortsMu.Lock()
	defer nodePortsMu.Unlock()
	ports := loadNodePortsLocked()
	if port == subDefaultPort {
		if _, ok := ports[host]; !ok {
			return
		}
		delete(ports, host)
	} else {
		if ports[host] == port {
			return
		}
		ports[host] = port
	}
	b, err := json.Marshal(ports)
	if err == nil {
		err = writeGeoFileAtomic(GetDataDir(), nodePortsFile, b, 0o600)
	}
	if err != nil {
		log.Printf("[PORT] cannot save %s: %v", nodePortsFile, err)
	}
}

// withRememberedPort 把缺省端口的节点地址换成记住的端口，并相应调整候选端口。订阅明确给了别的端口时照订阅的来。
func withRememberedPort(addr string, alts []int) (string, []int) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || portStr != strconv.Itoa(subDefaultPort) {
		return addr, alts
	}
	port := rememberedPort(host)
	if !slices.Contains(StandardCandidatePorts, port) {
		return addr, alts
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), portsAfterHop(subDefaultPort, alts, port)
}

// portsAfterHop 返回主端口从 prev 换成 actual 后的候选端口：原主端口和原候选里除 actual 外的全部，
// 节点换回去时仍试得到。
func portsAfterHop(prev int, alts []int, actual int) []int {
	out := make([]int, 0, len(alts)+1)
	for _, p := range append([]int{prev}, alts...) {
		if p > 0 && p != actual && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}
