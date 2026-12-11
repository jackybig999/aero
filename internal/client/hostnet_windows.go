//go:build windows

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Windows 实现（ADR-0013、ADR-0014）：wintun 网卡 + IP Helper API（winipcfg），不调用 netsh、route、
// PowerShell，不写 NRPT，不改其他网卡的 DNS。地址、路由、DNS 都挂在自有网卡的 LUID 上；
// DNS 防泄漏用 WFP 动态会话（wfp_windows.go）。网卡删除或进程终止时由系统一并清除。
//
// 网卡使用固定 GUID：Windows 按 GUID 保存接口参数，随机 GUID 每次运行都会留下一份孤儿配置。

var aeroTunGUID = windows.GUID{Data1: 0x56640e9c, Data2: 0x92ec, Data3: 0x4b63, Data4: [8]byte{0x8e, 0x27, 0x04, 0xd6, 0x91, 0xb4, 0x8c, 0x28}}

const (
	wintunTunnelType   = "AERO"
	wintunRingCapacity = 0x800000 // 8 MiB
	// wintun 关闭后立即重建会与驱动注销环形缓冲区竞争（旧实现观察到 0xC0000005），留出排空时间。
	wintunReopenSettle = 200 * time.Millisecond
)

type windowsTunHost struct {
	mu     sync.Mutex
	dev    *windowsDevice
	guard  *dnsGuard
	luid   winipcfg.LUID
	ipv4   netip.Prefix
	plan   RoutePlan
	routes []netip.Prefix
	ipv6   bool
	broken bool
	closed bool
}

func openTunHost(cfg tunHostConfig) (tunHost, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if err := ensureWintunDLL(); err != nil {
		return nil, err
	}
	dev, err := createWintunDevice(cfg.Name)
	if err != nil {
		return nil, err
	}
	h := &windowsTunHost{dev: dev, luid: winipcfg.LUID(dev.adapter.LUID())}
	if err := h.configure(cfg); err != nil {
		return nil, errors.Join(fmt.Errorf("configure %s: %w", cfg.Name, err), h.teardown())
	}
	return h, nil
}

// createWintunAdapter 调用 wintun.CreateAdapter，并把库内的 panic 兜底成错误，避免后台协程崩溃整个进程。
func createWintunAdapter(name string, guid *windows.GUID) (adapter *wintun.Adapter, err error) {
	defer func() {
		if r := recover(); r != nil {
			adapter, err = nil, fmt.Errorf("wintun panic: %v", r)
		}
	}()
	return wintun.CreateAdapter(name, wintunTunnelType, guid)
}

// createWintunDevice 新建自有网卡；同名网卡已存在（另一实例正在运行）时报错，不接管。
func createWintunDevice(name string) (*windowsDevice, error) {
	wintunLifecycleMu.Lock()
	defer wintunLifecycleMu.Unlock()
	if !lastWintunCloseTime.IsZero() {
		if wait := wintunReopenSettle - time.Since(lastWintunCloseTime); wait > 0 {
			time.Sleep(wait)
		}
	}
	guid := aeroTunGUID
	adapter, err := createWintunAdapter(name, &guid)
	if err != nil {
		hint := ""
		if !ProcessElevated() { // 创建网卡需要管理员权限：没提权时在错误里明确写出，界面据此给出对应提示
			hint = " [process is not elevated: run as Administrator]"
		}
		return nil, fmt.Errorf("create wintun adapter %s%s: %w", name, hint, err)
	}
	session, err := adapter.StartSession(wintunRingCapacity)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("start wintun session: %w", err), adapter.Close())
	}
	d := &windowsDevice{name: name, adapter: adapter, session: session}
	d.sessionOK.Store(true)
	return d, nil
}

func (h *windowsTunHost) configure(cfg tunHostConfig) error {
	// IPv4：接口 MTU 即隧道 MTU；关闭路由器发现与 DAD，避免系统在本网卡上自行配置。
	if err := h.setInterface(windows.AF_INET, cfg.MTU); err != nil {
		return fmt.Errorf("IPv4 interface: %w", err)
	}
	// IPv6：网卡刚创建时 IPv6 接口可能稍后才出现，先重试一次。仍不存在（IPv6 协议未绑定到本网卡）时，
	// ADR-0013 禁止用 netsh/注册表去改绑定，因此不能强行启用；此时若其他网卡带全局 IPv6 地址，
	// 应用的 v6 流量会绕过隧道直接发出（PROJECT_RULES:70），拒绝启动（fail-closed）；
	// 宿主确实没有任何 IPv6 时才跳过 v6 路由。
	var v6err error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			time.Sleep(300 * time.Millisecond)
		}
		if v6err = h.setInterface(windows.AF_INET6, max(cfg.MTU, minIPv6MTU)); v6err == nil || !errors.Is(v6err, windows.ERROR_NOT_FOUND) {
			break
		}
	}
	switch {
	case v6err == nil:
		h.ipv6 = true
	case errors.Is(v6err, windows.ERROR_NOT_FOUND):
		if other, ok := otherUpGlobalIPv6(h.luid); ok {
			return fmt.Errorf("%w: %s has no IPv6 but adapter %s carries a global IPv6 address", errIPv6Leak, cfg.Name, other)
		}
	default:
		return fmt.Errorf("IPv6 interface: %w", v6err)
	}
	if err := h.luid.AddIPAddress(hostAddr(cfg.IPv4)); err != nil {
		return fmt.Errorf("add address %s: %w", hostAddr(cfg.IPv4), err)
	}
	routes := h.filterFamily(tunRoutes(cfg.IPv4, cfg.Plan))
	if err := h.addRoutes(routes); err != nil {
		return err
	}
	h.ipv4, h.plan, h.routes = cfg.IPv4, cfg.Plan, routes

	// DNS（ADR-0014）：只设置本网卡自己的 DNS；其余网卡的 53 端口由 WFP 动态会话屏蔽。
	if err := h.luid.SetDNS(windows.AF_INET, []netip.Addr{cfg.DNS}, nil); err != nil {
		return fmt.Errorf("set DNS on %s: %w", cfg.Name, err)
	}
	guard, err := startDNSGuard(uint64(h.luid))
	if err != nil {
		return fmt.Errorf("DNS leak guard: %w", err)
	}
	h.guard = guard
	return nil
}

// errIPv6Leak 表示无法在 TUN 上承载 IPv6，而宿主有其他网卡带全局 IPv6 地址：继续会让 v6 流量漏出隧道。
var errIPv6Leak = errors.New("IPv6 would leak outside the tunnel")

// otherUpGlobalIPv6 找出除 skip 以外处于工作状态且带全局（非链路本地、非 ULA、非回环）IPv6 地址的网卡名（可替换：测试用）。
var otherUpGlobalIPv6 = func(skip winipcfg.LUID) (string, bool) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_INET6,
		winipcfg.GAAFlagSkipAnycast|winipcfg.GAAFlagSkipMulticast|winipcfg.GAAFlagSkipDNSServer)
	if err != nil {
		return "", false
	}
	for _, a := range adapters {
		if a.LUID == skip || a.OperStatus != winipcfg.IfOperStatusUp || a.IfType == winipcfg.IfTypeSoftwareLoopback {
			continue
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if addr, ok := netip.AddrFromSlice(u.Address.IP()); ok && addr.Is6() && addr.IsGlobalUnicast() && !addr.IsPrivate() {
				return a.FriendlyName(), true
			}
		}
	}
	return "", false
}

func (h *windowsTunHost) setInterface(family winipcfg.AddressFamily, mtu int) error {
	row, err := h.luid.IPInterface(family)
	if err != nil {
		return err
	}
	row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	row.DadTransmits = 0
	row.ManagedAddressConfigurationSupported = false
	row.OtherStatefulConfigurationSupported = false
	row.NLMTU = uint32(mtu)
	return row.Set()
}

func (h *windowsTunHost) Device() TunDevice { return h.dev }

func (h *windowsTunHost) SetIPv4(p netip.Prefix) error {
	if !p.IsValid() || !p.Addr().Is4() {
		return fmt.Errorf("tun IPv4 %v is not an IPv4 prefix", p)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.usable(); err != nil {
		return err
	}
	if p == h.ipv4 {
		return nil
	}
	err := func() error {
		if p.Addr() != h.ipv4.Addr() {
			if err := h.luid.AddIPAddress(hostAddr(p)); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
				return fmt.Errorf("add address %s: %w", hostAddr(p), err)
			}
			if err := h.luid.DeleteIPAddress(hostAddr(h.ipv4)); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
				return fmt.Errorf("delete address %s: %w", hostAddr(h.ipv4), err)
			}
		}
		return h.applyLocked(p, h.plan)
	}()
	if err != nil {
		h.broken = true
		return err
	}
	h.ipv4 = p
	return nil
}

func (h *windowsTunHost) ApplyRoutes(plan RoutePlan) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.usable(); err != nil {
		return err
	}
	if err := h.applyLocked(h.ipv4, plan); err != nil {
		h.broken = true
		return err
	}
	h.plan = plan
	return nil
}

// applyLocked 先增后删，把网卡路由调整为 ipv4 + plan 对应的集合。
func (h *windowsTunHost) applyLocked(ipv4 netip.Prefix, plan RoutePlan) error {
	want := h.filterFamily(tunRoutes(ipv4, plan))
	add, del := diffPrefixes(h.routes, want)
	start := time.Now()
	if err := h.addRoutes(add); err != nil {
		return err
	}
	for _, p := range del {
		if err := deleteRoute(h.luid, p, unspecifiedFor(p)); err != nil && !routeAbsent(err) {
			return fmt.Errorf("delete route %s: %w", p, err)
		}
	}
	h.routes = want
	if len(add)+len(del) > 0 { // 路由有变化才写日志（耗时含增与删两部分）；启动时的首次下发走 addRoutes，不经过这里
		log.Printf("[TUN] routes updated: +%d -%d (now %d) in %v", len(add), len(del), len(want), time.Since(start).Round(time.Millisecond))
	}
	return nil
}

// routeAbsent 判断删除路由返回的错误是否表示“这条路由已经不在了”。
func routeAbsent(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
}

// deleteRoute 直接按键（网卡、前缀、下一跳）删除一条路由。winipcfg 的 LUID.DeleteRoute 会先调
// GetIpForwardEntry2 查一遍再删；路由表有一万条左右时每次查询要几毫秒，直连名单更新后成千上万条的重排
// 因此要持续几十秒、占满一个核（CPU 剖析里 DeleteRoute 的耗时几乎全在这次查询上）。
// DeleteIpForwardEntry2 只需要这三个键；路由已不存在的错误码由 routeAbsent 判定，调用方忽略它（与原来一样）。
func deleteRoute(luid winipcfg.LUID, dest netip.Prefix, nextHop netip.Addr) error {
	row := &winipcfg.MibIPforwardRow2{}
	row.Init()
	row.InterfaceLUID = luid
	if err := row.DestinationPrefix.SetPrefix(dest); err != nil {
		return err
	}
	if err := row.NextHop.SetAddr(nextHop); err != nil {
		return err
	}
	return row.Delete()
}

func (h *windowsTunHost) addRoutes(ps []netip.Prefix) error {
	for _, p := range ps {
		if err := h.luid.AddRoute(p, unspecifiedFor(p), 0); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			return fmt.Errorf("add route %s: %w", p, err)
		}
	}
	return nil
}

func (h *windowsTunHost) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	h.closed = true
	return h.teardown()
}

// teardown 按依赖逆序拆除：WFP 规则 → 本网卡 DNS → 网卡（其上地址与路由由系统一并清除）。
// 清空 DNS 使正常退出不在本网卡 GUID 名下留下配置；崩溃时 WFP 规则与网卡由系统删除。
func (h *windowsTunHost) teardown() error {
	return errors.Join(
		h.guard.Close(),
		ignoreNotFound(h.luid.FlushDNS(windows.AF_INET)),
		h.dev.Close(),
	)
}

func ignoreNotFound(err error) error {
	if errors.Is(err, windows.ERROR_NOT_FOUND) {
		return nil
	}
	return err
}

func (h *windowsTunHost) usable() error {
	switch {
	case h.closed:
		return errTunHostClosed
	case h.broken:
		return errTunHostBroken
	}
	return nil
}

func (h *windowsTunHost) filterFamily(ps []netip.Prefix) []netip.Prefix {
	if h.ipv6 {
		return ps
	}
	out := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		if p.Addr().Is4() {
			out = append(out, p)
		}
	}
	return out
}

func unspecifiedFor(p netip.Prefix) netip.Addr {
	if p.Addr().Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

// systemDNSServers 只读获取处于工作状态的网卡上配置的 DNS 服务器。
func systemDNSServers() ([]netip.Addr, error) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC,
		winipcfg.GAAFlagSkipUnicast|winipcfg.GAAFlagSkipAnycast|winipcfg.GAAFlagSkipMulticast|winipcfg.GAAFlagSkipFriendlyName)
	if err != nil {
		return nil, fmt.Errorf("GetAdaptersAddresses: %w", err)
	}
	var out []netip.Addr
	for _, a := range adapters {
		if a.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		for d := a.FirstDNSServerAddress; d != nil; d = d.Next {
			if addr, ok := netip.AddrFromSlice(d.Address.IP()); ok {
				out = append(out, addr.Unmap())
			}
		}
	}
	return uniqueAddrs(out), nil
}
