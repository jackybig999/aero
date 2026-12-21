// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"strings"
)

// 旧配置键 warp_proxy / warp_all 的兼容别名（ADR-0033 §3.2，至少保留一个版本）。
// 服务端拨号代码不认识 WARP：这里只是把旧键翻译成出站配置（egress_config.go 的 LegacyEgress）。
// tests/egressguard（A5 起）把本文件列入“允许出现 warp 标识”的白名单，其他拨号相关文件不得出现。

type legacyEgressKeys struct {
	proxy string
	all   bool
}

func (g *DialGuard) legacyKeys() (string, bool) {
	k := g.legacy.Load()
	if k == nil {
		return "", false
	}
	return k.proxy, k.all
}

// SetWarpProxy 设置旧键 warp_proxy/warp_all（Deprecated：兼容别名）。只有“回环 IP:端口 且 all=true”才是接管，
// 其余（旧“仅 AI”、空、非回环）按关闭处理；egress.json 存在且有效时以文件为准，本调用不影响拨号。
func (g *DialGuard) SetWarpProxy(proxyAddr string, warpAll ...bool) {
	if g == nil {
		return
	}
	all := true
	if len(warpAll) > 0 {
		all = warpAll[0]
	}
	g.legacy.Store(&legacyEgressKeys{proxy: strings.TrimSpace(proxyAddr), all: all})
	g.store.Reload()
}

// GetWarpStatus 返回旧接口形状的状态（Deprecated：兼容别名）：代理地址、是否接管、是否配置了代理出站、是否健康。
func (g *DialGuard) GetWarpStatus() (proxy string, all bool, enabled bool, healthy bool) {
	if g == nil {
		return "", false, false, false
	}
	st := g.router.Status()
	for _, ob := range st.Outbounds {
		if ob.Type == egressTypeSocks {
			proxy, enabled = socksAddr(ob), true
			break
		}
	}
	if !enabled {
		return "", false, false, false
	}
	fin := EgressOutbound{}
	for _, ob := range st.Outbounds {
		if ob.Tag == st.Final {
			fin = ob
		}
	}
	return proxy, fin.Type == egressTypeSocks, true, st.Healthy
}
