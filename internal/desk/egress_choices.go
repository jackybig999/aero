// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"sort"
	"strings"
	"time"
)

// “常用出口”：把可选的出口自动汇总成一张清单，使用方（环境弹窗等）选一下就把设置复制过去，不必手填。
// 来源全部自动，且三类分开：Aero 常驻端口（group=aero）、本机代理工具（group=tools，含系统代理设置里的本地代理，见 localproxy.go）、
// 用户用过的住宅 IP（group=residential，连同当时的链式上一跳）；另有直连（group=host）。界面按 group 分别渲染，互不混在一起。
// 这是“复制”而不是“引用”：选中后各使用方的设置彼此独立，改一处不影响别处。

// EgressChoice 是清单里的一项。ID 稳定（同一出口多次查询 ID 不变），便于界面回显当前选择。
type EgressChoice struct {
	ID          string `json:"id"`
	Group       string `json:"group"` // aero | tools | residential | host
	Label       string `json:"label"`
	Detail      string `json:"detail,omitempty"`
	Mode        string `json:"mode"` // 对应界面的出站方式：aero | vpn | custom | direct
	SystemProxy string `json:"system_proxy,omitempty"`
	ProxyID     int64  `json:"proxy_id,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	Chain       string `json:"chain,omitempty"`
	Available   bool   `json:"available"`
	Uses        int    `json:"uses,omitempty"`   // 已有多少个环境在用这个出口
	Recent      bool   `json:"recent,omitempty"` // 最近一次新建/更新的环境用的就是它（新建环境时默认预选）
}

// ListEgressChoices 汇总常用出口。扫描本机代理工具会起几个子进程并探测端口，调用方应在后台线程调用。
func (s *AppService) ListEgressChoices(ctx context.Context) []EgressChoice {
	var out []EgressChoice

	aeroAddr := MixedProxyAddr()
	aeroOK := false
	if c, err := net.DialTimeout("tcp", aeroAddr, 400*time.Millisecond); err == nil {
		_ = c.Close() // 只探测端口
		aeroOK = true
	}
	out = append(out, EgressChoice{ID: "aero", Group: "aero", Label: "Aero 代理", Detail: aeroAddr + map[bool]string{true: "（在线）", false: "（未监听）"}[aeroOK], Mode: BrowserEgressAero, Available: aeroOK})

	for _, p := range ScanLocalProxyEndpoints(ctx, s.SysProxyDetector) {
		out = append(out, EgressChoice{
			ID: "tool:" + p.URL, Group: "tools", Label: p.Label, Detail: strings.ToUpper(p.Scheme),
			Mode: BrowserEgressSystem, SystemProxy: p.URL, Available: true,
		})
	}

	out = append(out, s.residentialChoices()...)

	out = append(out, EgressChoice{ID: "direct", Group: "host", Label: "直连", Detail: "不经代理，暴露本机出口 IP", Mode: BrowserEgressDirect, Available: true})
	return out
}

// residentialChoices 从已保存的代理与现有环境里自动生成住宅 IP 出口：每个“代理 × 链式上一跳”一项，并标出最近使用的。
func (s *AppService) residentialChoices() []EgressChoice {
	type use struct {
		n      int
		recent int64 // 环境 id，越大越新
	}
	uses := map[string]*use{}
	var latestID int64
	var latestKey string
	rows, err := s.DB.Query(`SELECT id, proxy_id, fingerprint_config FROM profiles WHERE proxy_id > 0`)
	if err == nil {
		for rows.Next() {
			var id, proxyID int64
			var fpJSON string
			if rows.Scan(&id, &proxyID, &fpJSON) != nil {
				continue
			}
			var fp FingerprintConfig
			_ = json.Unmarshal([]byte(fpJSON), &fp)
			if m, merr := effectiveEgressMode(&fp, proxyID); merr != nil || m != BrowserEgressCustom {
				continue
			}
			key := fmt.Sprintf("%d|%s", proxyID, fp.EffectiveChain())
			u := uses[key]
			if u == nil {
				u = &use{}
				uses[key] = u
			}
			u.n++
			if id > u.recent {
				u.recent = id
			}
			if id > latestID {
				latestID, latestKey = id, key
			}
		}
		if err := rows.Err(); err != nil { // 迭代中途出错：已读到的照用，但要留下记录
			log.Printf("[WARN] 读取环境出口清单中断: %v", err)
		}
		_ = rows.Close() // 读完即关；关闭失败不影响结果
	}

	// 已保存但没有任何环境在用的代理也列出（链式为空）。
	prows, err := s.DB.Query(`SELECT id, protocol, host, port, COALESCE(username,'') FROM proxies ORDER BY id DESC`)
	if err != nil {
		return nil
	}
	defer prows.Close()
	type px struct {
		proto, host, user string
		port              int
	}
	proxies := map[int64]px{}
	var order []int64
	for prows.Next() {
		var id int64
		var p px
		if prows.Scan(&id, &p.proto, &p.host, &p.port, &p.user) == nil {
			proxies[id] = p
			order = append(order, id)
		}
	}
	if err := prows.Err(); err != nil {
		log.Printf("[WARN] 读取已保存代理清单中断: %v", err)
		return nil
	}
	for key := range uses {
		var pid int64
		fmt.Sscanf(key, "%d|", &pid)
		if _, ok := proxies[pid]; !ok {
			delete(uses, key) // 环境引用的代理行已不存在
		}
	}
	usedProxy := map[int64]bool{}
	for key := range uses {
		var pid int64
		fmt.Sscanf(key, "%d|", &pid)
		usedProxy[pid] = true
	}
	for _, id := range order {
		if !usedProxy[id] { // 已保存但没有任何环境在用
			uses[fmt.Sprintf("%d|", id)] = &use{}
		}
	}

	var out []EgressChoice
	for key, u := range uses {
		var pid int64
		fmt.Sscanf(key, "%d|", &pid)
		chain := strings.TrimPrefix(key, fmt.Sprintf("%d|", pid))
		p := proxies[pid]
		label := fmt.Sprintf("住宅 IP %s:%d", p.host, p.port)
		detail := strings.ToUpper(p.proto)
		if p.user != "" {
			detail += " · " + p.user
		}
		switch {
		case chain == BrowserChainAero:
			detail += " · 经 Aero"
		case chain == BrowserChainSystem:
			detail += " · 经系统代理"
		case strings.HasPrefix(chain, chainLocalPrefix):
			detail += " · 经 " + strings.TrimPrefix(strings.TrimPrefix(chain, chainLocalPrefix), p.proto+"://")
		}
		out = append(out, EgressChoice{
			ID: "res:" + key, Group: "residential", Label: label, Detail: detail, Mode: BrowserEgressCustom,
			ProxyID: pid, Protocol: p.proto, Chain: chain, Available: true, Uses: u.n, Recent: key == latestKey,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Recent != out[j].Recent {
			return out[i].Recent
		}
		if out[i].Uses != out[j].Uses {
			return out[i].Uses > out[j].Uses
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// proxyOwnedBy 校验代理行存在（复用已保存代理时的信任边界：前端传来的 proxy_id 不能指向不存在的行）。
func (s *AppService) proxyExists(proxyID int64) bool {
	var n int
	return proxyID > 0 && s.DB.QueryRow(`SELECT COUNT(1) FROM proxies WHERE id = ?`, proxyID).Scan(&n) == nil && n > 0
}
