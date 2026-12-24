// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package ops

import (
	"net"
	"strings"
	"time"
)

// feedFresh：节点在这段时间内拉取过账户状态，才把“管理接口有应答但不像节点”当作正常（与下发侧的自动分配同值）。
const feedFresh = 5 * time.Minute

// TokenIssuer 是中台签名密钥的公开部分：安装节点时写进节点配置，节点用它验下发签名。
type TokenIssuer interface {
	Kid() string
	PublicKeyBase64() string
}

// FeedNode 是可接收账户下发的节点；cmd/sub 转给下发组件。
type FeedNode struct {
	ID                  uint64
	Domain, FeedKeyHash string
}

// FeedNodes 返回可下发的节点：已安装、用域名访问、已配置 C4。
func (s *EndpointStore) FeedNodes() []FeedNode {
	var out []FeedNode
	for _, ep := range s.List() {
		if assignableNode(ep) {
			out = append(out, FeedNode{ID: ep.VPSID, Domain: feedNodeHost(ep.Host), FeedKeyHash: ep.FeedKeyHash})
		}
	}
	return out
}

// assignableNode：能把账户分给它的节点——已安装、用域名访问、已配置 C4（中台不推送，没配 C4 的节点收不到账户）。
func assignableNode(ep EndpointInfo) bool {
	return ep.Installed && feedNodeHost(ep.Host) != "" && ep.FeedKeyHash != ""
}

// feedNodeHost 取节点的主机名：去端口；IP 形式返回空串（账户只分给用域名访问的节点）。
func feedNodeHost(h string) string {
	h = strings.TrimSpace(h)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	if net.ParseIP(h) != nil {
		return ""
	}
	return h
}
