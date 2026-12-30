// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"net/http"
	"slices"
	"strings"
)

// CONNECT-IP 会话（api/dataplane.md §4.1）：同一条 QUIC 连接上最多一条会话，IP 包经 QUIC DATAGRAM 承载。
// 场景类别只剩 default（ADR-0028 修订 1）；Aero-Class、token 的 classes 与响应头 Aero-Transport 保持原语义。

const (
	classDefault = "default"

	headerClass     = "Aero-Class"
	headerTransport = "Aero-Transport"

	// 切自 10.88.0.0/16：NAT、TUN 地址与宿主还原逻辑（nat_linux.go）按 /16 处理（ADR-0012）。
	edgeDefaultPoolCIDR = "10.88.0.0/17"

	transportDatagram = "datagram" // 写入响应头 Aero-Transport
)

// parseConnectIPClass 检查请求头 Aero-Class：缺省或 default 放行；其他情况（多个值、空值、未实现的类别）
// 返回 400 并写好响应。
func parseConnectIPClass(w http.ResponseWriter, r *http.Request) bool {
	vals := r.Header.Values(headerClass)
	if len(vals) == 0 || (len(vals) == 1 && strings.TrimSpace(vals[0]) == vals[0] && vals[0] == classDefault) {
		return true
	}
	rejectUnsupportedClass(w)
	return false
}

// classAllowedByClaims 判定本次请求的 token 是否授权 class。claims 为 nil 表示不透明 token
// （过渡期，没有 classes 声明）或出口跳间凭证，授权全部已实现类别；签名 token 必须在 classes 里列出该类别
// （classes 为空的签名 token 在验签阶段已被拒绝，token.go claimsWellFormed）。
func classAllowedByClaims(claims *TokenClaims, class string) bool {
	if claims == nil {
		return true
	}
	return slices.Contains(claims.Classes, class)
}

// rejectUnsupportedClass 返回 400：Aero-Class 取值无效或未实现。
func rejectUnsupportedClass(w http.ResponseWriter) {
	w.Header().Set("Proxy-Status", `aero; error=unsupported_class; details="EDGE_UNSUPPORTED_CLASS"`)
	w.WriteHeader(http.StatusBadRequest)
}

// rejectClassNotAllowed 返回 403：token 未授权该类别。
func rejectClassNotAllowed(w http.ResponseWriter) {
	w.Header().Set("Proxy-Status", `aero; error=class_not_allowed; details="EDGE_CLASS_NOT_ALLOWED"`)
	w.WriteHeader(http.StatusForbidden)
}
