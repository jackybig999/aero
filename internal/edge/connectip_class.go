// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	connectip "github.com/quic-go/connect-ip-go"
)

// CONNECT-IP 场景会话（ADR-0017、api/dataplane.md §4.1）：同一条 QUIC 连接上，每个类别最多一条会话，
// 类别决定地址子网与 IP 包的承载方式。

const (
	classDefault = "default"
	classAI      = "ai"

	headerClass     = "Aero-Class"
	headerTransport = "Aero-Transport"

	// ADR-0023：同一连接上 ai 类可开多条 capsule 会话，请求头给出会话序号（十进制，缺省 0）。
	headerClassIndex = "Aero-Class-Index"
	// defaultRSessions 是节点允许的 ai 类会话数默认值：1 即与旧行为相同。ADR-0023 提议的 4 是产品默认值变更，
	// 要等配置项接上、S3 实验确定 N 之后由用户决定，此前升级不改变任何节点的行为。
	defaultRSessions = 1

	// 两个子网都切自 10.88.0.0/16：NAT、TUN 地址与宿主还原逻辑（nat_linux.go）不需要改动（ADR-0012）。
	edgeDefaultPoolCIDR = "10.88.0.0/17"
	edgeAIPoolCIDR      = "10.88.128.0/17"

	transportDatagram = "datagram"
	transportCapsule  = "capsule"
)

// connectIPClass 描述一个已实现的类别。
type connectIPClass struct {
	name      string
	mode      connectip.DataMode
	transport string // 写入响应头 Aero-Transport
}

var connectIPClasses = map[string]connectIPClass{
	classDefault: {classDefault, connectip.DataModeDatagram, transportDatagram},
	classAI:      {classAI, connectip.DataModeCapsule, transportCapsule},
}

// supportedTransports 是本节点支持的传输方式，写入订阅的 transports 字段（C5）。
func supportedTransports() []string { return []string{transportDatagram, transportCapsule} }

// parseConnectIPClass 读取请求头 Aero-Class。缺省为 default（旧客户端不发该头）；
// 出现多个值、空值、未实现的类别（含保留值 browser、game）一律返回 400 并写好响应。
func parseConnectIPClass(w http.ResponseWriter, r *http.Request) (connectIPClass, bool) {
	vals := r.Header.Values(headerClass)
	if len(vals) == 0 {
		return connectIPClasses[classDefault], true
	}
	if len(vals) > 1 || strings.TrimSpace(vals[0]) != vals[0] {
		rejectUnsupportedClass(w)
		return connectIPClass{}, false
	}
	c, ok := connectIPClasses[vals[0]]
	if !ok {
		rejectUnsupportedClass(w)
		return connectIPClass{}, false
	}
	return c, true
}

// parseClassIndex 读取请求头 Aero-Class-Index（ADR-0023）：缺省为 0（旧客户端不发）；
// 只对 ai 类有效；只接受不带前导零的十进制数，且小于 max（节点的会话数上限）；
// 出现多个值、非法取值、越界、其他类别带该头一律返回 400 并写好响应。
func parseClassIndex(w http.ResponseWriter, r *http.Request, class string, max int) (int, bool) {
	vals := r.Header.Values(headerClassIndex)
	if len(vals) == 0 {
		return 0, true
	}
	if class != classAI || len(vals) > 1 {
		rejectUnsupportedClassIndex(w)
		return 0, false
	}
	v := vals[0]
	if v == "" || len(v) > 3 || (len(v) > 1 && v[0] == '0') {
		rejectUnsupportedClassIndex(w)
		return 0, false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			rejectUnsupportedClassIndex(w)
			return 0, false
		}
	}
	n, err := strconv.Atoi(v)
	if err != nil || n >= max {
		rejectUnsupportedClassIndex(w)
		return 0, false
	}
	return n, true
}

// classSlot 返回会话在同一 QUIC 连接上的唯一槽位键：第 0 条就是类别名（与旧行为一致），其余为 "类别#序号"。
func classSlot(class string, idx int) string {
	if idx == 0 {
		return class
	}
	return class + "#" + strconv.Itoa(idx)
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

// rejectUnsupportedClass 返回 400：Aero-Class 取值无效或为保留值。
func rejectUnsupportedClass(w http.ResponseWriter) {
	w.Header().Set("Proxy-Status", `aero; error=unsupported_class; details="EDGE_UNSUPPORTED_CLASS"`)
	w.WriteHeader(http.StatusBadRequest)
}

// rejectUnsupportedClassIndex 返回 400：Aero-Class-Index 取值无效、越界，或用在了 ai 以外的类别上。
func rejectUnsupportedClassIndex(w http.ResponseWriter) {
	w.Header().Set("Proxy-Status", `aero; error=unsupported_class_index; details="EDGE_UNSUPPORTED_CLASS"`)
	w.WriteHeader(http.StatusBadRequest)
}

// rejectClassNotAllowed 返回 403：token 未授权该类别。
func rejectClassNotAllowed(w http.ResponseWriter) {
	w.Header().Set("Proxy-Status", `aero; error=class_not_allowed; details="EDGE_CLASS_NOT_ALLOWED"`)
	w.WriteHeader(http.StatusForbidden)
}

// poolForClass 返回类别对应的地址池；未配置时返回 nil。
func (s *QUICServer) poolForClass(class string) *IPPool {
	switch class {
	case classDefault:
		return s.ipPool
	case classAI:
		return s.aiPool
	}
	return nil
}

// connectIPRSessions 返回本节点允许的 ai 类会话数（ADR-0023）；未设置时取默认值。
func (s *QUICServer) connectIPRSessions() int {
	if s.rSessions > 0 {
		return s.rSessions
	}
	return defaultRSessions
}
