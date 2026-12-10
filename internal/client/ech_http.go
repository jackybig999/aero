// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"sync"
)

// 数据面之外的两条请求（订阅刷新、直连名单）是普通 TCP 上的 TLS，SNI 原本是节点域名的明文。
// 订阅里有该节点的 ECH 配置时，这两条请求也带上同一份配置，节点域名不再明文出现；
// 被拒时的处理与数据面（Dial）完全一致：只接受外层名与订阅配置相同的 retry 配置、只重试一次、绝不回退明文 SNI。
//
// 第一次拉订阅时还没有任何节点的 ECH 配置，无法加密——这是“订阅取件地址是节点域名”带来的固有泄漏，
// 要消除它需要让订阅取件地址指向与节点无关的域名（中台域名）。

var knownECH struct {
	mu sync.RWMutex
	m  map[string][]byte // 节点主机名（小写、无端口）→ 订阅里的 ECHConfigList
}

// setKnownECHConfigs 用订阅里的 ECH 配置（键为节点地址 host[:port]）整体替换登记表；传 nil 清空。
func setKnownECHConfigs(byAddress map[string][]byte) {
	m := make(map[string][]byte, len(byAddress))
	for addr, list := range byAddress {
		if len(list) > 0 {
			m[echOverrideKey(addr)] = append([]byte(nil), list...)
		}
	}
	knownECH.mu.Lock()
	knownECH.m = m
	knownECH.mu.Unlock()
}

// knownECHFor 返回订阅里该主机的 ECH 配置；没有返回 nil。
func knownECHFor(host string) []byte {
	knownECH.mu.RLock()
	defer knownECH.mu.RUnlock()
	return knownECH.m[echOverrideKey(host)]
}

// doWithKnownECH 按主机名在登记表里找配置后调用 doWithECH（订阅刷新用：请求只知道 URL 主机）。
func doWithKnownECH(host string, do func(list []byte) (*http.Response, error)) (*http.Response, error) {
	return doWithECH(echOverrideKey(host), knownECHFor(host), do)
}

// doWithECH 发一次 HTTP 请求：base 是订阅里该节点的 ECH 配置，非空时 do 收到的 list 非空，应把它设进 TLS 配置的
// EncryptedClientHelloConfigList（并且不要使用会话缓存）；base 为空时 list 为 nil，行为与以前完全一致。
// key 是与 Dial 相同的节点主机名（echOverrideKey(节点地址)），用于共用 echOverrides。
// ECH 被拒且服务端给了可信的 retry 配置时，用它再调用一次 do，并记住映射。
//
// 调用方应直接用节点地址（订阅里 ECHConfigs 的键）取 base，而不是按 URL 主机去查：两者的主机部分可以不同
// （例如 Address 是 IP、Host 是域名），按主机查不到就会不带 ECH，以明文 SNI 发出节点名。
func doWithECH(key string, base []byte, do func(list []byte) (*http.Response, error)) (*http.Response, error) {
	if len(base) == 0 {
		return do(nil)
	}
	list := base
	if o, ok := echOverrides.lookup(key, base); ok {
		list = o
	}
	resp, err := do(list)
	if err == nil {
		return resp, nil
	}
	var rej *tls.ECHRejectionError
	if !errors.As(err, &rej) {
		return nil, err
	}
	retry := acceptableRetryECH(base, rej.RetryConfigList)
	if retry == nil || !shouldRetryECH(list, retry) {
		return nil, err
	}
	resp, err2 := do(retry)
	if err2 != nil {
		return nil, fmt.Errorf("retry with the ECH config provided by the server failed: %w", err2)
	}
	echOverrides.remember(key, base, retry)
	return resp, nil
}
