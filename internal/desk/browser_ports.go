// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

// 浏览器模块（文件名前缀 browser_，见 ADR-0020“模块布局”）与 desk 其余部分之间的边界：
// 模块需要外部提供的一切都经 browserPorts 注入，模块里不得引用 desk 其他文件声明的标识符；
// desk 其余部分只能调用 browser_api.go 里的门面。边界由 browser_boundary_test.go 检查。

// browserPorts 是浏览器模块对外部的全部依赖，由 desk 装配时填入。字段为 nil 时模块按各字段说明降级。
type browserPorts struct {
	// AeroProxyAddr 返回本机 Aero 客户端常驻代理的 host:port；空串表示不可用。
	// 为 nil 或返回空串时，出站模式 aero 在启动环境时报错（fail-closed），不回落直连。
	AeroProxyAddr func() string

	// Logf 写一行日志；为 nil 时丢弃。不得在日志里输出代理密码等凭据。
	Logf func(format string, args ...any)
}

// logf 经注入的日志函数写一行；未注入时丢弃。
func (p *browserPorts) logf(format string, args ...any) {
	if p == nil || p.Logf == nil {
		return
	}
	p.Logf(format, args...)
}

// aeroProxyAddr 返回 Aero 常驻代理地址；未注入或不可用时返回空串。
func (p *browserPorts) aeroProxyAddr() string {
	if p == nil || p.AeroProxyAddr == nil {
		return ""
	}
	return p.AeroProxyAddr()
}
