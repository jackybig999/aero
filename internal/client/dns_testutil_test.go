// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"encoding/binary"
	"net"
)

// 以下两个函数生产代码不再使用（DNS 应答的解析在转发路径中另有实现），只给测试用，因此放在测试文件里。

// parseFirstIPv4FromDNSResponse 按 RFC 1035 标准解析 DNS 应答中的首个 A 记录
// 健壮处理普通标签、0xC0 压缩指针、CNAME 别名链，安全忽略 EDNS0 OPT 伪记录，100% 防越界与死循环
func parseFirstIPv4FromDNSResponse(resp []byte) net.IP {
	if len(resp) < 12 {
		return nil
	}
	ancount := binary.BigEndian.Uint16(resp[6:8])
	if ancount == 0 {
		return nil
	}
	qdcount := binary.BigEndian.Uint16(resp[4:6])

	offset := 12
	// 安全跳过所有 Question 记录
	for i := 0; i < int(qdcount); i++ {
		var ok bool
		offset, ok = skipDNSName(resp, offset)
		if !ok {
			return nil
		}
		offset += 4 // QTYPE(2) + QCLASS(2)
		if offset > len(resp) {
			return nil
		}
	}

	// 遍历 Answer 记录寻找首个有效 Type A 记录
	for i := 0; i < int(ancount); i++ {
		var ok bool
		offset, ok = skipDNSName(resp, offset)
		if !ok {
			return nil
		}
		if offset+10 > len(resp) {
			return nil
		}
		rtype := binary.BigEndian.Uint16(resp[offset : offset+2])
		rclass := binary.BigEndian.Uint16(resp[offset+2 : offset+4])
		// ttl := binary.BigEndian.Uint32(resp[offset+4 : offset+8])
		rdlen := int(binary.BigEndian.Uint16(resp[offset+8 : offset+10]))
		offset += 10
		if offset+rdlen > len(resp) {
			return nil
		}
		// Type A = 0x0001, Class IN = 0x0001, rdlen = 4
		if rtype == 0x0001 && rclass == 0x0001 && rdlen == 4 {
			ip := make(net.IP, 4)
			copy(ip, resp[offset:offset+4])
			return ip
		}
		offset += rdlen
	}
	return nil
}

// extractFirstIPv4FromResponse 从 DNS wire 响应报文中解析第一条 A 记录的 IPv4 地址
func extractFirstIPv4FromResponse(resp []byte) net.IP {
	return parseFirstIPv4FromDNSResponse(resp)
}
