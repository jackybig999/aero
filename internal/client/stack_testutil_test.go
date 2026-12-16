// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

// currentConn 返回数据泵当前使用的连接（测试用：确认重连后换成了新连接）。
func (e *StackEngine) currentConn() IPPacketConn {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.conn
}
