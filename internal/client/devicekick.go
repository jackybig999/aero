// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package client

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/quic-go/quic-go"
)

// 互踢熔断：同一用户的设备数超过上限时，服务端以 0x103 + "EDGE_DEVICE_LIMIT" 关闭最早的连接
// （api/token.md 第 7 步，用户 2026-11-11 决定，服务端行为不变）。
// 被踢的客户端若立即自动重拨，会反过来踢掉另一台设备，多台设备由此无限轮流互踢、反复闪断。
// 因此客户端收到该关闭原因后，在 Dial 入口统一拒绝一切自动重拨（引擎重连、DoH、本地代理等
// 经 SessionManager.GetSession 的自拨都会走到 Dial），直到用户手动重连（Engine.RequestStart）。

const deviceLimitCloseCode quic.ApplicationErrorCode = 0x103

// deviceLimitCloseText 是服务端关闭原因的前缀。0x103 与 HTTP/3 的 H3_STREAM_CREATION_ERROR 同值，
// 因此必须同时核对原因文本，不能只看错误码。
const deviceLimitCloseText = "EDGE_DEVICE_LIMIT"

// ErrDeviceKicked 表示本设备已被同一用户的较新设备顶替；在用户手动重连前不再自动拨号。
var ErrDeviceKicked = errors.New("device replaced by a newer device of the same user (EDGE_DEVICE_LIMIT); reconnect manually")

var deviceKicked atomic.Bool

// kickWatch 登记正在监视的连接（*quic.Conn → struct{}）。
// 连接关闭后由监视协程或 checkDeviceKick 判定原因并移出；排空中的旧会话由 forgetDeviceKick 提前移出。
var kickWatch sync.Map

// isDeviceLimitClose 判断连接关闭原因是否为服务端的“设备数超限、被较新连接顶替”。
func isDeviceLimitClose(err error) bool {
	var ae *quic.ApplicationError
	if !errors.As(err, &ae) || !ae.Remote {
		return false
	}
	return ae.ErrorCode == deviceLimitCloseCode && strings.HasPrefix(ae.ErrorMessage, deviceLimitCloseText)
}

// evaluateKick 在连接已关闭时判定原因；是设备数超限就置位熔断。
// 必须先置位、后移出登记：并发的 checkDeviceKick 在两步之间既看不到登记、熔断位又没置，会放行一次拨号。
// 重复判定是幂等的（CAS 只成功一次）。
func evaluateKick(conn *quic.Conn) {
	if _, watched := kickWatch.Load(conn); !watched {
		return
	}
	if isDeviceLimitClose(context.Cause(conn.Context())) && deviceKicked.CompareAndSwap(false, true) {
		log.Printf("[KICK] edge closed this device (EDGE_DEVICE_LIMIT: same user has too many devices); auto-reconnect stopped, reconnect manually")
	}
	kickWatch.Delete(conn)
}

// watchDeviceKick 登记连接并在其关闭时检查原因。协程随连接关闭而退出，数量与连接数一致。
func watchDeviceKick(conn *quic.Conn) {
	if conn == nil {
		return
	}
	kickWatch.Store(conn, struct{}{})
	go func() {
		<-conn.Context().Done()
		evaluateKick(conn)
	}()
}

// forgetDeviceKick 不再监视该连接。排空中的旧会话（切换节点后保留约 20 秒）可能被服务端按“踢最早”淘汰，
// 那是本设备自己换了新连接，不是被别的设备顶替，不能触发熔断。
func forgetDeviceKick(conn *quic.Conn) {
	if conn != nil {
		kickWatch.Delete(conn)
	}
}

// checkDeviceKick 在每次拨号前调用；熔断期间返回 ErrDeviceKicked。
// 先同步判定已关闭但监视协程尚未处理的连接：断线回调会立刻触发重拨，不能等协程调度，
// 否则重拨抢先一步，会再顶掉另一台设备。连接 ctx 一旦结束，关闭原因（cause）已经写好。
func checkDeviceKick() error {
	kickWatch.Range(func(k, _ any) bool {
		if c := k.(*quic.Conn); c.Context().Err() != nil {
			evaluateKick(c)
		}
		return true
	})
	if deviceKicked.Load() {
		return ErrDeviceKicked
	}
	return nil
}

// DeviceKicked 报告本设备是否处于被顶替后的熔断状态（供 UI 提示手动重连）。
func DeviceKicked() bool { return deviceKicked.Load() }

// ResetDeviceKick 解除熔断；只应由用户的手动启动/重连触发。
func ResetDeviceKick() { deviceKicked.Store(false) }
