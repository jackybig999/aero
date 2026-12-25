//go:build windows

package udp

import (
	"errors"

	"golang.org/x/sys/windows"
)

// IsTransientSendErr：系统发送缓冲暂时用尽（AERO 补丁）。只丢这一个包，不拆连接。
func IsTransientSendErr(err error) bool { return errors.Is(err, windows.WSAENOBUFS) }
