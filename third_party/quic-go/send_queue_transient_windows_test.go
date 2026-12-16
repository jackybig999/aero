//go:build windows

package quic

import "golang.org/x/sys/windows"

var platformNoBufsErr error = windows.WSAENOBUFS
