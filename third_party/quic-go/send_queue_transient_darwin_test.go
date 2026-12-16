//go:build darwin

package quic

import "golang.org/x/sys/unix"

var platformNoBufsErr error = unix.ENOBUFS
