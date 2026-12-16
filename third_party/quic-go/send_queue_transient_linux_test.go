//go:build linux

package quic

import "golang.org/x/sys/unix"

var platformNoBufsErr error = unix.ENOBUFS
