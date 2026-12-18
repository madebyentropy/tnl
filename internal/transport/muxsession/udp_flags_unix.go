//go:build unix

package muxsession

import "golang.org/x/sys/unix"

const udpTruncated = unix.MSG_TRUNC | unix.MSG_CTRUNC
