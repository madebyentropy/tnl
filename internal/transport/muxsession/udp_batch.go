//go:build !darwin && !linux

package muxsession

import (
	"net"

	"golang.org/x/net/ipv4"
)

const relayBatchFlags = 0

func UDPBatchReader(*net.UDPConn) func([]ipv4.Message, int) (int, error) { return nil }
func UDPBatchWriter(*net.UDPConn) func([]ipv4.Message, int) (int, error) { return nil }
