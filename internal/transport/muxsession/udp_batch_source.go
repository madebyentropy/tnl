//go:build linux || darwin

package muxsession

import (
	"net"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type udpSources struct {
	sources    [DatagramBurst]*net.UDPAddr
	nextSource int
}

// the relay dispatcher only reads an address to obtain its AddrPort.
// cache immutable addresses for those records alone. a port change must
// never mutate a previous result, even when it evicts that cache entry.
func (b *udpSources) source(ip [4]byte, port int, wire []byte) *net.UDPAddr {
	_, relay := tunnelv1.RelayUDPHandle(wire)
	if relay {
		for _, addr := range b.sources {
			if addr != nil && addr.Port == port && [4]byte(addr.IP.To4()) == ip {
				return addr
			}
		}
	}
	addr := &net.UDPAddr{IP: net.IPv4(ip[0], ip[1], ip[2], ip[3]), Port: port}
	if relay {
		b.sources[b.nextSource] = addr
		b.nextSource = (b.nextSource + 1) % len(b.sources)
	}
	return addr
}
