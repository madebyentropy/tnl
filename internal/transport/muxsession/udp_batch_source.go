//go:build linux || darwin

package muxsession

import "net"

type udpSources struct {
	sources    [DatagramBurst]*net.UDPAddr
	nextSource int
}

// the ICE and relay dispatchers consume non-QUIC addresses by value.
// never lend cached storage to quic-go or mutate a previous result when
// a port change evicts its entry.
func (b *udpSources) source(ip [4]byte, port int, wire []byte) *net.UDPAddr {
	local := len(wire) != 0 && wire[0]&0xc0 == 0
	if local {
		for _, addr := range b.sources {
			if addr != nil && addr.Port == port && [4]byte(addr.IP.To4()) == ip {
				return addr
			}
		}
	}
	addr := &net.UDPAddr{IP: net.IPv4(ip[0], ip[1], ip[2], ip[3]), Port: port}
	if local {
		b.sources[b.nextSource] = addr
		b.nextSource = (b.nextSource + 1) % len(b.sources)
	}
	return addr
}
