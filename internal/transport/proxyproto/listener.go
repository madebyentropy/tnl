package proxyproto

import (
	"net"
	"net/netip"
	"time"

	proxy "github.com/pires/go-proxyproto"
)

// RequireV2 reads the header in the connection goroutine, before TLS. only
// the separate redirect/readiness port accepts addressless NLB health checks.
func RequireV2(listener net.Listener, trusted []netip.Prefix, health bool) net.Listener {
	return &proxy.Listener{
		Listener: listener, ReadHeaderTimeout: 5 * time.Second,
		ConnPolicy: func(connection proxy.ConnPolicyOptions) (proxy.Policy, error) {
			if !Trusted(connection.Upstream, trusted) {
				return proxy.REJECT, proxy.ErrInvalidUpstream
			}
			return proxy.REQUIRE, nil
		},
		ValidateHeader: func(header *proxy.Header) error {
			if header.Version != 2 {
				return protocolError(ErrorUnsupportedVersion)
			}
			if health {
				return nil
			}
			if header.Command != proxy.PROXY {
				return protocolError(ErrorUnsupportedCommand)
			}
			source, destination, ok := header.TCPAddrs()
			if !ok {
				return protocolError(ErrorUnsupportedTransport)
			}
			if _, ok := headerFromTCP(byte(header.TransportProtocol), source, destination); !ok {
				return protocolError(ErrorInvalidAddress)
			}
			return nil
		},
	}
}
