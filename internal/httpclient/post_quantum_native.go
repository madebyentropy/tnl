//go:build !js

package httpclient

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/security/tlspolicy"
)

// PostQuantum clones the client's native HTTP transport before requiring
// verified, fresh hybrid TLS. callers retain their roots, client certificates,
// network dialer, timeouts and client state, but cannot override TLS setup or
// silently substitute an opaque transport. requests never follow redirects.
func PostQuantum(client *http.Client) (*http.Client, error) {
	result := NoRedirects(client)
	base := result.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	if owned, ok := base.(*policyTransport); ok {
		result.Transport = owned
		return result, nil
	}
	transport, ok := base.(*http.Transport)
	if !ok || transport == nil {
		return nil, &TransportError{Code: "native_transport_required"}
	}
	//lint:ignore SA1019 reject the deprecated override too, rather than leaving a TLS bypass.
	if transport.DialTLS != nil || transport.DialTLSContext != nil {
		return nil, &TransportError{Code: "tls_dial_override_forbidden"}
	}
	if transport.TLSClientConfig != nil && transport.TLSClientConfig.InsecureSkipVerify {
		return nil, &TransportError{Code: "certificate_verification_required"}
	}
	transport = transport.Clone()
	transport.TLSClientConfig = tlspolicy.RequirePostQuantum(transport.TLSClientConfig)
	// let net/http own ALPN and its standard HTTP/2 implementation rather than
	// inheriting arbitrary TLS protocol handlers from another connection pool.
	transport.TLSNextProto = nil
	if transport.IdleConnTimeout == 0 {
		// a caller's zero-value transport must not leave a cloned pool alive
		// without an idle deadline after its API client is no longer used.
		transport.IdleConnTimeout = 90 * time.Second
	}
	dial := transport.DialContext
	if dial == nil {
		//lint:ignore SA1019 preserve legacy network dialing underneath the required TLS handshake.
		if transport.Dial != nil {
			//lint:ignore SA1019 preserve the caller's legacy dialer without mutating its transport.
			legacy := transport.Dial
			dial = func(_ context.Context, network, address string) (net.Conn, error) {
				return legacy(network, address)
			}
		} else {
			dial = (&net.Dialer{}).DialContext
		}
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		connection, err := dial(ctx, network, address)
		if err != nil {
			return connection, err
		}
		// localhost must actually connect locally. this also fences a local
		// plaintext proxy before CONNECT or proxy credentials can leave.
		if naming.IsLoopbackHTTP("http://" + address) {
			if _, local := connection.RemoteAddr().(*net.UnixAddr); !local {
				peer, err := netip.ParseAddrPort(connection.RemoteAddr().String())
				if err != nil || !peer.Addr().Unmap().IsLoopback() {
					_ = connection.Close()
					return nil, &TransportError{Code: "remote_loopback_peer_forbidden"}
				}
			}
		}
		return connection, nil
	}
	if proxy := transport.Proxy; proxy != nil {
		transport.Proxy = func(request *http.Request) (*url.URL, error) {
			address, err := proxy(request)
			if address == nil || err != nil {
				return address, err
			}
			if address.Scheme != "https" && !loopbackProxy(address) ||
				request.URL.Scheme == "http" && !loopbackProxy(address) {
				return nil, &TransportError{Code: "verified_proxy_tls_required"}
			}
			return address, nil
		}
	}
	result.Transport = &policyTransport{next: transport, closeIdle: transport.CloseIdleConnections}
	return result, nil
}

func loopbackProxy(address *url.URL) bool {
	switch address.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return false
	}
	copy := *address
	// proxy userinfo is sent only after the proxy's transport passes policy.
	copy.User = nil
	copy.Scheme = "http"
	return naming.IsLoopbackHTTP(copy.String())
}
