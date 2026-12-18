package transporttest

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// HTTPS serves requests on the in-memory httptest network. borrow the raw
// connection so the client's own TLS policy verifies the fixture certificate.
func HTTPS(t *testing.T, handler http.Handler, certificate tls.Certificate) *http.Client {
	t.Helper()
	server := httptest.NewTestServer(t, handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	base := server.Client().Transport.(*http.Transport)
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: base.TLSClientConfig.RootCAs},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := base.DialTLSContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return conn.(*tls.Conn).NetConn(), nil
		},
	}}
	t.Cleanup(client.CloseIdleConnections)
	return client
}
