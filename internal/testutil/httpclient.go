package testutil

import (
	"net/http"
	"testing"

	"github.com/madebyentropy/tnl/internal/httpclient"
)

// HTTPClient installs an explicit test double at the response boundary. it does
// not qualify TLS: transport and credential-boundary tests must use real sockets.
func HTTPClient(t testing.TB, double http.RoundTripper) *http.Client {
	t.Helper()
	client, err := httpclient.WithMiddleware(nil, func(http.RoundTripper) http.RoundTripper {
		return double
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}
