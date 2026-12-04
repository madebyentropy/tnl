//go:build js && wasm

package httpclient

import "net/http"

// PostQuantum retains platform-owned fetch in portable builds. the platform
// owns TLS; strict control and accounts listeners must reject classical hosts.
// a TLS config in Go cannot add a missing group to a browser or Worker.
func PostQuantum(client *http.Client) (*http.Client, error) {
	result := NoRedirects(client)
	base := result.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	if _, ok := base.(*policyTransport); ok {
		result.Transport = base
		return result, nil
	}
	result.Transport = &policyTransport{next: base, closeIdle: func() {}}
	return result, nil
}
