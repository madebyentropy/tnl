package httpclient

import (
	"net/http"

	"github.com/madebyentropy/tnl/internal/naming"
)

// TransportError rejects a transport that cannot enforce the required policy.
// codes contain no endpoint, proxy credential, or caller configuration.
type TransportError struct{ Code string }

func (e *TransportError) Error() string {
	return "HTTP requires verified hybrid TLS; plaintext is limited to loopback (" + e.Code + ")"
}

// policyTransport carries an already configured transport through owned
// middleware. unknown round trippers cannot silently bypass the TLS policy.
type policyTransport struct {
	next      http.RoundTripper
	closeIdle func()
}

func (t *policyTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL == nil || request.URL.User != nil ||
		request.URL.Scheme != "https" && !naming.IsLoopbackHTTP(request.URL.String()) {
		if request.Body != nil {
			_ = request.Body.Close()
		}
		return nil, &TransportError{Code: "https_required"}
	}
	return t.next.RoundTrip(request)
}

func (t *policyTransport) CloseIdleConnections() { t.closeIdle() }

// WithMiddleware composes trusted, tnl-owned middleware over a configured
// transport. middleware must delegate network I/O to the supplied next transport.
// the resulting client retains the verified base and its idle-connection owner.
func WithMiddleware(client *http.Client, middleware func(http.RoundTripper) http.RoundTripper) (*http.Client, error) {
	if middleware == nil {
		return nil, &TransportError{Code: "middleware_required"}
	}
	result, err := PostQuantum(client)
	if err != nil {
		return nil, err
	}
	base := result.Transport.(*policyTransport)
	next := middleware(base)
	if next == nil {
		return nil, &TransportError{Code: "middleware_required"}
	}
	result.Transport = &policyTransport{next: next, closeIdle: base.CloseIdleConnections}
	return result, nil
}
