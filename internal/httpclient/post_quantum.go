package httpclient

import (
	"context"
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
	strict    *policyTransport
	classical func() *policyTransport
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
	result, err := configured(client)
	if err != nil {
		return nil, err
	}
	base := result.Transport.(*policyTransport)
	var wrap func(*policyTransport) *policyTransport
	wrap = func(base *policyTransport) *policyTransport {
		next := middleware(base)
		if next == nil {
			return nil
		}
		wrapped := &policyTransport{next: next, closeIdle: base.CloseIdleConnections}
		if base.strict != nil {
			wrapped.strict = wrap(base.strict)
		}
		if base.classical != nil {
			wrapped.classical = func() *policyTransport { return wrap(base.classical()) }
		}
		return wrapped
	}
	wrapped := wrap(base)
	if wrapped == nil {
		return nil, &TransportError{Code: "middleware_required"}
	}
	result.Transport = wrapped
	return result, nil
}

func configured(client *http.Client) (*http.Client, error) {
	if client != nil {
		if _, ok := client.Transport.(*policyTransport); ok {
			return NoRedirects(client), nil
		}
	}
	return PostQuantum(client)
}

type controlTLSKey struct{}

// WithClassicalControlTLS selects the public-control compatibility policy for
// this operation and its children. private control and other HTTPS peers ignore
// it. false explicitly overrides an inherited exception.
func WithClassicalControlTLS(ctx context.Context, allow bool) context.Context {
	return context.WithValue(ctx, controlTLSKey{}, allow)
}

func ClassicalControlTLSAllowed(ctx context.Context) bool {
	allow, _ := ctx.Value(controlTLSKey{}).(bool)
	return allow
}

// Control permits the operation's explicit exception only at this control
// origin. separate pools prevent a later strict request reusing classical TLS.
func Control(client *http.Client, origin string) (*http.Client, error) {
	origin, err := naming.CanonicalControlURL(origin)
	if err != nil {
		return nil, &TransportError{Code: "invalid_control_origin"}
	}
	result, err := PostQuantum(client)
	if err != nil {
		return nil, err
	}
	strict := result.Transport.(*policyTransport)
	if strict.classical == nil {
		// portable runtimes and explicit test doubles own their transport.
		return result, nil
	}
	classical := strict.classical()
	if classical == nil {
		return nil, &TransportError{Code: "middleware_required"}
	}
	result.Transport = &policyTransport{
		next:   &controlTransport{origin: origin, strict: strict, classical: classical},
		strict: strict,
		closeIdle: func() {
			strict.CloseIdleConnections()
			classical.CloseIdleConnections()
		},
	}
	return result, nil
}

type controlTransport struct {
	origin            string
	strict, classical *policyTransport
}

func (t *controlTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if ClassicalControlTLSAllowed(request.Context()) && request.URL != nil &&
		request.URL.Scheme == "https" {
		origin, err := naming.CanonicalControlURL(request.URL.Scheme + "://" + request.URL.Host)
		if err == nil && origin == t.origin {
			return t.classical.RoundTrip(request)
		}
	}
	return t.strict.RoundTrip(request)
}
