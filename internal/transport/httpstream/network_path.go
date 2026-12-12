package httpstream

import (
	"io"
	"net/http"
	"strings"

	"github.com/madebyentropy/tnl/internal/observability"
)

// replace visitor-supplied diagnostics before HTTP admission
// and application dispatch. Connection tokens cannot remove the replacement when
// a reverse proxy later strips hop-by-hop fields.
func NetworkPathHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visitorFields := headerFields(r.Header)
		if r.Trailer == nil {
			// keep the map shared across request clones, including when an
			// HTTP/1 sender did not declare its trailers before the body.
			r.Trailer = make(http.Header)
			if body, ok := r.Context().Value(requestBodyKey{}).(*requestBody); ok {
				body.source.Trailer = r.Trailer
			}
		}
		stripPathHeaders(r.Header)
		stripPathHeaders(r.Trailer)
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = &pathTrailerBody{ReadCloser: r.Body, request: r}
		}
		path, hasPath := observability.NetworkPathFromContext(r.Context())
		if hasPath {
			// freeze one observation for the handler and its inspection record.
			r = r.WithContext(observability.WithNetworkPath(r.Context(), path))
		}
		response, r := newPathResponse(w, r, path, hasPath)
		response.state.visitorFields = visitorFields
		for name, values := range response.state.headers {
			r.Header.Set(name, values[0])
		}
		defer response.cleanTrailers()
		next.ServeHTTP(response, r)
		if !response.wrote && !response.hijacked {
			// leave net/http's implicit response implicit. claiming a header
			// write here would turn a canceled handler into observed progress.
			response.state.apply(response.Header())
		}
	})
}

// RequestHeaderFields retains the visitor's original field count, including
// stripped credentials and spoofed diagnostics. publisher-authored fields do not
// spend that allowance; later application fields cannot bypass it.
func RequestHeaderFields(r *http.Request) int {
	fields := headerFields(r.Header)
	if state, ok := r.Context().Value(pathResponseKey{}).(*pathResponseState); ok {
		for name, expected := range state.headers {
			if values := r.Header.Values(name); len(values) == 1 && values[0] == expected[0] {
				fields--
			}
		}
		fields = max(fields, state.visitorFields)
	}
	return fields
}

func headerFields(header http.Header) int {
	fields := 0
	for _, values := range header {
		fields += len(values)
	}
	return fields
}

var reservedPathHeaders = func() map[string]bool {
	names := map[string]bool{
		"tnl-network-path": true, "tnl-local-network-path": true,
		"tnl-publisher-version": true, "tnl-publisher-commit": true,

		// retired singular names remain reserved only to strip spoofs.
		"tnl-relay-service-id": true, "tnl-relay-id": true, "tnl-relay-run-id": true, "tnl-relay-region": true,
		"tnl-publisher-connection-id": true, "tnl-publisher-connection-slot": true,
		"tnl-publisher-connection-assignment-revision": true, "tnl-publisher-transport": true,
		"tnl-ingress-relay-transport": true, "tnl-ingress-relay-rtt-ms": true, "tnl-ingress-relay-rtt-observed-at": true,
	}
	for _, name := range activePathHeaderNames() {
		names[strings.ToLower(name)] = true
	}
	return names
}()

func stripPathHeaders(headers http.Header) {
	for name, values := range headers {
		if reservedPathHeaders[strings.ToLower(name)] {
			delete(headers, name)
		} else if strings.EqualFold(name, "Connection") || strings.EqualFold(name, "Trailer") {
			var kept []string
			for _, value := range values {
				for _, token := range strings.Split(value, ",") {
					token = strings.TrimSpace(token)
					if token != "" && !reservedPathHeaders[strings.ToLower(token)] {
						kept = append(kept, token)
					}
				}
			}
			if len(kept) == 0 {
				delete(headers, name)
			} else {
				headers[name] = []string{strings.Join(kept, ", ")}
			}
		}
	}
}

type pathTrailerBody struct {
	io.ReadCloser
	request *http.Request
}

func (b *pathTrailerBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.cleanTrailers()
	}
	return n, err
}

func (b *pathTrailerBody) Close() error {
	err := b.ReadCloser.Close()
	b.cleanTrailers()
	return err
}

func (b *pathTrailerBody) cleanTrailers() {
	stripPathHeaders(b.request.Trailer)
	if body, ok := b.request.Context().Value(requestBodyKey{}).(*requestBody); ok {
		// ForwardTrailers has an independent map populated before this Read
		// returns. clean it before the target transport can write the trailer.
		body.mu.Lock()
		stripPathHeaders(body.trailers)
		body.mu.Unlock()
	}
}
