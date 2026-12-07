package httpstream

import (
	"io"
	"math"
	"net/http"
	"strconv"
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

func safePathHeader(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for _, c := range value {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func pathHeaders(p observability.NetworkPath) map[string]string {
	return map[string]string{
		"Tnl-Ingress-Region": p.IngressRegion, "Tnl-Ingress-Id": p.IngressID, "Tnl-Ingress-Run-Id": p.IngressRunID,
		"Tnl-Relay-Region": p.RelayRegion, "Tnl-Relay-Service-Id": p.RelayServiceID,
		"Tnl-Relay-Id": p.RelayID, "Tnl-Relay-Run-Id": p.RelayRunID,
		"Tnl-Service-Id": p.ServiceID, "Tnl-Service-Run-Id": p.ServiceRunID,
		"Tnl-Publisher-Connection-Id":                  p.PublisherConnectionID,
		"Tnl-Publisher-Connection-Slot":                strconv.FormatUint(uint64(p.ConnectionSlot), 10),
		"Tnl-Publisher-Connection-Assignment-Revision": strconv.FormatUint(p.ConnectionAssignmentRevision, 10),
		"Tnl-Visitor-Connection-Id":                    p.VisitorConnectionID, "Tnl-Traceparent": p.TraceParent,
		"Tnl-Publisher-Transport": p.PublisherTransport, "Tnl-Ingress-Relay-Transport": p.IngressRelayTransport,
		"Tnl-Ingress-Relay-Rtt-Ms": rttMillis(p.IngressRelayRTTMillis),
		"Tnl-Publisher-Rtt-Ms":     rttMillis(p.PublisherRTTMillis),
	}
}

func rttMillis(value float64) string {
	if value <= 0 || math.IsNaN(value) || math.IsInf(value, 0) {
		return ""
	}
	return strconv.FormatFloat(value, 'f', 3, 64)
}

var reservedPathHeaders = func() map[string]bool {
	names := map[string]bool{
		"tnl-network-path": true, "tnl-local-network-path": true,
		"tnl-publisher-version": true, "tnl-publisher-commit": true,
	}
	for name := range pathHeaders(observability.NetworkPath{}) {
		names[strings.ToLower(name)] = true
	}
	return names
}()

func stripPathHeaders(headers http.Header) {
	for name, values := range headers {
		if reservedPathHeaders[strings.ToLower(name)] {
			delete(headers, name)
		} else if strings.EqualFold(name, "Connection") {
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
