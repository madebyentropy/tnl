package httpstream

import (
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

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
	return pathHeadersAt(p, time.Now())
}

func pathHeadersAt(p observability.NetworkPath, now time.Time) map[string]string {
	headers := map[string]string{
		"Tnl-Service-Id": p.ServiceID, "Tnl-Service-Run-Id": p.ServiceRunID,
		"Tnl-Visitor-Connection-Id": p.VisitorConnectionID, "Tnl-Traceparent": p.TraceParent,
	}
	switch p.AccessPath {
	case "public":
		headers["Tnl-Ingress-Region"] = p.IngressRegion
		headers["Tnl-Ingress-Id"] = p.IngressID
		headers["Tnl-Ingress-Run-Id"] = p.IngressRunID
	case "connector":
	default:
		return headers
	}
	headers["Tnl-Access-Path"] = p.AccessPath
	addPathRTT(headers, "Tnl-Publisher", p.PublisherRTTMillis, p.PublisherRTTObservedAt, now)
	addDirectionHeaders(headers, "Tnl-To-Publisher-", p.AccessPath, p.ToPublisher, now)
	addDirectionHeaders(headers, "Tnl-From-Publisher-", p.AccessPath, p.FromPublisher, now)
	return headers
}

func addDirectionHeaders(headers map[string]string, prefix, access string, d observability.NetworkDirection, now time.Time) {
	if (d.Delivery != "direct" && d.Delivery != "relay") || !freshPathObservation(d.ObservedAt, now) {
		return
	}
	headers[prefix+"Delivery"] = d.Delivery
	headers[prefix+"Delivery-Observed-At"] = d.ObservedAt.UTC().Format(time.RFC3339Nano)
	if d.Delivery != "relay" {
		return
	}
	headers[prefix+"Relay-Service-Id"] = d.RelayServiceID
	headers[prefix+"Relay-Id"] = d.RelayID
	headers[prefix+"Relay-Run-Id"] = d.RelayRunID
	headers[prefix+"Relay-Region"] = d.RelayRegion
	headers[prefix+"Publisher-Connection-Id"] = d.PublisherConnectionID
	if safePathHeader(d.PublisherConnectionID) && d.ConnectionAssignmentRevision != 0 {
		headers[prefix+"Publisher-Connection-Slot"] = strconv.FormatUint(uint64(d.ConnectionSlot), 10)
		headers[prefix+"Publisher-Connection-Assignment-Revision"] = strconv.FormatUint(d.ConnectionAssignmentRevision, 10)
	}
	if access == "public" {
		addPathHop(headers, prefix+"Ingress-Relay", d.IngressRelayTransport, d.IngressRelayRTTMillis, d.IngressRelayRTTObservedAt, now)
	} else {
		addPathHop(headers, prefix+"Connector-Relay", d.ConnectorRelayTransport, d.ConnectorRelayRTTMillis, d.ConnectorRelayRTTObservedAt, now)
	}
	addPathHop(headers, prefix+"Relay-Publisher", d.RelayPublisherTransport, d.RelayPublisherRTTMillis, d.RelayPublisherRTTObservedAt, now)
}

func addPathHop(headers map[string]string, prefix, transport string, millis float64, observedAt, now time.Time) {
	if transport == "quic" || transport == "wss" {
		headers[prefix+"-Transport"] = transport
	}
	addPathRTT(headers, prefix, millis, observedAt, now)
}

func addPathRTT(headers map[string]string, prefix string, millis float64, observedAt, now time.Time) {
	if value := rttMillis(millis); value != "" && freshPathObservation(observedAt, now) {
		headers[prefix+"-Rtt-Ms"] = value
		headers[prefix+"-Rtt-Observed-At"] = observedAt.UTC().Format(time.RFC3339Nano)
	}
}

func freshPathObservation(observedAt, now time.Time) bool {
	return !observedAt.IsZero() && !observedAt.After(now) && now.Sub(observedAt) <= observability.RTTMaxAge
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
		"tnl-access-path": true,
		"tnl-ingress-id":  true, "tnl-ingress-run-id": true, "tnl-ingress-region": true,
		"tnl-service-id": true, "tnl-service-run-id": true,
		"tnl-visitor-connection-id": true, "tnl-traceparent": true,
		"tnl-publisher-rtt-ms": true, "tnl-publisher-rtt-observed-at": true,

		// retired singular names remain reserved only to strip spoofs.
		"tnl-relay-service-id": true, "tnl-relay-id": true, "tnl-relay-run-id": true, "tnl-relay-region": true,
		"tnl-publisher-connection-id": true, "tnl-publisher-connection-slot": true,
		"tnl-publisher-connection-assignment-revision": true, "tnl-publisher-transport": true,
		"tnl-ingress-relay-transport": true, "tnl-ingress-relay-rtt-ms": true, "tnl-ingress-relay-rtt-observed-at": true,
	}
	for _, prefix := range []string{"tnl-to-publisher-", "tnl-from-publisher-"} {
		for _, suffix := range []string{
			"delivery", "delivery-observed-at",
			"relay-service-id", "relay-id", "relay-run-id", "relay-region",
			"publisher-connection-id", "publisher-connection-slot", "publisher-connection-assignment-revision",
			"ingress-relay-transport", "ingress-relay-rtt-ms", "ingress-relay-rtt-observed-at",
			"connector-relay-transport", "connector-relay-rtt-ms", "connector-relay-rtt-observed-at",
			"relay-publisher-transport", "relay-publisher-rtt-ms", "relay-publisher-rtt-observed-at",
		} {
			names[prefix+suffix] = true
		}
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
