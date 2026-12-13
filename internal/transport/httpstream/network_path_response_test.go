package httpstream

import (
	"bufio"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/buildinfo"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

const pathTestParent = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"

func responseTestPath() observability.NetworkPath {
	now := time.Now().UTC()
	return observability.NetworkPath{
		Version: 1, AccessPath: "public", IngressID: "ingress-process", IngressRunID: "ingress-run", IngressRegion: "aws:us-east-1",
		ServiceID: "service", ServiceRunID: "service-run", VisitorConnectionID: "visitor-connection", TraceParent: pathTestParent,
		PublisherRTTMillis: 28.75, PublisherRTTObservedAt: now,
		ToPublisher: observability.NetworkDirection{
			Delivery: "relay", ObservedAt: now,
			RelayServiceID: "relay-service", RelayID: "relay-process", RelayRunID: "relay-run", RelayRegion: "aws:us-west-1",
			PublisherConnectionID: "publisher-connection", ConnectionSlot: 1, ConnectionAssignmentRevision: 19,
			RelayPublisherTransport: "wss", RelayPublisherRTTMillis: 4.25, RelayPublisherRTTObservedAt: now,
			IngressRelayTransport: "quic", IngressRelayRTTMillis: 72.125, IngressRelayRTTObservedAt: now,
		},
		FromPublisher: observability.NetworkDirection{Delivery: "direct", ObservedAt: now},
	}
}

func withResponseTestPath(next http.Handler, details bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(observability.WithNetworkPath(r.Context(), responseTestPath()))
		NetworkPathHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if details {
				AllowResponsePathDetails(r)
			}
			next.ServeHTTP(w, r)
		})).ServeHTTP(w, r)
	})
}

func assertPathResponse(t *testing.T, header http.Header, details bool) {
	t.Helper()
	if header.Get("Tnl-Traceparent") != pathTestParent {
		t.Fatal("missing trusted trace correlation", header)
	}
	for name, value := range pathHeadersAt(responseTestPath(), time.Now()) {
		if name == "Tnl-Traceparent" {
			continue
		}
		want := ""
		if details {
			want = value
		}
		if details && strings.HasSuffix(name, "-Observed-At") {
			observedAt, err := time.Parse(time.RFC3339Nano, header.Get(name))
			if err != nil || !freshPathObservation(observedAt, time.Now()) || len(header.Values(name)) != 1 {
				t.Fatal("missing or invalid observation timestamp", name, header.Values(name), err)
			}
			continue
		}
		if got := header.Values(name); want == "" && len(got) != 0 || want != "" && !slices.Equal(got, []string{want}) {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
	if details {
		if header.Get("Tnl-Publisher-Version") != buildinfo.Version {
			t.Fatal("verified diagnostics lack the publisher version", header)
		}
	} else if header.Get("Tnl-Publisher-Version") != "" || header.Get("Tnl-Publisher-Commit") != "" {
		t.Fatal("unverified response exposed build details", header)
	}
	for name, values := range header {
		if reservedPathHeaders[strings.ToLower(name)] && strings.Contains(strings.Join(values, ","), "forged") {
			t.Fatal("forged response field escaped", name, values)
		}
	}
}

func forgedPathResponse(header http.Header) {
	for name := range reservedPathHeaders {
		header[name] = []string{"forged", "duplicate"}
	}
	header["server-timing"] = []string{`db;dur=53;desc="select, \"quoted\""`}
	header.Add("Server-Timing", "app;dur=47")
	header.Set("Cache-Control", "public, max-age=120, no-transform")
	header.Set("Server", "application-server")
	header.Set("Traceparent", "application-response-trace")
	header.Set("X-App", "unchanged")
}

func TestNetworkPathResponseDetailsAndApplicationHeaders(t *testing.T) {
	for _, details := range []bool{false, true} {
		for _, proxied := range []bool{false, true} {
			t.Run(strings.Join([]string{map[bool]string{false: "limited", true: "verified"}[details], map[bool]string{false: "handler", true: "proxy"}[proxied]}, "/"), func(t *testing.T) {
				handler := http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					forgedPathResponse(w.Header())
					w.Header().Set("Connection", "keep-alive, Tnl-Relay-Region, Tnl-To-Publisher-Delivery")
					w.Header().Set("CDN-Cache-Control", "public, max-age=120")
					w.Header().Set("Cloudflare-CDN-Cache-Control", "public, max-age=120")
					w.Header().Set("Surrogate-Control", "max-age=120")
					w.WriteHeader(http.StatusCreated)
					_, _ = io.WriteString(w, "unchanged body")
				}))
				if proxied {
					upstream := httptest.NewServer(handler)
					defer upstream.Close()
					location, _ := url.Parse(upstream.URL)
					proxy := httputil.NewSingleHostReverseProxy(location)
					handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						ServeProxy(proxy, w, r, func(err error) { t.Error(err) })
					})
				}
				server := httptest.NewServer(withResponseTestPath(handler, details))
				defer server.Close()
				response, err := server.Client().Get(server.URL)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				body, err := io.ReadAll(response.Body)
				if err != nil || string(body) != "unchanged body" || response.StatusCode != http.StatusCreated {
					t.Fatal(response.Status, string(body), err)
				}
				assertPathResponse(t, response.Header, details)
				if response.Header.Get("Server") != "application-server" || response.Header.Get("Traceparent") != "application-response-trace" || response.Header.Get("X-App") != "unchanged" {
					t.Fatal("application fields changed", response.Header)
				}
				timing := strings.Join(response.Header.Values("Server-Timing"), ",")
				if !strings.Contains(timing, `db;dur=53;desc="select, \"quoted\""`) || !strings.Contains(timing, "app;dur=47") || strings.Contains(timing, "tnl") {
					t.Fatal("application timing changed or tnl added Server-Timing", timing)
				}
				for _, name := range []string{"CDN-Cache-Control", "Cloudflare-CDN-Cache-Control", "Surrogate-Control"} {
					want := "public, max-age=120"
					if name == "Surrogate-Control" {
						want = "max-age=120"
					}
					if response.Header.Get(name) != want {
						t.Fatal("application shared-cache settings changed", name, response.Header)
					}
				}
				if response.Header.Get("Cache-Control") != "public, max-age=120, no-transform" {
					t.Fatal("response changed application caching", response.Header)
				}
			})
		}
	}
}

func TestNetworkPathResponseTrailersCannotRestoreDiagnostics(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		for _, details := range []bool{false, true} {
			t.Run(strings.Join([]string{map[bool]string{false: "http1", true: "http2"}[h2], map[bool]string{false: "limited", true: "verified"}[details]}, "/"), func(t *testing.T) {
				server := httptest.NewUnstartedServer(withResponseTestPath(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Trailer", "Tnl-Relay-Region, Tnl-To-Publisher-Delivery, Server-Timing, X-App")
					w.WriteHeader(http.StatusOK)
					if err := http.NewResponseController(w).Flush(); err != nil {
						t.Error(err)
					}
					_, _ = io.WriteString(w, "body")
					w.Header().Set("Tnl-Relay-Region", "forged")
					w.Header().Set("Tnl-To-Publisher-Delivery", "forged")
					w.Header().Set(http.TrailerPrefix+"Tnl-From-Publisher-Relay-Id", "forged")
					w.Header().Set(http.TrailerPrefix+"Tnl-Service-Id", "forged")
					w.Header().Set("Server-Timing", `finish;dur=2;desc="done, really"`)
					w.Header().Set("X-App", "kept")
				}), details))
				server.EnableHTTP2 = h2
				server.StartTLS()
				defer server.Close()
				response, err := server.Client().Get(server.URL)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				body, err := io.ReadAll(response.Body)
				if err != nil || string(body) != "body" || (response.ProtoMajor == 2) != h2 {
					t.Fatal("streaming response changed", string(body), response.Proto, err)
				}
				assertPathResponse(t, response.Header, details)
				if response.Trailer.Get("Tnl-Relay-Region") != "" || response.Trailer.Get("Tnl-Service-Id") != "" || response.Trailer.Get("Tnl-To-Publisher-Delivery") != "" || response.Trailer.Get("Tnl-From-Publisher-Relay-Id") != "" || response.Trailer.Get("X-App") != "kept" {
					t.Fatal("reserved or application trailers changed", response.Trailer)
				}
				if timing := strings.Join(response.Trailer.Values("Server-Timing"), ","); timing != `finish;dur=2;desc="done, really"` {
					t.Fatal("application trailer timing changed", response.Trailer)
				}
			})
		}
	}
}

func TestNetworkPathInformationalAndEmptyResponses(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusNoContent, http.StatusNotModified} {
		server := httptest.NewServer(withResponseTestPath(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			forgedPathResponse(w.Header())
			w.WriteHeader(http.StatusEarlyHints)
			if status != http.StatusOK {
				w.WriteHeader(status)
			}
		}), true))
		defer server.Close()
		request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
		hints := 0
		request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
			hints++
			if code != http.StatusEarlyHints {
				t.Error("unexpected informational response", code)
			}
			assertPathResponse(t, http.Header(header), true)
			return nil
		}}))
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != status || hints != 1 {
			t.Fatal("informational/empty response changed", response.StatusCode, hints, err)
		}
		assertPathResponse(t, response.Header, true)
	}
}

func TestNetworkPathUpgradeResponseUsesVerifiedVisibility(t *testing.T) {
	for _, details := range []bool{false, true} {
		t.Run(map[bool]string{false: "limited", true: "verified"}[details], func(t *testing.T) {
			body := &upgradeTestBody{reader: strings.NewReader("hot"), close: func() error { return nil }}
			proxy := upgradeTestProxy(body)
			proxy.ModifyResponse = func(response *http.Response) error {
				forgedPathResponse(response.Header)
				return nil
			}
			server := httptest.NewServer(withResponseTestPath(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ServeProxy(proxy, w, r, func(err error) { t.Error(err) })
			}), details))
			defer server.Close()
			connection, err := net.DialTimeout("tcp", strings.TrimPrefix(server.URL, "http://"), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close()
			_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = io.WriteString(connection, "GET / HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n")
			reader := bufio.NewReader(connection)
			response, err := http.ReadResponse(reader, nil)
			if err != nil || response.StatusCode != http.StatusSwitchingProtocols {
				t.Fatal("upgrade failed", response, err)
			}
			assertPathResponse(t, response.Header, details)
			var hot [3]byte
			if _, err := io.ReadFull(reader, hot[:]); err != nil || string(hot[:]) != "hot" {
				t.Fatal("upgrade bytes changed", string(hot[:]), err)
			}
		})
	}
}

func TestNetworkPathResponseOmitsUnknownOrInvalidFacts(t *testing.T) {
	for _, details := range []bool{false, true} {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request = request.WithContext(observability.WithNetworkPath(request.Context(), observability.NetworkPath{
			AccessPath: "public", TraceParent: "forged", IngressRegion: "bad\r\ninjected",
			PublisherRTTMillis: math.NaN(), PublisherRTTObservedAt: time.Now(),
			ToPublisher: observability.NetworkDirection{
				Delivery: "relay", ObservedAt: time.Now(), RelayRegion: strings.Repeat("a", 257),
				IngressRelayRTTMillis: math.Inf(1), IngressRelayRTTObservedAt: time.Now(),
			},
		}))
		recorder := httptest.NewRecorder()
		NetworkPathHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if details {
				AllowResponsePathDetails(r)
			}
		})).ServeHTTP(recorder, request)
		header := recorder.Result().Header
		for _, name := range []string{"Tnl-Traceparent", "Tnl-Ingress-Region", "Tnl-To-Publisher-Relay-Region", "Tnl-To-Publisher-Ingress-Relay-Rtt-Ms", "Tnl-Publisher-Rtt-Ms", "Server-Timing"} {
			if len(header.Values(name)) != 0 {
				t.Fatal("invalid diagnostic escaped", name, header)
			}
		}
	}
	recorder := httptest.NewRecorder()
	NetworkPathHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		AllowResponsePathDetails(r)
	})).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	header := recorder.Result().Header
	if header.Get("Tnl-Publisher-Version") != buildinfo.Version || header.Get("Tnl-To-Publisher-Publisher-Connection-Slot") != "" || header.Get("Tnl-Ingress-Id") != "" {
		t.Fatal("unknown path was invented", header)
	}
}

type pathControllerWriter struct {
	*httptest.ResponseRecorder
	cause error
}

func (w pathControllerWriter) FlushError() error { return w.cause }

func TestNetworkPathWriterPreservesControllerErrors(t *testing.T) {
	cause := errors.New("flush failed")
	recorder := &pathControllerWriter{ResponseRecorder: httptest.NewRecorder(), cause: cause}
	NetworkPathHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).Flush(); err != cause {
			t.Fatal("flush cause was replaced", err)
		}
		if _, _, err := http.NewResponseController(w).Hijack(); !errors.Is(err, http.ErrNotSupported) {
			t.Fatal("unsupported hijack changed", err)
		}
	})).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
}

func TestNetworkPathForwardedTrailersCannotRestoreSpoofs(t *testing.T) {
	for _, declared := range []bool{false, true} {
		trailer := ""
		if declared {
			trailer = "Trailer: Server-Timing, Tnl-Publisher-Rtt-Ms, Tnl-Relay-Region, X-App\r\n"
		}
		request, err := http.ReadRequest(bufio.NewReader(strings.NewReader(
			"POST / HTTP/1.1\r\nHost: app.test\r\nConnection: keep-alive, Tnl-Publisher-Rtt-Ms\r\n" +
				"Tnl-Publisher-Rtt-Ms: 999\r\nServer-Timing: app;dur=2;desc=\"one, two\"\r\n" +
				"Transfer-Encoding: chunked\r\n" + trailer + "\r\n4\r\nbody\r\n0\r\n" +
				"Tnl-Publisher-Rtt-Ms: 999\r\nServer-Timing: app_trailer;dur=4\r\nTnl-Relay-Region: forged\r\nX-App: kept\r\n\r\n")))
		if err != nil {
			t.Fatal(err)
		}
		ctx := observability.WithNetworkPath(request.Context(), responseTestPath())
		// set the serving context without detaching the raw body's trailer owner.
		*request = *request.WithContext(ctx)
		Requests(NetworkPathHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			out := r.Clone(r.Context())
			ForwardTrailers(r, out)
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != "body" {
				t.Fatal(string(body), err)
			}
			if r.Header.Get("Tnl-To-Publisher-Ingress-Relay-Rtt-Ms") != "72.125" || r.Header.Get("Tnl-Publisher-Rtt-Ms") != "28.750" {
				t.Fatal("request lacks trusted timing", r.Header)
			}
			for _, header := range []http.Header{r.Header, r.Trailer, out.Trailer} {
				if header.Get("Tnl-Publisher-Rtt-Ms") == "999" || header.Get("Tnl-Relay-Region") == "forged" {
					t.Fatal("forged request header or trailer escaped", header)
				}
			}
			if r.Header.Get("Connection") != "keep-alive" || r.Trailer.Get("X-App") != "kept" || out.Trailer.Get("X-App") != "kept" ||
				!strings.Contains(strings.Join(r.Header.Values("Server-Timing"), ","), `app;dur=2;desc="one, two"`) ||
				r.Trailer.Get("Server-Timing") != "app_trailer;dur=4" || out.Trailer.Get("Server-Timing") != "app_trailer;dur=4" {
				t.Fatal("application request metrics or trailers changed", r.Header, r.Trailer, out.Trailer)
			}
		})), time.Second).ServeHTTP(httptest.NewRecorder(), request)
	}
}

func TestNetworkPathRequestAndResponseUseTheSameHeaders(t *testing.T) {
	for _, details := range []bool{false, true} {
		observed := make(chan http.Header, 1)
		server := httptest.NewServer(withResponseTestPath(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			headers := make(http.Header)
			for name, values := range r.Header {
				if reservedPathHeaders[strings.ToLower(name)] {
					headers[name] = slices.Clone(values)
				}
			}
			observed <- headers
			// neither application mutation nor response echoing changes the
			// publisher's frozen observation.
			r.Header.Set("Tnl-To-Publisher-Relay-Region", "application-mutated")
			forgedPathResponse(w.Header())
			_, _ = io.WriteString(w, "app")
		}), details))
		defer server.Close()
		response, err := server.Client().Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		requestHeaders := <-observed
		for name, values := range requestHeaders {
			want := values
			if !details && name != "Tnl-Traceparent" {
				want = nil
			}
			if got := response.Header.Values(name); !slices.Equal(got, want) {
				t.Fatalf("%s: response %q does not match request %q for details=%t", name, got, values, details)
			}
		}
		for name := range response.Header {
			if reservedPathHeaders[strings.ToLower(name)] && len(requestHeaders.Values(name)) == 0 {
				t.Fatal("response diagnostics have no matching request header", name)
			}
		}
	}
}

func TestNetworkPathResponseTraceUsesCurrentHTTPRequest(t *testing.T) {
	ctx := observability.ExtractWireTrace(context.Background(), tunnelv1.TraceContext{
		TraceParent: "00-abcdef0123456789abcdef0123456789-abcdef0123456789-00",
	})
	request := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	recorder := httptest.NewRecorder()
	withResponseTestPath(http.NotFoundHandler(), false).ServeHTTP(recorder, request)
	if got := recorder.Result().Header.Get("Tnl-Traceparent"); got != observability.WireTrace(ctx).TraceParent || got == pathTestParent {
		t.Fatal("response used the connection's trace instead of the HTTP trace", got)
	}
}

func TestNetworkPathHeadersPreserveVisitorFieldLimit(t *testing.T) {
	for _, spoofed := range []bool{false, true} {
		for _, fields := range []int{100, 101} {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header["X-App"] = make([]string, fields)
			if spoofed {
				request.Header.Del("X-App")
				request.Header["Tnl-Relay-Region"] = make([]string, fields)
			}
			if count := RequestHeaderFields(request); count != fields {
				t.Fatal("unprocessed diagnostics were trusted", count, fields)
			}
			withResponseTestPath(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if count := RequestHeaderFields(r); count != fields {
					t.Fatal("publisher metadata spent the visitor allowance or stripping hid oversized input", count, fields)
				}
				if !spoofed {
					r.Header["X-Later"] = []string{"one", "two"}
					if count := RequestHeaderFields(r); count != fields+2 {
						t.Fatal("later header fields bypassed the allowance", count)
					}
				}
			}), true).ServeHTTP(httptest.NewRecorder(), request)
		}
	}
}
