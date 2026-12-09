package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/protobuf/proto"
)

func separatedGaugeSample(ctx context.Context, client *http.Client, url string) ([]*dto.MetricFamily, error) {
	response, err := integrationGET(ctx, client, url)
	if err != nil {
		return nil, err
	}
	// finish the http read before parsing so observer cpu and gc do not spend
	// the body's deadline. full phase snapshots still retain every metric.
	data, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("status=%d: %w", response.StatusCode, err)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status=%d", response.StatusCode)
	}
	return separatedGaugeMetrics(data)
}

func separatedGaugeMetrics(data []byte) ([]*dto.MetricFamily, error) {
	var selected bytes.Buffer
	for line := range bytes.Lines(data) {
		name := bytes.TrimSpace(line)
		if after, ok := bytes.CutPrefix(name, []byte("#")); ok {
			fields := bytes.TrimSpace(after)
			end := bytes.IndexAny(fields, " \t")
			if end < 0 || (string(fields[:end]) != "HELP" && string(fields[:end]) != "TYPE") {
				continue
			}
			name = bytes.TrimSpace(fields[end:])
		}
		if end := bytes.IndexAny(name, " \t{"); end >= 0 {
			name = name[:end]
		}
		if separatedGaugeName(name) {
			_, _ = selected.Write(line)
		}
	}
	// only select exporter-owned ascii names here; the existing parser remains
	// responsible for metric types, labels, and values.
	return observability.ParseMetrics(&selected)
}

func separatedGaugeName(name []byte) bool {
	if bytes.HasPrefix(name, []byte("tnl_ingress_routing_")) {
		return true
	}
	switch string(name) {
	case "tnl_ingress_backend_streams", "tnl_relay_visitor_stream_slots_occupied",
		"tnl_relay_publisher_connections_ready", "tnl_ingress_connections",
		"tnl_database_pool_acquired_connections":
		return true
	default:
		return false
	}
}

func TestSeparatedGaugeMetricsParity(t *testing.T) {
	const text = `# a comment containing tnl_ingress_connections is not a sample.
# HELP tnl_ingress_routing_age_seconds routing age
# TYPE tnl_ingress_routing_age_seconds gauge
tnl_ingress_routing_age_seconds{pool="east",note="quote \" slash \\ newline \n café"} 0.25
tnl_ingress_routing_age_seconds{pool="west"} 0.5
# TYPE tnl_ingress_routing_entries gauge
tnl_ingress_routing_entries 4
# TYPE tnl_ingress_backend_streams gauge
tnl_ingress_backend_streams 8
# TYPE tnl_relay_visitor_stream_slots_occupied gauge
tnl_relay_visitor_stream_slots_occupied{transport="wss"} 2
# TYPE tnl_relay_publisher_connections_ready gauge
tnl_relay_publisher_connections_ready 4
# TYPE tnl_ingress_connections gauge
tnl_ingress_connections{state="ready"} 3 1234
# TYPE tnl_database_pool_acquired_connections gauge
tnl_database_pool_acquired_connections 1
# TYPE unrelated_latency_seconds histogram
unrelated_latency_seconds_bucket{le="1"} 2
unrelated_latency_seconds_bucket{le="+Inf"} 2
unrelated_latency_seconds_sum 0.5
unrelated_latency_seconds_count 2
# TYPE tnl_ingress_connections_total counter
tnl_ingress_connections_total 10
# TYPE unrelated gauge
unrelated{metric="tnl_ingress_connections"} 99
`
	full, err := observability.ParseMetrics(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	names := []string{
		"tnl_database_pool_acquired_connections", "tnl_ingress_backend_streams",
		"tnl_ingress_connections", "tnl_ingress_routing_age_seconds", "tnl_ingress_routing_entries",
		"tnl_relay_publisher_connections_ready", "tnl_relay_visitor_stream_slots_occupied",
	}
	want := slices.DeleteFunc(full, func(family *dto.MetricFamily) bool {
		return !slices.Contains(names, family.GetName())
	})
	got, err := separatedGaugeMetrics([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(names) || len(want) != len(names) {
		t.Fatalf("families: got=%d want=%d names=%d", len(got), len(want), len(names))
	}
	for i := range want {
		if !proto.Equal(got[i], want[i]) {
			t.Errorf("%s: got %v, want %v", want[i].GetName(), got[i], want[i])
		}
	}
}

func TestSeparatedGaugeMetricsValidation(t *testing.T) {
	for _, text := range []string{
		"# TYPE tnl_ingress_connections unknown\n",
		"# TYPE tnl_ingress_connections gauge\ntnl_ingress_connections{state=\"unterminated} 1\n",
		"# TYPE tnl_ingress_connections gauge\ntnl_ingress_connections not-a-number\n",
		"# TYPE tnl_ingress_connections gauge\ntnl_ingress_connections 1",
	} {
		if _, err := separatedGaugeMetrics([]byte(text)); err == nil {
			t.Errorf("accepted malformed selected metric: %q", text)
		}
	}
	for _, text := range []string{"", "# no selected gauges\n", "unrelated 1\n"} {
		families, err := separatedGaugeMetrics([]byte(text))
		if err != nil || len(families) != 0 {
			t.Errorf("empty selection: got %v, %v", families, err)
		}
	}
	// retaining TYPE must not turn a counter with a selected name into a gauge.
	families, err := separatedGaugeMetrics([]byte("# TYPE tnl_ingress_connections counter\ntnl_ingress_connections 1\n"))
	if err != nil || len(families) != 1 || families[0].GetType() != dto.MetricType_COUNTER || families[0].Metric[0].Gauge != nil {
		t.Fatalf("metric type changed: %v, %v", families, err)
	}
}

func TestSeparatedGaugeSampleReadsAndClosesBeforeParsing(t *testing.T) {
	for _, malformed := range []bool{false, true} {
		t.Run(fmt.Sprintf("malformed=%t", malformed), func(t *testing.T) {
			value := "1"
			if malformed {
				value = "invalid"
			}
			text := "# TYPE tnl_ingress_connections gauge\ntnl_ingress_connections " + value + "\n" + strings.Repeat("# trailing data\n", 1_000)
			body := &separatedGaugeBody{Reader: strings.NewReader(text)}
			client := &http.Client{Timeout: time.Second, Transport: separatedGaugeTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
			})}
			_, err := separatedGaugeSample(t.Context(), client, "http://metrics.test/metrics")
			if (err != nil) != malformed {
				t.Fatalf("malformed=%t error=%v", malformed, err)
			}
			if !body.closed || !body.eof || body.Len() != 0 {
				t.Fatalf("body not fully read and closed: closed=%t eof=%t remaining=%d", body.closed, body.eof, body.Len())
			}
		})
	}
}

func TestSeparatedGaugeSampleRejectsHTTPAndReadFailures(t *testing.T) {
	readErr := errors.New("scrape interrupted")
	for _, test := range []struct {
		name   string
		status int
		err    error
	}{
		{name: "status", status: http.StatusServiceUnavailable},
		{name: "read", status: http.StatusOK, err: readErr},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := &separatedGaugeBody{Reader: strings.NewReader("tnl_ingress_connections 1\n"), err: test.err}
			client := &http.Client{Transport: separatedGaugeTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: test.status, Body: body}, nil
			})}
			families, err := separatedGaugeSample(t.Context(), client, "http://metrics.test/metrics")
			if err == nil || len(families) != 0 || !body.closed {
				t.Fatalf("failed scrape accepted or body left open: families=%v error=%v closed=%t", families, err, body.closed)
			}
			if test.err != nil && !errors.Is(err, test.err) {
				t.Fatalf("read failure lost: %v", err)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("status=%d", test.status)) {
				t.Fatalf("status lost: %v", err)
			}
		})
	}
}

func TestSeparatedGaugeSampleBodyDeadline(t *testing.T) {
	canceled := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "# TYPE tnl_ingress_connections gauge\ntnl_ingress_connections 1\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(canceled)
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = time.Second
	families, err := separatedGaugeSample(t.Context(), client, server.URL)
	if !errors.Is(err, context.DeadlineExceeded) || len(families) != 0 {
		t.Fatalf("incomplete body accepted: families=%v error=%v", families, err)
	}
	select {
	case <-canceled:
	case <-t.Context().Done():
		t.Fatal("HTTP deadline did not cancel the server request")
	}
}

func TestSeparatedGaugeMetricsAllocationsIgnoreUnselectedSeries(t *testing.T) {
	small := []byte("# TYPE tnl_ingress_connections gauge\ntnl_ingress_connections 1\n")
	large := separatedGaugeNoise(small)
	allocations := func(data []byte) float64 {
		return testing.AllocsPerRun(5, func() {
			families, err := separatedGaugeMetrics(data)
			if err != nil || len(families) != 1 {
				t.Fatalf("parse: %v, %v", families, err)
			}
		})
	}
	a, b := allocations(small), allocations(large)
	if b > a+2 {
		t.Fatalf("unselected series added allocations: small=%g large=%g", a, b)
	}
}

func BenchmarkSeparatedGaugeMetrics(b *testing.B) {
	data := separatedGaugeNoise([]byte("# TYPE tnl_ingress_connections gauge\ntnl_ingress_connections 1\n"))
	for _, selected := range []bool{false, true} {
		b.Run(fmt.Sprintf("selected=%t", selected), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var err error
				if selected {
					_, err = separatedGaugeMetrics(data)
				} else {
					_, err = observability.ParseMetrics(bytes.NewReader(data))
				}
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func separatedGaugeNoise(prefix []byte) []byte {
	var data bytes.Buffer
	_, _ = data.Write(prefix)
	_, _ = fmt.Fprintln(&data, "# TYPE unrelated gauge")
	for i := range 5_000 {
		_, _ = fmt.Fprintf(&data, "unrelated{series=\"%d\"} %d\n", i, i)
	}
	return data.Bytes()
}

type separatedGaugeTransport func(*http.Request) (*http.Response, error)

func (f separatedGaugeTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

type separatedGaugeBody struct {
	*strings.Reader
	err    error
	closed bool
	eof    bool
}

func (b *separatedGaugeBody) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	n, err := b.Reader.Read(p)
	b.eof = errors.Is(err, io.EOF)
	return n, err
}

func (b *separatedGaugeBody) Close() error {
	b.closed = true
	return nil
}
