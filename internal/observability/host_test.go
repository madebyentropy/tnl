//go:build !js || !wasm

package observability

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	collectormetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/proto"
)

func TestHostMetricsArePassiveAndOmitUnknownReadings(t *testing.T) {
	m := New("ingress")
	defer m.Shutdown(context.Background())
	if text := metricsText(t, m); strings.Contains(text, "\ntnl_host_") {
		t.Fatal("isolated owner fabricated readings", text)
	}
	m.host.sample.Store(&hostSample{at: time.Now(), connections: true, memory: true, count: 50, limit: 100, available: 1024, unreclaimable: 512, dropBaseline: true, dropTotal: 3})
	for range 2 {
		text := metricsText(t, m)
		for _, expected := range []string{
			"tnl_host_connection_count 50", "tnl_host_connection_limit 100",
			"tnl_host_connection_utilization_percent 50", "tnl_host_memory_available_bytes 1024",
			"tnl_host_kernel_unreclaimable_bytes 512", "tnl_host_connection_dropped_packets_total 3",
		} {
			if !strings.Contains(text, expected+"\n") {
				t.Error("missing host reading", expected, text)
			}
		}
	}
	for _, sample := range []hostSample{
		{at: time.Now()}, // unavailable counters are not zero pressure.
		{at: time.Now().Add(-3 * hostSampleInterval), connections: true, count: 50, limit: 100, dropBaseline: true},
	} {
		m.host.sample.Store(&sample)
		if text := metricsText(t, m); strings.Contains(text, "\ntnl_host_") {
			t.Fatal("unknown or stale reading was exported", text)
		}
	}
}

func TestHostSamplingStartsByDefaultForLinuxServerProcessesAndJoins(t *testing.T) {
	for _, key := range []string{"OTEL_METRICS_EXPORTER", "OTEL_TRACES_EXPORTER", "OTEL_LOGS_EXPORTER"} {
		t.Setenv(key, "none")
	}
	for _, role := range []string{"control", "ingress", "relay", "standalone", "publisher", "client"} {
		_, m, err := StartProcess(t.Context(), role)
		if err != nil {
			t.Fatal(err)
		}
		want := runtime.GOOS == "linux" && role != "publisher" && role != "client"
		if (m.hostDone != nil) != want {
			t.Fatal("incorrect default sampler ownership", role)
		}
		if err := m.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		if want {
			select {
			case <-m.hostDone:
			default:
				t.Fatal("shutdown did not join sampler")
			}
		}
	}
	t.Setenv("OTEL_SDK_DISABLED", "true")
	_, m, err := StartProcess(t.Context(), "standalone")
	if err != nil || m.hostDone != nil {
		t.Fatal("disabled SDK started sampler", err)
	}
	_ = m.Shutdown(t.Context())
}

func TestHostOTLPUsesGaugesAndACumulativeDropCounter(t *testing.T) {
	batches := make(chan *collectormetrics.ExportMetricsServiceRequest, 4)
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			t.Error(err)
		}
		batch := new(collectormetrics.ExportMetricsServiceRequest)
		if err := proto.Unmarshal(body, batch); err != nil {
			t.Error(err)
		}
		batches <- batch
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	defer receiver.Close()
	m, err := newOwner("relay", Config{
		Metrics:  SignalConfig{Endpoint: receiver.URL, Timeout: time.Second, TLS: receiver.Client().Transport.(*http.Transport).TLSClientConfig.Clone()},
		Interval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Shutdown(context.Background())
	m.host.sample.Store(&hostSample{at: time.Now(), connections: true, memory: true, count: 25, limit: 100, dropBaseline: true, dropTotal: 7})
	for range 2 {
		if err := m.ForceFlush(t.Context()); err != nil {
			t.Fatal(err)
		}
		batch := <-batches
		seen := 0
		for _, resource := range batch.ResourceMetrics {
			for _, scope := range resource.ScopeMetrics {
				for _, point := range scope.Metrics {
					if !strings.HasPrefix(point.Name, "tnl_host_") {
						continue
					}
					seen++
					if point.Name == "tnl_host_connection_dropped_packets_total" {
						sum := point.GetSum()
						if sum == nil || !sum.IsMonotonic || sum.AggregationTemporality != metricspb.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE ||
							len(sum.DataPoints) != 1 || sum.DataPoints[0].GetAsDouble() != 7 || len(sum.DataPoints[0].Attributes) != 0 {
							t.Fatal("drop counter changed contract", point)
						}
						continue
					}
					gauge := point.GetGauge()
					if gauge == nil || len(gauge.DataPoints) != 1 || len(gauge.DataPoints[0].Attributes) != 0 {
						t.Fatal("host observation is not an unlabelled gauge", point)
					}
					if point.Name == "tnl_host_connection_utilization_percent" && gauge.DataPoints[0].GetAsDouble() != 25 {
						t.Fatal(point)
					}
				}
			}
		}
		if seen != 6 {
			t.Fatal("host instruments missing from OTLP", seen)
		}
	}
}
