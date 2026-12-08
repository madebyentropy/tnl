package observability

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/observability/hostmetrics"
	collectormetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/proto"
)

func TestHostMetricsArePassiveAndOmitFailedReadings(t *testing.T) {
	m := New("ingress")
	defer m.Shutdown(context.Background())
	if text := metricsText(t, m); strings.Contains(text, "\ntnl_host_") {
		t.Fatal("disabled host metrics fabricated readings", text)
	}
	sample := hostmetrics.Sample{
		Time: time.Unix(1234, 0), Valid: true, Healthy: true, DroppedPackets: 3,
		Snapshot: hostmetrics.Snapshot{ConnectionCount: 50, ConnectionLimit: 100, MemoryAvailableBytes: 1024, KernelUnreclaimableBytes: 512},
	}
	m.ObserveHostSample(sample)
	for range 2 {
		text := metricsText(t, m)
		for _, expected := range []string{
			"tnl_host_connection_count 50", "tnl_host_connection_limit 100",
			"tnl_host_connection_utilization_percent 50", "tnl_host_memory_available_bytes 1024",
			"tnl_host_kernel_unreclaimable_bytes 512", "tnl_host_collector_healthy 1",
			"tnl_host_connection_dropped_packets_total 3", "tnl_host_sample_timestamp_seconds 1234",
		} {
			if !strings.Contains(text, expected+"\n") {
				t.Error("missing host reading", expected, text)
			}
		}
	}
	m.ObserveHostSample(hostmetrics.Sample{Time: time.Unix(1244, 0)})
	text := metricsText(t, m)
	if strings.Contains(text, "\ntnl_host_connection_count ") || !strings.Contains(text, "\ntnl_host_collector_healthy 0\n") ||
		!strings.Contains(text, "\ntnl_host_connection_dropped_packets_total 3\n") {
		t.Fatal("failed reading became idle or replayed a delta", text)
	}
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
	m.ObserveHostSample(hostmetrics.Sample{
		Time: time.Unix(1234, 0), Valid: true, Healthy: true, DroppedPackets: 7,
		Snapshot: hostmetrics.Snapshot{ConnectionCount: 25, ConnectionLimit: 100},
	})
	// collecting twice must not replay the most recent interval's delta.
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
		if seen != 8 {
			t.Fatal("host instruments missing from OTLP", seen)
		}
	}
}
