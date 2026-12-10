//go:build !js || !wasm

package observability

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	collectormetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/proto"
)

func knownHostSample() hostSample {
	var sampler hostSampler
	first := readHostSample(hostProcFixture())
	sampler.sample(first, time.Now())
	next := readHostSample(hostProcFixture())
	next.counters[hostConnectionDrops].raw[0] += 3
	next.counters[hostConnectionInsertFailures].raw[0] += 6
	next.counters[hostConnectionEarlyDrops].raw[0] += 2
	next.counters[hostSwapIn].raw[0] += 4
	next.counters[hostSwapOut].raw[0] += 5
	next.counters[hostOOMKills].raw[0]++
	next.counters[hostMemoryPressureSome].raw[0] += 250000
	next.counters[hostMemoryPressureFull].raw[0] += 125000
	return sampler.sample(next, time.Now())
}

func TestHostMetricsArePassiveAndOmitUnknownReadings(t *testing.T) {
	m := New("ingress")
	defer m.Shutdown(context.Background())
	if text := metricsText(t, m); strings.Contains(text, "\ntnl_host_") {
		t.Fatal("isolated owner fabricated readings", text)
	}
	sample := knownHostSample()
	m.host.sample.Store(&sample)
	for range 2 {
		text := metricsText(t, m)
		for _, expected := range []string{
			"tnl_host_connection_count 32768", "tnl_host_connection_limit 65536",
			"tnl_host_connection_utilization_percent 50", "tnl_host_memory_available_bytes 1.264128e+07",
			"tnl_host_kernel_unreclaimable_bytes 466944", "tnl_host_connection_dropped_packets_total 3",
			"tnl_host_memory_total_bytes 8.192e+09", "tnl_host_swap_total_bytes 8.388608e+06",
			"tnl_host_swap_used_bytes 2.097152e+06", "tnl_host_swap_in_pages_total 4",
			"tnl_host_swap_out_pages_total 5", "tnl_host_oom_kills_total 1",
			"tnl_host_memory_pressure_some_seconds_total 0.25", "tnl_host_memory_pressure_full_seconds_total 0.125",
			"tnl_host_connection_insert_failures_total 6", "tnl_host_connection_early_drops_total 2",
		} {
			if !strings.Contains(text, expected+"\n") {
				t.Error("missing host reading", expected, text)
			}
		}
	}
	stale := knownHostSample()
	stale.at = time.Now().Add(-3 * hostSampleInterval)
	for _, sample := range []hostSample{
		{at: time.Now()}, // unavailable counters are not zero pressure.
		stale,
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

func TestHostOTLPUsesGaugesAndCumulativeCounters(t *testing.T) {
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
	sample := knownHostSample()
	m.host.sample.Store(&sample)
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
					counter := slices.IndexFunc(hostCounters[:], func(spec struct {
						name, description string
						divisor           float64
					}) bool {
						return spec.name == point.Name
					})
					if counter >= 0 {
						sum := point.GetSum()
						if sum == nil || !sum.IsMonotonic || sum.AggregationTemporality != metricspb.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE ||
							len(sum.DataPoints) != 1 || sum.DataPoints[0].GetAsDouble() != sample.counters[counter].value || len(sum.DataPoints[0].Attributes) != 0 {
							t.Fatal("host counter changed contract", point)
						}
						continue
					}
					gauge := point.GetGauge()
					if gauge == nil || len(gauge.DataPoints) != 1 || len(gauge.DataPoints[0].Attributes) != 0 {
						t.Fatal("host observation is not an unlabelled gauge", point)
					}
					if point.Name == "tnl_host_connection_utilization_percent" && gauge.DataPoints[0].GetAsDouble() != 50 {
						t.Fatal(point)
					}
				}
			}
		}
		expected := 0
		for _, v := range sample.gauges {
			if v.valid {
				expected++
			}
		}
		for _, v := range sample.counters {
			if v.valid {
				expected++
			}
		}
		if seen != expected {
			t.Fatal("host instruments missing from OTLP", seen)
		}
	}
}
