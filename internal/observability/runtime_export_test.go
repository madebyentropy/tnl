//go:build !js || !wasm

package observability

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	collectormetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/proto"
)

func TestRuntimeOTLPAndScrapeUseNativeOTelInstrumentation(t *testing.T) {
	for _, optIn := range []bool{false, true} {
		name, setting := "default", ""
		if optIn {
			name, setting = "opt-in", "go.memory.gc.cycles,go.memory.gc.pause.duration,go.cpu.time"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("OTEL_GO_X_RUNTIME_METRICS_OPTIN", setting)
			runtime.GC()
			var reject atomic.Bool
			var mu sync.Mutex
			var captured []*metricspb.Metric
			receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
				if err != nil {
					t.Error(err)
					return
				}
				var request collectormetrics.ExportMetricsServiceRequest
				if err := proto.Unmarshal(body, &request); err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				for _, resource := range request.ResourceMetrics {
					for _, scope := range resource.ScopeMetrics {
						if strings.Contains(scope.GetScope().GetName(), "bridges/prometheus") {
							t.Error("runtime export still uses the Prometheus bridge")
						}
						captured = append(captured, scope.Metrics...)
					}
				}
				mu.Unlock()
				response := &collectormetrics.ExportMetricsServiceResponse{}
				if reject.Load() {
					response.PartialSuccess = &collectormetrics.ExportMetricsPartialSuccess{RejectedDataPoints: 1, ErrorMessage: "secret receiver rejection"}
				}
				data, _ := proto.Marshal(response)
				w.Header().Set("Content-Type", "application/x-protobuf")
				_, _ = w.Write(data)
			}))
			defer receiver.Close()
			m, err := newOwner("control", Config{Interval: time.Hour, Metrics: SignalConfig{
				Endpoint: receiver.URL + "/v1/metrics", Timeout: time.Second,
				TLS: receiver.Client().Transport.(*http.Transport).TLSClientConfig.Clone(),
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Shutdown(context.Background())
			m.ObserveOperationContext(t.Context(), OpCreateServiceRun, nil, 25*time.Millisecond)
			for range 2 {
				if err := m.ForceFlush(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			mu.Lock()
			metrics := append([]*metricspb.Metric(nil), captured...)
			mu.Unlock()
			assertRuntimeContract(t, metrics)
			seen := map[string]*metricspb.Metric{}
			for _, metric := range metrics {
				if metric.GetSummary() != nil || strings.HasPrefix(metric.Name, "go_") {
					t.Fatal("legacy Go instrumentation or summary reached OTLP", metric.Name)
				}
				seen[metric.Name] = metric
			}
			for _, name := range []string{"go.memory.gc.cycles", "go.memory.gc.pause.duration", "go.cpu.time"} {
				if (seen[name] != nil) != optIn {
					t.Fatal("upstream runtime opt-in changed", name, optIn)
				}
			}
			for _, name := range []string{"process_cpu_seconds_total", "process_resident_memory_bytes", "process_start_time_seconds"} {
				if seen[name] == nil {
					t.Fatal("OS process observation missing from OTLP", name)
				}
			}
			for _, name := range []string{"go.schedule.duration", "go.memory.gc.pause.duration"} {
				if name == "go.memory.gc.pause.duration" && !optIn {
					continue
				}
				histogram := seen[name].GetHistogram()
				if histogram.GetAggregationTemporality() != metricspb.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE || len(histogram.GetDataPoints()) != 1 {
					t.Fatal("runtime distribution is not a cumulative histogram", name)
				}
				point := histogram.DataPoints[0]
				var count uint64
				for _, n := range point.BucketCounts {
					count += n
				}
				if len(point.ExplicitBounds) == 0 || len(point.BucketCounts) != len(point.ExplicitBounds)+1 || point.Count == 0 || point.Count != count {
					t.Fatal("runtime histogram lost actual observations or buckets", name)
				}
			}
			application := seen["tnl_control_operation_duration_seconds"].GetHistogram().GetDataPoints()
			if len(application) != 1 || application[0].Count != 1 || application[0].GetSum() != .025 {
				t.Fatal("runtime replacement changed application observations")
			}
			families, err := m.Gather()
			if err != nil {
				t.Fatal(err)
			}
			scraped := map[string]*dto.MetricFamily{}
			for _, family := range families {
				if family.GetType() == dto.MetricType_SUMMARY || family.GetName() == "go_gc_duration_seconds" {
					t.Fatal("scrape still contains a legacy summary")
				}
				scraped[family.GetName()] = family
			}
			for _, name := range []string{"go_goroutine_count", "go_memory_used", "go_schedule_duration", "process_resident_memory_bytes", "process_start_time_seconds"} {
				if scraped[name] == nil {
					t.Fatal("native runtime or process observation missing from scrape", name)
				}
			}
			if (scraped["go_memory_gc_pause_duration"] != nil) != optIn {
				t.Fatal("scrape and OTLP disagree on the runtime opt-in")
			}
			for range 2 {
				reject.Store(true)
				assertPartialMetricRejection(t, m.ForceFlush(t.Context()))
			}
			failures, err := m.Gather()
			if err != nil {
				t.Fatal(err)
			}
			seenFailures := false
			for _, family := range failures {
				if family.GetName() == "tnl_observability_export_failures_total" {
					for _, point := range family.Metric {
						for _, label := range point.Label {
							if label.GetName() == "tnl_signal" && label.GetValue() == "metrics" {
								seenFailures = true
								if point.GetCounter().GetValue() != 2 {
									t.Fatal("genuine partial rejections lost failure accounting")
								}
							}
						}
					}
				}
			}
			if !seenFailures {
				t.Fatal("export failure accounting disappeared from the scrape")
			}
			// do not manufacture another shutdown rejection during cleanup.
			reject.Store(false)
		})
	}
}

func assertPartialMetricRejection(t *testing.T, err error) {
	t.Helper()
	var failure *ExportFailure
	if !errors.As(err, &failure) || failure.HTTPStatus != 200 || failure.Classification != "partial_rejection" || failure.Retryable ||
		strings.Contains(err.Error(), "secret") {
		t.Fatal("partial rejection lost its safe classification", err)
	}
}
