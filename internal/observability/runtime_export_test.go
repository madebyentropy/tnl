//go:build !js || !wasm

package observability

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/sdk/instrumentation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
	collectormetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/proto"
)

const cloudWatchTestEndpoint = "https://monitoring.us-east-1.amazonaws.com/v1/metrics"

func TestCloudWatchMetricsEndpoint(t *testing.T) {
	for _, endpoint := range []string{
		cloudWatchTestEndpoint,
		"https://monitoring.us-west-1.amazonaws.com:443/v1/metrics",
		"https://MONITORING.eu-west-1.amazonaws.com/v1/metrics",
	} {
		if !cloudWatchMetricsEndpoint(endpoint) {
			t.Error("CloudWatch endpoint was not recognized", endpoint)
		}
	}
	for _, endpoint := range []string{
		"", "://invalid", "http://monitoring.us-east-1.amazonaws.com/v1/metrics",
		"https://collector.example.com/v1/metrics",
		"https://monitoring.us-east-1.amazonaws.com.example.com/v1/metrics",
		"https://monitoring.example.us-east-1.amazonaws.com/v1/metrics",
		"https://monitoring..amazonaws.com/v1/metrics",
		"https://user@monitoring.us-east-1.amazonaws.com/v1/metrics",
		"https://monitoring.us-east-1.amazonaws.com:8443/v1/metrics",
		"https://monitoring.us-east-1.amazonaws.com/v1/traces",
		cloudWatchTestEndpoint + "/", cloudWatchTestEndpoint + "?",
		cloudWatchTestEndpoint + "?query=1", cloudWatchTestEndpoint + "#fragment",
	} {
		if cloudWatchMetricsEndpoint(endpoint) {
			t.Error("unrelated endpoint acquired the CloudWatch adapter", endpoint)
		}
	}
}

type runtimeProducerFunc func(context.Context) ([]metricdata.ScopeMetrics, error)

func (p runtimeProducerFunc) Produce(ctx context.Context) ([]metricdata.ScopeMetrics, error) {
	return p(ctx)
}

func TestCloudWatchGCCountersPreserveDataAndProducerFailure(t *testing.T) {
	start, end := time.Unix(100, 0), time.Unix(200, 0)
	points := []metricdata.SummaryDataPoint{
		{Attributes: attribute.NewSet(attribute.String("fixture", "first")), StartTime: start, Time: end, Count: 12, Sum: .25, QuantileValues: []metricdata.QuantileValue{{Quantile: .5, Value: .01}}},
		{Attributes: attribute.NewSet(attribute.String("fixture", "second")), StartTime: start, Time: end, Count: 0, Sum: 0},
	}
	summary := metricdata.Metrics{Name: "go_gc_duration_seconds", Data: metricdata.Summary{DataPoints: points}}
	gauge := metricdata.Metrics{Name: "go_goroutines", Data: metricdata.Gauge[int64]{DataPoints: []metricdata.DataPoint[int64]{{Value: 3}}}}
	other := metricdata.Metrics{Name: "other_summary", Data: summary.Data}
	scopes := []metricdata.ScopeMetrics{
		{Scope: instrumentation.Scope{Name: "fixture", Version: "1"}, Metrics: []metricdata.Metrics{gauge, summary, other}},
		{Scope: instrumentation.Scope{Name: "other"}, Metrics: []metricdata.Metrics{gauge}},
	}
	cause := errors.New("fixture producer failure")
	producer := cloudWatchRuntimeProducer{runtimeProducerFunc(func(ctx context.Context) ([]metricdata.ScopeMetrics, error) {
		if ctx != t.Context() {
			t.Error("producer context was replaced")
		}
		return scopes, cause
	})}
	got, err := producer.Produce(t.Context())
	if !errors.Is(err, cause) || len(got) != 2 || got[0].Scope != scopes[0].Scope || !reflect.DeepEqual(got[1], scopes[1]) {
		t.Fatal("producer cause or scope metadata changed", err)
	}
	if !reflect.DeepEqual(scopes[0].Metrics, []metricdata.Metrics{gauge, summary, other}) {
		t.Fatal("adapter mutated the producer's source metrics")
	}
	metrics := got[0].Metrics
	if len(metrics) != 4 || !reflect.DeepEqual(metrics[0], gauge) || !reflect.DeepEqual(metrics[3], other) {
		t.Fatal("adapter changed unrelated metrics")
	}
	for i, name := range []string{"go_gc_duration_seconds_count", "go_gc_duration_seconds_sum"} {
		m := metrics[i+1]
		sum, ok := m.Data.(metricdata.Sum[float64])
		if !ok || m.Name != name || !sum.IsMonotonic || sum.Temporality != metricdata.CumulativeTemporality || len(sum.DataPoints) != len(points) {
			t.Fatal("GC component is not a cumulative counter", m)
		}
		for j, source := range points {
			want := source.Sum
			if i == 0 {
				want = float64(source.Count)
			}
			point := sum.DataPoints[j]
			if point.Value != want || point.StartTime != start || point.Time != end || !point.Attributes.Equals(&source.Attributes) {
				t.Fatal("GC count, sum, attributes, or timestamps changed", point)
			}
		}
	}
}

func TestRuntimeMetricsProducerKeepsScrapeAndReceiverCompatibility(t *testing.T) {
	runtime := newRuntimeRegistry()
	for _, endpoint := range []string{"https://collector.invalid/v1/metrics", cloudWatchTestEndpoint} {
		scopes, err := runtimeMetricsProducer(runtime, endpoint).Produce(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, scope := range scopes {
			for _, m := range scope.Metrics {
				seen[m.Name] = true
			}
		}
		cloudWatch := endpoint == cloudWatchTestEndpoint
		if seen["go_gc_duration_seconds"] == cloudWatch ||
			seen["go_gc_duration_seconds_count"] != cloudWatch || seen["go_gc_duration_seconds_sum"] != cloudWatch ||
			!seen["go_goroutines"] || !seen["go_memstats_heap_alloc_bytes"] {
			t.Fatal("runtime receiver compatibility changed", endpoint, seen)
		}
	}
	families, err := runtime.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() == "go_gc_duration_seconds" && family.GetMetric()[0].GetSummary() != nil {
			return
		}
	}
	t.Fatal("CloudWatch adaptation removed the Prometheus summary")
}

func TestRuntimeOTLPExportCompatibilityAndPartialRejection(t *testing.T) {
	for _, endpoint := range []string{"https://collector.invalid/v1/metrics", cloudWatchTestEndpoint} {
		t.Run(endpoint, func(t *testing.T) {
			var reject atomic.Bool
			var mu sync.Mutex
			var captured *collectormetrics.ExportMetricsServiceRequest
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
				var rejected int64
				for _, resource := range request.ResourceMetrics {
					for _, scope := range resource.ScopeMetrics {
						for _, m := range scope.Metrics {
							rejected += int64(len(m.GetSummary().GetDataPoints()))
						}
					}
				}
				mu.Lock()
				captured = &request
				mu.Unlock()
				if reject.Load() {
					rejected++
				}
				response := &collectormetrics.ExportMetricsServiceResponse{}
				if rejected != 0 {
					response.PartialSuccess = &collectormetrics.ExportMetricsPartialSuccess{RejectedDataPoints: rejected, ErrorMessage: "secret receiver rejection"}
				}
				data, err := proto.Marshal(response)
				if err != nil {
					t.Error(err)
					return
				}
				w.Header().Set("Content-Type", "application/x-protobuf")
				_, _ = w.Write(data)
			}))
			defer receiver.Close()
			signal := SignalConfig{Endpoint: receiver.URL + "/v1/metrics", Timeout: time.Second, TLS: receiver.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
			exporter, err := otlpmetrichttp.New(t.Context(), otlpmetrichttp.WithEndpointURL(signal.Endpoint), otlpmetrichttp.WithHTTPClient(signal.client()))
			if err != nil {
				t.Fatal(err)
			}
			state := &exportState{}
			runtime := prometheus.NewRegistry()
			runtime.MustRegister(gcRuntimeFixture{})
			reader := sdkmetric.NewPeriodicReader(&metricExporter{Exporter: exporter, state: state},
				sdkmetric.WithInterval(time.Hour), sdkmetric.WithProducer(runtimeMetricsProducer(runtime, endpoint)))
			provider := sdkmetric.NewMeterProvider(sdkmetric.WithResource(resource.NewSchemaless(RoleKey.Value(RoleControl))), sdkmetric.WithReader(reader))
			defer provider.Shutdown(context.Background())
			meter := provider.Meter("fixture")
			histogram, err := meter.Float64Histogram("tnl_control_operation_duration_seconds")
			if err != nil {
				t.Fatal(err)
			}
			histogram.Record(t.Context(), .025)
			cloudWatch := endpoint == cloudWatchTestEndpoint
			for range 2 {
				err := provider.ForceFlush(t.Context())
				if cloudWatch && err != nil {
					t.Fatal("CloudWatch rejected adapted runtime metrics", err)
				}
				if !cloudWatch {
					assertPartialMetricRejection(t, err)
				}
			}
			mu.Lock()
			request := proto.Clone(captured).(*collectormetrics.ExportMetricsServiceRequest)
			mu.Unlock()
			seen := map[string]*metricspb.Metric{}
			for _, r := range request.ResourceMetrics {
				if len(r.Resource.Attributes) != 1 || r.Resource.Attributes[0].GetValue().GetStringValue() != "control" {
					t.Fatal("export lost the process resource")
				}
				for _, scope := range r.ScopeMetrics {
					for _, m := range scope.Metrics {
						seen[m.Name] = m
					}
				}
			}
			points := seen["tnl_control_operation_duration_seconds"].GetHistogram().GetDataPoints()
			if len(points) != 1 || points[0].GetCount() != 1 {
				t.Fatal("runtime adaptation changed application histogram data")
			}
			if cloudWatch {
				for name, value := range map[string]float64{"go_gc_duration_seconds_count": 12, "go_gc_duration_seconds_sum": .25} {
					sum := seen[name].GetSum()
					if !sum.GetIsMonotonic() || sum.GetAggregationTemporality() != metricspb.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE ||
						len(sum.GetDataPoints()) != 1 || sum.DataPoints[0].GetAsDouble() != value {
						t.Fatal("OTLP lost the GC cumulative counter", name, sum)
					}
				}
				if seen["go_gc_duration_seconds"] != nil || state.metricsFailures.Load() != 0 {
					t.Fatal("adapted batches still contained a summary or counted a failure")
				}
			} else if seen["go_gc_duration_seconds"].GetSummary() == nil || state.metricsFailures.Load() != 2 {
				t.Fatal("generic OTLP summary or partial-rejection accounting changed")
			}
			before := state.metricsFailures.Load()
			reject.Store(true)
			assertPartialMetricRejection(t, provider.ForceFlush(t.Context()))
			if state.metricsFailures.Load() != before+1 {
				t.Fatal("adapter hid a genuine partial export rejection")
			}
		})
	}
}

func assertPartialMetricRejection(t *testing.T, err error) {
	t.Helper()
	var failure *ExportFailure
	if !errors.As(err, &failure) || failure.HTTPStatus != 200 || failure.Classification != "response" || failure.Retryable ||
		strings.Contains(err.Error(), "secret") {
		t.Fatal("partial rejection lost its safe classification", err)
	}
}

type gcRuntimeFixture struct{}

func (gcRuntimeFixture) Describe(ch chan<- *prometheus.Desc) {
	ch <- prometheus.NewDesc("go_gc_duration_seconds", "GC pauses.", nil, nil)
}

func (gcRuntimeFixture) Collect(ch chan<- prometheus.Metric) {
	ch <- prometheus.MustNewConstSummary(prometheus.NewDesc("go_gc_duration_seconds", "GC pauses.", nil, nil), 12, .25, map[float64]float64{.5: .01})
}
