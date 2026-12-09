//go:build !js || !wasm

package observability

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/sdk/instrumentation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
	collectormetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	"google.golang.org/protobuf/proto"
)

type batchTestExporter struct {
	sdkmetric.Exporter
	export func(context.Context, *metricdata.ResourceMetrics) error
}

func (e batchTestExporter) Export(ctx context.Context, data *metricdata.ResourceMetrics) error {
	return e.export(ctx, data)
}

func metricBatchFixture(size int) metricdata.ResourceMetrics {
	points := make([]metricdata.DataPoint[int64], size)
	for i := range points {
		points[i] = metricdata.DataPoint[int64]{Time: time.Unix(100, 0), Value: int64(i)}
	}
	return metricdata.ResourceMetrics{
		Resource: resource.NewSchemaless(RoleKey.Value(RoleControl)),
		ScopeMetrics: []metricdata.ScopeMetrics{{
			Scope:   instrumentation.Scope{Name: "fixture", Version: "1"},
			Metrics: []metricdata.Metrics{{Name: "fixture", Description: "fixture metric", Unit: "s", Data: metricdata.Gauge[int64]{DataPoints: points}}},
		}},
	}
}

func TestMetricBatchBoundaries(t *testing.T) {
	for _, size := range []int{0, 999, 1000, 1001, 2000, 2001} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			source := metricBatchFixture(size)
			seen, calls := 0, 0
			exporter := batchTestExporter{export: func(_ context.Context, batch *metricdata.ResourceMetrics) error {
				calls++
				points := batch.ScopeMetrics[0].Metrics[0].Data.(metricdata.Gauge[int64]).DataPoints
				if len(points) == 0 || len(points) > metricBatchMaxDataPoints {
					t.Fatal("batch exceeded the point limit", len(points))
				}
				for _, point := range points {
					if point.Value != int64(seen) {
						t.Fatal("split lost, duplicated, or reordered points")
					}
					seen++
				}
				return nil
			}}
			if err := (batchMetricExporter{exporter}).Export(t.Context(), &source); err != nil {
				t.Fatal(err)
			}
			if seen != size || calls != (size+999)/1000 {
				t.Fatal("unexpected point or request count", seen, calls)
			}
		})
	}
}

func TestMetricBatchPreservesEverySupportedAggregation(t *testing.T) {
	const size = 1001
	intPoints := make([]metricdata.DataPoint[int64], size)
	floatPoints := make([]metricdata.DataPoint[float64], size)
	intHistograms := make([]metricdata.HistogramDataPoint[int64], size)
	floatHistograms := make([]metricdata.HistogramDataPoint[float64], size)
	intExponential := make([]metricdata.ExponentialHistogramDataPoint[int64], size)
	floatExponential := make([]metricdata.ExponentialHistogramDataPoint[float64], size)
	summaries := make([]metricdata.SummaryDataPoint, size)
	for i := range size {
		attrs := attribute.NewSet(attribute.Int("fixture", i))
		start, end := time.Unix(100, 0), time.Unix(200, 0)
		intPoints[i] = metricdata.DataPoint[int64]{Attributes: attrs, StartTime: start, Time: end, Value: int64(i), Exemplars: []metricdata.Exemplar[int64]{{Value: 1}}}
		floatPoints[i] = metricdata.DataPoint[float64]{Attributes: attrs, StartTime: start, Time: end, Value: float64(i), Exemplars: []metricdata.Exemplar[float64]{{Value: .5}}}
		intHistograms[i] = metricdata.HistogramDataPoint[int64]{Attributes: attrs, StartTime: start, Time: end, Count: 1, Bounds: []float64{1, 2}, BucketCounts: []uint64{0, 1, 0}, Sum: 2, Min: metricdata.NewExtrema[int64](2), Max: metricdata.NewExtrema[int64](2)}
		floatHistograms[i] = metricdata.HistogramDataPoint[float64]{Attributes: attrs, StartTime: start, Time: end, Count: 1, Bounds: []float64{1, 2}, BucketCounts: []uint64{0, 1, 0}, Sum: 1.5}
		intExponential[i] = metricdata.ExponentialHistogramDataPoint[int64]{Attributes: attrs, StartTime: start, Time: end, Count: 1, Sum: 2, Scale: 1, PositiveBucket: metricdata.ExponentialBucket{Offset: 1, Counts: []uint64{1}}}
		floatExponential[i] = metricdata.ExponentialHistogramDataPoint[float64]{Attributes: attrs, StartTime: start, Time: end, Count: 1, Sum: 1.5, Scale: 1, PositiveBucket: metricdata.ExponentialBucket{Offset: 1, Counts: []uint64{1}}}
		summaries[i] = metricdata.SummaryDataPoint{Attributes: attrs, StartTime: start, Time: end, Count: 1<<53 + 1, Sum: -.5, QuantileValues: []metricdata.QuantileValue{{Quantile: .5, Value: 1}}}
	}
	for _, data := range []metricdata.Aggregation{
		metricdata.Gauge[int64]{DataPoints: intPoints}, metricdata.Gauge[float64]{DataPoints: floatPoints},
		metricdata.Sum[int64]{DataPoints: intPoints, Temporality: metricdata.CumulativeTemporality, IsMonotonic: true},
		metricdata.Sum[float64]{DataPoints: floatPoints, Temporality: metricdata.DeltaTemporality},
		metricdata.Histogram[int64]{DataPoints: intHistograms, Temporality: metricdata.CumulativeTemporality},
		metricdata.Histogram[float64]{DataPoints: floatHistograms, Temporality: metricdata.DeltaTemporality},
		metricdata.ExponentialHistogram[int64]{DataPoints: intExponential, Temporality: metricdata.CumulativeTemporality},
		metricdata.ExponentialHistogram[float64]{DataPoints: floatExponential, Temporality: metricdata.DeltaTemporality},
		metricdata.Summary{DataPoints: summaries},
	} {
		t.Run(fmt.Sprintf("%T", data), func(t *testing.T) {
			source := metricBatchFixture(size)
			source.ScopeMetrics[0].Metrics[0].Data = data
			source.ScopeMetrics = append(source.ScopeMetrics, metricdata.ScopeMetrics{Scope: instrumentation.Scope{Name: "empty"}})
			seen, calls := 0, 0
			exporter := batchTestExporter{export: func(_ context.Context, batch *metricdata.ResourceMetrics) error {
				calls++
				if batch.Resource != source.Resource || len(batch.ScopeMetrics) != 1 || batch.ScopeMetrics[0].Scope != source.ScopeMetrics[0].Scope {
					t.Fatal("batch lost resource or instrumentation metadata")
				}
				actual := batch.ScopeMetrics[0].Metrics[0]
				expected := source.ScopeMetrics[0].Metrics[0]
				if actual.Name != expected.Name || actual.Description != expected.Description || actual.Unit != expected.Unit {
					t.Fatal("batch lost metric metadata")
				}
				actualData, expectedData := reflect.ValueOf(actual.Data), reflect.ValueOf(data)
				points := actualData.FieldByName("DataPoints")
				if !reflect.DeepEqual(points.Interface(), expectedData.FieldByName("DataPoints").Slice(seen, seen+points.Len()).Interface()) {
					t.Fatal("batch changed point values, timestamps, attributes, buckets, or exemplars")
				}
				// compare the aggregation metadata independently of its point slice.
				metadata := reflect.New(actualData.Type()).Elem()
				metadata.Set(actualData)
				metadata.FieldByName("DataPoints").Set(expectedData.FieldByName("DataPoints"))
				if !reflect.DeepEqual(metadata.Interface(), data) {
					t.Fatal("batch changed temporality or monotonicity")
				}
				seen += points.Len()
				return nil
			}}
			if err := (batchMetricExporter{exporter}).Export(t.Context(), &source); err != nil || seen != size || calls != 2 {
				t.Fatal("aggregation was not split intact", err, seen, calls)
			}
			if !reflect.DeepEqual(source.ScopeMetrics[0].Metrics[0].Data, data) {
				t.Fatal("batching mutated the source aggregation")
			}
		})
	}
}

func TestMetricBatchCountsAcrossScopes(t *testing.T) {
	const size = 1000
	points := make([]metricdata.DataPoint[float64], size)
	for i := range points {
		points[i] = metricdata.DataPoint[float64]{Value: float64(i)}
	}
	source := metricBatchFixture(1)
	source.ScopeMetrics = append(source.ScopeMetrics, metricdata.ScopeMetrics{
		Scope: instrumentation.Scope{Name: "other"},
		Metrics: []metricdata.Metrics{{
			Name: "other", Data: metricdata.Gauge[float64]{DataPoints: points},
		}},
	})
	counts, calls := map[string]int{}, 0
	exporter := batchTestExporter{export: func(_ context.Context, batch *metricdata.ResourceMetrics) error {
		calls++
		total := 0
		for _, scope := range batch.ScopeMetrics {
			for _, m := range scope.Metrics {
				n := reflect.ValueOf(m.Data).FieldByName("DataPoints").Len()
				counts[m.Name] += n
				total += n
				if m.Name != "fixture" && scope.Scope.Name != "other" {
					t.Fatal("batch lost its instrumentation scope")
				}
			}
		}
		if total > metricBatchMaxDataPoints {
			t.Fatal("batch exceeded the request limit", total)
		}
		return nil
	}}
	if err := (batchMetricExporter{exporter}).Export(t.Context(), &source); err != nil || calls != 2 {
		t.Fatal("multiple scopes were not batched", err, calls)
	}
	if !reflect.DeepEqual(counts, map[string]int{"fixture": 1, "other": size}) {
		t.Fatal("batch lost or duplicated points", counts)
	}
}

func TestMetricBatchStopsOnFailureOrCancellation(t *testing.T) {
	for _, mode := range []string{"failure", "cancel", "expired"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "expired" {
				cancel()
			}
			cause := errors.New("secret exporter failure")
			calls := 0
			exporter := batchTestExporter{export: func(exportCtx context.Context, _ *metricdata.ResourceMetrics) error {
				if exportCtx != ctx {
					t.Fatal("chunk replaced the shared caller context")
				}
				calls++
				if mode == "failure" && calls == 2 {
					return cause
				}
				if mode == "cancel" {
					cancel()
				}
				return nil
			}}
			source := metricBatchFixture(2001)
			err := (batchMetricExporter{exporter}).Export(ctx, &source)
			if mode == "failure" {
				if !errors.Is(err, cause) || calls != 2 {
					t.Fatal("failed chunk replayed completed chunks or continued exporting", err, calls)
				}
			} else if !errors.Is(err, context.Canceled) || mode == "cancel" && calls != 1 || mode == "expired" && calls != 0 {
				t.Fatal("canceled chunk escaped its shared bound", err, calls)
			}
		})
	}
}

func TestMetricBatchInvalidMetricsRemainClassifiedFailures(t *testing.T) {
	for _, data := range []metricdata.Aggregation{
		nil,
	} {
		state := &exportState{}
		exporter := &metricExporter{state: state, Exporter: batchMetricExporter{batchTestExporter{export: func(context.Context, *metricdata.ResourceMetrics) error {
			t.Fatal("invalid metric reached the receiver")
			return nil
		}}}}
		source := metricBatchFixture(1)
		source.ScopeMetrics[0].Metrics[0].Data = data
		err := exporter.Export(t.Context(), &source)
		var failure *ExportFailure
		if !errors.As(err, &failure) || failure.Code != "observability.metrics_export_failed" || failure.Classification != "request_rejected" ||
			failure.Retryable || failure.HTTPStatus != 0 || state.metricsFailures.Load() != 1 {
			t.Fatal("invalid input lost its classification or failure count", err)
		}
	}
}

func TestMetricBatchFailureKeepsJoinedCauses(t *testing.T) {
	rejection := &ExportFailure{Code: "observability.metrics_export_failed", Classification: "request_rejected", cause: errors.New("fixture rejection")}
	cleanup := errors.New("secret independent cleanup failure")
	err := metricExportFailure(errors.Join(rejection, cleanup), http.StatusOK)
	if !errors.Is(err, rejection) || !errors.Is(err, cleanup) || err.Classification != "request_rejected" || err.HTTPStatus != 0 {
		t.Fatal("local rejection lost its classification or independent causes", err)
	}
}

func TestMetricBatchHTTPRetriesOnlyCurrentChunk(t *testing.T) {
	for _, mode := range []string{"success", "retry", "partial", "oversize", "single-oversize"} {
		t.Run(mode, func(t *testing.T) {
			var mu sync.Mutex
			var firstValues []int64
			var sizes []int
			receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(io.LimitReader(r.Body, 5<<20))
				if err != nil {
					t.Error(err)
					return
				}
				var request collectormetrics.ExportMetricsServiceRequest
				if err := proto.Unmarshal(body, &request); err != nil {
					t.Error(err)
					return
				}
				points := request.ResourceMetrics[0].ScopeMetrics[0].Metrics[0].GetGauge().GetDataPoints()
				mu.Lock()
				firstValues = append(firstValues, points[0].GetAsInt())
				sizes = append(sizes, len(points))
				call := len(sizes)
				mu.Unlock()
				if mode == "retry" && call == 2 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if mode == "oversize" && len(points) > 600 || mode == "single-oversize" {
					w.WriteHeader(http.StatusRequestEntityTooLarge)
					return
				}
				response := &collectormetrics.ExportMetricsServiceResponse{}
				if mode == "partial" && call == 2 {
					response.PartialSuccess = &collectormetrics.ExportMetricsPartialSuccess{RejectedDataPoints: 1, ErrorMessage: "secret receiver rejection"}
				}
				wire, _ := proto.Marshal(response)
				w.Header().Set("Content-Type", "application/x-protobuf")
				_, _ = w.Write(wire)
			}))
			defer receiver.Close()
			signal := SignalConfig{Timeout: time.Second, TLS: receiver.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
			backend, err := otlpmetrichttp.New(t.Context(), otlpmetrichttp.WithEndpointURL(receiver.URL+"/v1/metrics"), otlpmetrichttp.WithHTTPClient(signal.client()),
				otlpmetrichttp.WithRetry(otlpmetrichttp.RetryConfig{Enabled: true, InitialInterval: time.Millisecond, MaxInterval: time.Millisecond, MaxElapsedTime: time.Second}))
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Shutdown(context.Background())
			state := &exportState{}
			exporter := &metricExporter{Exporter: batchMetricExporter{backend}, state: state}
			source := metricBatchFixture(2001)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err = exporter.Export(ctx, &source)
			if mode == "partial" {
				assertPartialMetricRejection(t, err)
			} else if mode == "single-oversize" {
				var failure *ExportFailure
				if !errors.As(err, &failure) || failure.Classification != "request_rejected" || failure.HTTPStatus != http.StatusRequestEntityTooLarge || failure.Retryable {
					t.Fatal("an oversized single point lost its failure", err)
				}
			} else if err != nil {
				t.Fatal("supported chunks were rejected", err)
			}
			wantFirst, wantSizes := []int64{0, 1000, 2000}, []int{1000, 1000, 1}
			var wantFailures int64
			switch mode {
			case "retry":
				wantFirst, wantSizes = []int64{0, 1000, 1000, 2000}, []int{1000, 1000, 1000, 1}
			case "partial":
				wantFirst, wantSizes, wantFailures = []int64{0, 1000}, []int{1000, 1000}, 1
			case "oversize":
				wantFirst, wantSizes = []int64{0, 0, 500, 1000, 1000, 1500, 2000}, []int{1000, 500, 500, 1000, 500, 500, 1}
			case "single-oversize":
				wantFirst, wantSizes, wantFailures = make([]int64, 10), []int{1000, 500, 250, 125, 62, 31, 15, 7, 3, 1}, 1
			}
			mu.Lock()
			defer mu.Unlock()
			if !reflect.DeepEqual(firstValues, wantFirst) || !reflect.DeepEqual(sizes, wantSizes) || state.metricsFailures.Load() != wantFailures {
				t.Fatal("HTTP chunk retry, point limit, or failure accounting changed", firstValues, sizes, state.metricsFailures.Load())
			}
		})
	}
}
