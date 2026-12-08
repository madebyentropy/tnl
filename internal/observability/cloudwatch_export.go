//go:build !js || !wasm

package observability

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// cloudwatch limits each metrics request to 1,000 datapoints, after conversion.
// chunks share the caller's export deadline; a failed chunk stops the export.
const cloudWatchMaxDataPoints = 1000

func receiverMetricExporter(exporter sdkmetric.Exporter, endpoint string) sdkmetric.Exporter {
	if !cloudWatchMetricsEndpoint(endpoint) {
		return exporter
	}
	return cloudWatchMetricExporter{exporter}
}

// cloudwatch rejects OTLP summaries even when it accepts the rest of a batch.
// adapt only its standard regional metrics endpoint, not other OTLP receivers.
func cloudWatchMetricsEndpoint(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.Path != "/v1/metrics" || u.Port() != "" && u.Port() != "443" {
		return false
	}
	host, ok := strings.CutPrefix(strings.ToLower(u.Hostname()), "monitoring.")
	if !ok {
		return false
	}
	region, ok := strings.CutSuffix(host, ".amazonaws.com")
	return ok && region != "" && !strings.Contains(region, ".")
}

type cloudWatchMetricExporter struct{ sdkmetric.Exporter }

func (e cloudWatchMetricExporter) Export(ctx context.Context, source *metricdata.ResourceMetrics) error {
	return e.export(ctx, source, cloudWatchMaxDataPoints)
}

func (e cloudWatchMetricExporter) export(ctx context.Context, source *metricdata.ResourceMetrics, limit int) error {
	batch := metricdata.ResourceMetrics{Resource: source.Resource}
	points := 0
	flush := func() error {
		if points == 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// the OTLP exporter retries this chunk only, never completed chunks.
		observation, _ := ctx.Value(exportObservationKey{}).(*exportObservation)
		if observation != nil {
			observation.status.Store(0)
		}
		if err := e.Exporter.Export(ctx, &batch); err != nil {
			// use the receiver's actual encoded-size rejection, not a second
			// OTLP serializer or an estimate based on the in-memory structs.
			if points <= 1 || observation == nil || observation.status.Load() != http.StatusRequestEntityTooLarge {
				return err
			}
			if err := e.export(ctx, &batch, points/2); err != nil {
				return err
			}
		}
		batch.ScopeMetrics, points = nil, 0
		return nil
	}
	for _, scope := range source.ScopeMetrics {
		names := make(map[string]struct{}, len(scope.Metrics))
		for _, m := range scope.Metrics {
			metrics := []metricdata.Metrics{m}
			if summary, ok := m.Data.(metricdata.Summary); ok {
				var err error
				metrics, err = cloudWatchSummary(m, summary)
				if err != nil {
					return err
				}
			}
			for _, converted := range metrics {
				if _, exists := names[converted.Name]; exists {
					return cloudWatchMetricFailure("converted metric names conflict within an instrumentation scope")
				}
				names[converted.Name] = struct{}{}
				size, ok := cloudWatchPointCount(converted.Data)
				if !ok {
					return cloudWatchMetricFailure("unsupported metric aggregation")
				}
				for from := 0; from < size; {
					if err := ctx.Err(); err != nil {
						return err
					}
					end := min(size, from+limit-points)
					part := cloudWatchMetricRange(converted, from, end)
					last := len(batch.ScopeMetrics) - 1
					if last < 0 || batch.ScopeMetrics[last].Scope != scope.Scope {
						batch.ScopeMetrics = append(batch.ScopeMetrics, metricdata.ScopeMetrics{Scope: scope.Scope})
						last++
					}
					batch.ScopeMetrics[last].Metrics = append(batch.ScopeMetrics[last].Metrics, part)
					points += end - from
					from = end
					if points == limit {
						if err := flush(); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	return flush()
}

func cloudWatchSummary(m metricdata.Metrics, summary metricdata.Summary) ([]metricdata.Metrics, error) {
	count := metricdata.Sum[int64]{Temporality: metricdata.CumulativeTemporality, IsMonotonic: true}
	// summaries can contain negative measurements, so their sum is not
	// necessarily monotonic. export its cumulative value as a gauge.
	sum := metricdata.Gauge[float64]{}
	quantiles := metricdata.Gauge[float64]{}
	for _, point := range summary.DataPoints {
		if point.Count > math.MaxInt64 {
			return nil, cloudWatchMetricFailure("summary count exceeds the OTLP integer range")
		}
		if _, exists := point.Attributes.Value(attribute.Key(summaryQuantile.Key())); exists {
			return nil, cloudWatchMetricFailure("summary uses the reserved quantile attribute")
		}
		dp := metricdata.DataPoint[float64]{Attributes: point.Attributes, StartTime: point.StartTime, Time: point.Time}
		count.DataPoints = append(count.DataPoints, metricdata.DataPoint[int64]{Attributes: point.Attributes, StartTime: point.StartTime, Time: point.Time, Value: int64(point.Count)})
		dp.Value = point.Sum
		sum.DataPoints = append(sum.DataPoints, dp)
		for _, q := range point.QuantileValues {
			// an empty summary has no quantiles; NaN denotes an undefined one.
			// neither is a zero observation or a histogram bucket.
			if point.Count == 0 || math.IsNaN(q.Value) {
				continue
			}
			dp.Attributes = attribute.NewSet(append(point.Attributes.ToSlice(), summaryQuantile.String(strconv.FormatFloat(q.Quantile, 'g', -1, 64)))...)
			dp.Value = q.Value
			quantiles.DataPoints = append(quantiles.DataPoints, dp)
		}
	}
	metrics := []metricdata.Metrics{
		{Name: m.Name + "_count", Description: m.Description, Unit: "{observation}", Data: count},
		{Name: m.Name + "_sum", Description: m.Description, Unit: m.Unit, Data: sum},
	}
	if len(quantiles.DataPoints) != 0 {
		metrics = append(metrics, metricdata.Metrics{Name: m.Name + "_quantile", Description: m.Description, Unit: m.Unit, Data: quantiles})
	}
	return metrics, nil
}

func cloudWatchMetricFailure(message string) *ExportFailure {
	return &ExportFailure{Code: "observability.metrics_export_failed", Classification: "request_rejected", cause: errors.New(message)}
}

func cloudWatchPointCount(data metricdata.Aggregation) (int, bool) {
	switch d := data.(type) {
	case metricdata.Gauge[int64]:
		return len(d.DataPoints), true
	case metricdata.Gauge[float64]:
		return len(d.DataPoints), true
	case metricdata.Sum[int64]:
		return len(d.DataPoints), true
	case metricdata.Sum[float64]:
		return len(d.DataPoints), true
	case metricdata.Histogram[int64]:
		return len(d.DataPoints), true
	case metricdata.Histogram[float64]:
		return len(d.DataPoints), true
	case metricdata.ExponentialHistogram[int64]:
		return len(d.DataPoints), true
	case metricdata.ExponentialHistogram[float64]:
		return len(d.DataPoints), true
	default:
		return 0, false
	}
}

func cloudWatchMetricRange(m metricdata.Metrics, from, end int) metricdata.Metrics {
	switch d := m.Data.(type) {
	case metricdata.Gauge[int64]:
		d.DataPoints = d.DataPoints[from:end]
		m.Data = d
	case metricdata.Gauge[float64]:
		d.DataPoints = d.DataPoints[from:end]
		m.Data = d
	case metricdata.Sum[int64]:
		d.DataPoints = d.DataPoints[from:end]
		m.Data = d
	case metricdata.Sum[float64]:
		d.DataPoints = d.DataPoints[from:end]
		m.Data = d
	case metricdata.Histogram[int64]:
		d.DataPoints = d.DataPoints[from:end]
		m.Data = d
	case metricdata.Histogram[float64]:
		d.DataPoints = d.DataPoints[from:end]
		m.Data = d
	case metricdata.ExponentialHistogram[int64]:
		d.DataPoints = d.DataPoints[from:end]
		m.Data = d
	case metricdata.ExponentialHistogram[float64]:
		d.DataPoints = d.DataPoints[from:end]
		m.Data = d
	}
	return m
}
