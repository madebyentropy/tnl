//go:build !js || !wasm

package observability

import (
	"context"
	"errors"
	"net/http"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// bound OTLP requests independently of the receiver. 1,000 points also fits
// cloudwatch's point limit; HTTP 413 triggers further splitting by actual size.
// chunks share the caller's export deadline; a failed chunk stops the export.
const metricBatchMaxDataPoints = 1000

type batchMetricExporter struct{ sdkmetric.Exporter }

func (e batchMetricExporter) Export(ctx context.Context, source *metricdata.ResourceMetrics) error {
	return e.export(ctx, source, metricBatchMaxDataPoints)
}

func (e batchMetricExporter) export(ctx context.Context, source *metricdata.ResourceMetrics, limit int) error {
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
		for _, m := range scope.Metrics {
			size, ok := metricPointCount(m.Data)
			if !ok {
				return &ExportFailure{Code: "observability.metrics_export_failed", Classification: "request_rejected", cause: errors.New("unsupported metric aggregation")}
			}
			for from := 0; from < size; {
				if err := ctx.Err(); err != nil {
					return err
				}
				end := min(size, from+limit-points)
				part := metricRange(m, from, end)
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
	return flush()
}

func metricPointCount(data metricdata.Aggregation) (int, bool) {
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
	case metricdata.Summary:
		return len(d.DataPoints), true
	default:
		return 0, false
	}
}

func metricRange(m metricdata.Metrics, from, end int) metricdata.Metrics {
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
	case metricdata.Summary:
		d.DataPoints = d.DataPoints[from:end]
		m.Data = d
	}
	return m
}
