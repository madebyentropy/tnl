//go:build !js || !wasm

package observability

import (
	"context"
	"net/url"
	"slices"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	bridge "go.opentelemetry.io/contrib/bridges/prometheus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func runtimeMetricsProducer(runtime prometheus.Gatherer, endpoint string) sdkmetric.Producer {
	producer := bridge.NewMetricProducer(bridge.WithGatherer(runtime))
	if !cloudWatchMetricsEndpoint(endpoint) {
		return producer
	}
	return cloudWatchRuntimeProducer{producer}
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

type cloudWatchRuntimeProducer struct{ sdkmetric.Producer }

func (p cloudWatchRuntimeProducer) Produce(ctx context.Context) ([]metricdata.ScopeMetrics, error) {
	scopes, err := p.Producer.Produce(ctx)
	scopes = slices.Clone(scopes)
	for i := range scopes {
		metrics := make([]metricdata.Metrics, 0, len(scopes[i].Metrics)+1)
		for _, m := range scopes[i].Metrics {
			summary, ok := m.Data.(metricdata.Summary)
			if m.Name != "go_gc_duration_seconds" || !ok {
				metrics = append(metrics, m)
				continue
			}
			// GC durations are nonnegative. preserve their cumulative count and
			// sum without inventing histogram buckets from sliding quantiles.
			count := metricdata.Sum[float64]{Temporality: metricdata.CumulativeTemporality, IsMonotonic: true}
			sum := metricdata.Sum[float64]{Temporality: metricdata.CumulativeTemporality, IsMonotonic: true}
			for _, point := range summary.DataPoints {
				dp := metricdata.DataPoint[float64]{Attributes: point.Attributes, StartTime: point.StartTime, Time: point.Time}
				dp.Value = float64(point.Count)
				count.DataPoints = append(count.DataPoints, dp)
				dp.Value = point.Sum
				sum.DataPoints = append(sum.DataPoints, dp)
			}
			metrics = append(metrics,
				metricdata.Metrics{Name: m.Name + "_count", Description: "Cumulative garbage collection pause count.", Unit: "{collection}", Data: count},
				metricdata.Metrics{Name: m.Name + "_sum", Description: "Cumulative garbage collection pause duration.", Unit: "s", Data: sum},
			)
		}
		scopes[i].Metrics = metrics
	}
	return scopes, err
}
