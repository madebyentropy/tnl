package observability

import (
	"context"
	"sync/atomic"

	"github.com/madebyentropy/tnl/internal/observability/hostmetrics"
	"go.opentelemetry.io/otel/metric"
)

type hostMetrics struct {
	sample atomic.Pointer[hostmetrics.Sample]
	drops  *counter
}

func (m *Metrics) initHostMetrics() {
	m.host.drops = newCounter(m.meter, "tnl_host_connection_dropped_packets_total", "New Linux conntrack packet drops after a stable per-CPU baseline; excludes historical drops and unknown intervals.")
	specs := []struct{ name, description string }{
		{"tnl_host_connection_count", "Linux conntrack entries, including recently closed connections; not process admission slots."},
		{"tnl_host_connection_limit", "Linux conntrack entry limit in this network namespace."},
		{"tnl_host_connection_utilization_percent", "Percentage of Linux conntrack entries used; can exceed 100 during limit changes."},
		{"tnl_host_memory_available_bytes", "Host MemAvailable, not container memory headroom."},
		{"tnl_host_kernel_unreclaimable_bytes", "Host SUnreclaim, including but not limited to conntrack memory."},
		{"tnl_host_collector_healthy", "One after consecutive complete reads with a stable drop baseline; zero on initialization, read failure, CPU-count change or counter reset."},
		{"tnl_host_sample_timestamp_seconds", "Time of the last host sampling attempt; passive reads do not refresh it."},
	}
	instruments := make([]metric.Float64ObservableGauge, len(specs))
	for i, spec := range specs {
		describe(m.meter, spec.name, spec.description, KindGauge, nil)
		instruments[i], _ = m.meter.Float64ObservableGauge(spec.name, metric.WithDescription(spec.description))
	}
	_, _ = m.meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
		sample := m.host.sample.Load()
		if sample == nil {
			return nil
		}
		healthy := float64(0)
		if sample.Healthy {
			healthy = 1
		}
		observer.ObserveFloat64(instruments[5], healthy)
		observer.ObserveFloat64(instruments[6], float64(sample.Time.UnixMilli())/1000)
		if sample.Valid {
			values := []float64{float64(sample.ConnectionCount), float64(sample.ConnectionLimit), sample.ConnectionUtilization(), float64(sample.MemoryAvailableBytes), float64(sample.KernelUnreclaimableBytes)}
			for i, value := range values {
				observer.ObserveFloat64(instruments[i], value)
			}
		}
		return nil
	}, observableHostGauges(instruments)...)
}

func observableHostGauges(gauges []metric.Float64ObservableGauge) []metric.Observable {
	result := make([]metric.Observable, len(gauges))
	for i, gauge := range gauges {
		result[i] = gauge
	}
	return result
}

// ObserveHostSample publishes a completed sample. scrapes and OTLP collection
// only read this snapshot; neither performs proc I/O nor manufactures samples.
func (m *Metrics) ObserveHostSample(sample hostmetrics.Sample) {
	if m == nil {
		return
	}
	sample.Drops = nil
	m.host.sample.Store(&sample)
	if sample.Healthy {
		m.host.drops.Add(float64(sample.DroppedPackets))
	}
}
