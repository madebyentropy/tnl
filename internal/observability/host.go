package observability

import (
	"context"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/metric"
)

const hostSampleInterval = 10 * time.Second

type hostSample struct {
	at                                     time.Time
	connections, memory, dropBaseline      bool
	count, limit, available, unreclaimable uint64
	drops                                  []uint64
	dropTotal                              uint64
}

type hostMetrics struct{ sample atomic.Pointer[hostSample] }

func (m *Metrics) initHostMetrics() {
	specs := []struct{ name, description string }{
		{"tnl_host_connection_count", "Linux conntrack entries, including recently closed connections; not process admission slots."},
		{"tnl_host_connection_limit", "Linux conntrack entry limit in this network namespace."},
		{"tnl_host_connection_utilization_percent", "Percentage of Linux conntrack entries used; can exceed 100 during limit changes."},
		{"tnl_host_memory_available_bytes", "Host MemAvailable, not container memory headroom."},
		{"tnl_host_kernel_unreclaimable_bytes", "Host SUnreclaim, including but not limited to conntrack memory."},
	}
	gauges := make([]metric.Float64ObservableGauge, len(specs))
	observables := make([]metric.Observable, 0, len(specs)+1)
	for i, spec := range specs {
		describe(m.meter, spec.name, spec.description, KindGauge, nil)
		gauges[i], _ = m.meter.Float64ObservableGauge(spec.name, metric.WithDescription(spec.description))
		observables = append(observables, gauges[i])
	}
	const drops = "tnl_host_connection_dropped_packets_total"
	const description = "Observed Linux conntrack drops since process startup; omits unavailable or reset intervals until a stable per-CPU baseline."
	describe(m.meter, drops, description, KindCounter, nil)
	counter, _ := m.meter.Float64ObservableCounter(drops, metric.WithDescription(description))
	observables = append(observables, counter)
	_, _ = m.meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
		s := m.host.sample.Load()
		// a stalled sampler must not make old observations look fresh forever.
		if s == nil || time.Since(s.at) > 2*hostSampleInterval {
			return nil
		}
		if s.connections {
			observer.ObserveFloat64(gauges[0], float64(s.count))
			observer.ObserveFloat64(gauges[1], float64(s.limit))
			observer.ObserveFloat64(gauges[2], float64(s.count)*100/float64(s.limit))
		}
		if s.memory {
			observer.ObserveFloat64(gauges[3], float64(s.available))
			observer.ObserveFloat64(gauges[4], float64(s.unreclaimable))
		}
		if s.dropBaseline {
			observer.ObserveFloat64(counter, float64(s.dropTotal))
		}
		return nil
	}, observables...)
}
