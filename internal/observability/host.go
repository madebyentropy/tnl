package observability

import (
	"context"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/metric"
)

const hostSampleInterval = 10 * time.Second

const (
	hostConnections = iota
	hostConnectionLimit
	hostConnectionUtilization
	hostMemoryAvailable
	hostKernelUnreclaimable
	hostMemoryTotal
	hostSwapTotal
	hostSwapUsed
	hostGaugeCount
)

var hostGauges = [hostGaugeCount]struct{ name, description string }{
	{"tnl_host_connection_count", "Linux conntrack entries, including recently closed connections; not process admission slots."},
	{"tnl_host_connection_limit", "Linux conntrack entry limit in this network namespace."},
	{"tnl_host_connection_utilization_percent", "Percentage of Linux conntrack entries used; can exceed 100 during limit changes."},
	{"tnl_host_memory_available_bytes", "Host MemAvailable, not container memory headroom."},
	{"tnl_host_kernel_unreclaimable_bytes", "Host SUnreclaim, including but not limited to conntrack memory."},
	{"tnl_host_memory_total_bytes", "Host MemTotal, not the container memory limit."},
	{"tnl_host_swap_total_bytes", "Host SwapTotal; zero means swap is not configured."},
	{"tnl_host_swap_used_bytes", "Host SwapTotal minus SwapFree; not cumulative swap activity."},
}

const (
	hostConnectionDrops = iota
	hostConnectionInsertFailures
	hostConnectionEarlyDrops
	hostSwapIn
	hostSwapOut
	hostOOMKills
	hostMemoryPressureSome
	hostMemoryPressureFull
	hostCounterCount
)

var hostCounters = [hostCounterCount]struct {
	name, description string
	divisor           float64
}{
	{"tnl_host_connection_dropped_packets_total", "Observed Linux conntrack drops since process startup; excludes unavailable/reset intervals and pre-start history.", 1},
	{"tnl_host_connection_insert_failures_total", "Observed per-CPU Linux conntrack insert_failed events; not all are packet drops or table exhaustion.", 1},
	{"tnl_host_connection_early_drops_total", "Observed per-CPU Linux conntrack early_drop evictions.", 1},
	{"tnl_host_swap_in_pages_total", "Observed host vmstat pswpin pages since process startup; not bytes.", 1},
	{"tnl_host_swap_out_pages_total", "Observed host vmstat pswpout pages since process startup; not bytes.", 1},
	{"tnl_host_oom_kills_total", "Observed host vmstat oom_kill events since process startup; not limited to this container.", 1},
	{"tnl_host_memory_pressure_some_seconds_total", "Observed host memory PSI some stall seconds; at least one task stalled. Excludes pre-start history and unknown/reset intervals.", 1e6},
	{"tnl_host_memory_pressure_full_seconds_total", "Observed host memory PSI full stall seconds; all non-idle tasks stalled. Excludes pre-start history and unknown/reset intervals.", 1e6},
}

type hostValue struct {
	value float64
	valid bool
}

type hostCounterValue struct {
	raw []uint64
	hostValue
}

type hostSample struct {
	at       time.Time
	gauges   [hostGaugeCount]hostValue
	counters [hostCounterCount]hostCounterValue
}

type hostMetrics struct{ sample atomic.Pointer[hostSample] }

func (m *Metrics) initHostMetrics() {
	gauges := make([]metric.Float64ObservableGauge, hostGaugeCount)
	counters := make([]metric.Float64ObservableCounter, hostCounterCount)
	observables := make([]metric.Observable, 0, hostGaugeCount+hostCounterCount)
	for i, spec := range hostGauges {
		describe(m.meter, spec.name, spec.description, KindGauge, nil)
		gauges[i], _ = m.meter.Float64ObservableGauge(spec.name, metric.WithDescription(spec.description))
		observables = append(observables, gauges[i])
	}
	for i, spec := range hostCounters {
		describe(m.meter, spec.name, spec.description, KindCounter, nil)
		counters[i], _ = m.meter.Float64ObservableCounter(spec.name, metric.WithDescription(spec.description))
		observables = append(observables, counters[i])
	}
	_, _ = m.meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
		s := m.host.sample.Load()
		// a stalled sampler must not make old observations look fresh forever.
		if s == nil || time.Since(s.at) > 2*hostSampleInterval {
			return nil
		}
		for i, reading := range s.gauges {
			if reading.valid {
				observer.ObserveFloat64(gauges[i], reading.value)
			}
		}
		for i, reading := range s.counters {
			if reading.valid {
				observer.ObserveFloat64(counters[i], reading.value)
			}
		}
		return nil
	}, observables...)
}
