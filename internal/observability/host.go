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
	hostCPU
	hostBusiestCPU
	hostIOWait
	hostSteal
	hostSome10
	hostSome60
	hostFull10
	hostFull60
	hostZramBytes
	hostZramGrowth
	hostDiskSwap
	hostSampleTime
	hostIdleSince
	hostPressureTime
	hostConnectionPeak
	containerMemory
	containerMemoryLimit
	containerCPUQuota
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
	{"tnl_host_cpu_utilization_percent", "Whole-host busy CPU percentage, excluding idle, iowait and steal."},
	{"tnl_host_busiest_cpu_utilization_percent", "Highest busy percentage of one host CPU."},
	{"tnl_host_cpu_iowait_percent", "Whole-host CPU time waiting for I/O."},
	{"tnl_host_cpu_steal_percent", "Whole-host CPU time stolen by the hypervisor."},
	{"tnl_host_memory_pressure_some_percent", "Linux memory PSI some avg10 percentage."},
	{"tnl_host_memory_pressure_some_minute_percent", "Linux memory PSI some avg60 percentage."},
	{"tnl_host_memory_pressure_full_percent", "Linux memory PSI full avg10 percentage."},
	{"tnl_host_memory_pressure_full_minute_percent", "Linux memory PSI full avg60 percentage."},
	{"tnl_host_zram_physical_bytes", "Physical bytes occupied by memory-only zram swap devices."},
	{"tnl_host_zram_growth_bytes_per_second", "Per-device positive net physical growth over at least one minute."},
	{"tnl_host_disk_swap_devices", "Number of swap devices backed by disk; absent when inventory is unknown."},
	{"tnl_host_sample_timestamp_seconds", "Time of the latest complete host capacity sample; never an exporter timestamp."},
	{"tnl_host_idle_since_timestamp_seconds", "Beginning of uninterrupted healthy idle samples; zero means not idle, gaps and restarts reset it."},
	{"tnl_host_pressure_last_observed_timestamp_seconds", "Last qualified host pressure or immediate critical memory/OOM observation since startup; zero means none observed."},
	{"tnl_host_connection_utilization_peak_percent", "Highest observed conntrack utilization in the last 90 seconds, preserving peaks between minute exports."},
	{"tnl_container_memory_usage_bytes", "Memory charged to this process's cgroup, including charged cache; not process RSS."},
	{"tnl_container_memory_limit_bytes", "Effective finite memory limit across visible cgroup ancestors; absent when unlimited or unknown."},
	{"tnl_container_cpu_quota_cores", "Effective finite CPU bandwidth quota across visible cgroup ancestors; CPU shares are not a quota."},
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
	hostListenOverflows
	hostListenDrops
	hostRetransmits
	containerThrottledPeriods
	containerThrottledTime
	containerOOMEvents
	containerOOMKills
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
	{"tnl_network_tcp_listen_overflows_total", "Observed TCP listen queue overflows in this network namespace; not process-specific.", 1},
	{"tnl_network_tcp_listen_drops_total", "Observed TCP listen drops in this network namespace; not process-specific.", 1},
	{"tnl_network_tcp_retransmitted_segments_total", "Observed retransmitted TCP segments in this network namespace; not process-specific.", 1},
	{"tnl_container_cpu_throttled_periods_total", "Observed CPU bandwidth throttling periods for this process's cgroup.", 1},
	{"tnl_container_cpu_throttled_seconds_total", "Observed CPU bandwidth throttling time for this process's cgroup.", 1e9},
	{"tnl_container_memory_oom_events_total", "Observed cgroup v2 memory OOM events; not host OOMs or failed charges.", 1},
	{"tnl_container_memory_oom_kills_total", "Observed OOM kills charged to this process's cgroup, when supported.", 1},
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
	capacity capacitySample
}

type capacitySample struct {
	cpus       map[string][8]uint64
	zram       map[string]uint64
	swapKnown  bool
	compressed bool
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
