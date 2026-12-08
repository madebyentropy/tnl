//go:build !js || !wasm

package observability

import (
	"context"
	"math"
	"os"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/process"
	"go.opentelemetry.io/otel/metric"
)

// processStats reads only this process. unavailable OS measurements are omitted,
// not reported as zero, and never prevent unrelated telemetry from exporting.
type processStats interface {
	TimesWithContext(context.Context) (*cpu.TimesStat, error)
	MemoryInfoWithContext(context.Context) (*process.MemoryInfoStat, error)
	NumFDsWithContext(context.Context) (int32, error)
	RlimitWithContext(context.Context) ([]process.RlimitStat, error)
	CreateTimeWithContext(context.Context) (int64, error)
}

func currentProcess() processStats {
	return &process.Process{Pid: int32(os.Getpid())}
}

func registerProcessMetrics(meter metric.Meter, p processStats) error {
	cpuTime, err := meter.Float64ObservableCounter("process_cpu_seconds_total", metric.WithUnit("s"), metric.WithDescription("Cumulative user and system process CPU time."))
	if err != nil {
		return err
	}
	type gaugeSpec struct{ name, unit, description string }
	specs := []gaugeSpec{
		{"process_resident_memory_bytes", "By", "Resident process memory."},
		{"process_virtual_memory_bytes", "By", "Virtual process memory."},
		{"process_start_time_seconds", "s", "Process start Unix timestamp in seconds."},
		{"process_open_fds", "{file_descriptor}", "Current open file descriptors when supported."},
		{"process_max_fds", "{file_descriptor}", "Soft file descriptor limit when supported."},
	}
	gauges := make([]metric.Float64ObservableGauge, len(specs))
	instruments := []metric.Observable{cpuTime}
	for i, spec := range specs {
		gauges[i], err = meter.Float64ObservableGauge(spec.name, metric.WithUnit(spec.unit), metric.WithDescription(spec.description))
		if err != nil {
			return err
		}
		instruments = append(instruments, gauges[i])
	}
	// gopsutil caches process creation time without synchronization. share that
	// stable start time across collections, but never call the reader in parallel.
	var mu sync.Mutex
	_, err = meter.RegisterCallback(func(ctx context.Context, observer metric.Observer) error {
		mu.Lock()
		defer mu.Unlock()
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if ctx.Err() != nil {
			return nil
		}
		if times, err := p.TimesWithContext(ctx); err == nil && times != nil && finiteNonnegative(times.User) && finiteNonnegative(times.System) && finiteNonnegative(times.User+times.System) {
			observer.ObserveFloat64(cpuTime, times.User+times.System)
		}
		if memory, err := p.MemoryInfoWithContext(ctx); err == nil && memory != nil {
			observer.ObserveFloat64(gauges[0], float64(memory.RSS))
			observer.ObserveFloat64(gauges[1], float64(memory.VMS))
		}
		if started, err := p.CreateTimeWithContext(ctx); err == nil && started > 0 {
			observer.ObserveFloat64(gauges[2], float64(started)/1000)
		}
		if open, err := p.NumFDsWithContext(ctx); err == nil && open >= 0 {
			observer.ObserveFloat64(gauges[3], float64(open))
		}
		if limits, err := p.RlimitWithContext(ctx); err == nil {
			for _, limit := range limits {
				if limit.Resource == process.RLIMIT_NOFILE && limit.Soft != math.MaxUint64 {
					observer.ObserveFloat64(gauges[4], float64(limit.Soft))
					break
				}
			}
		}
		return nil
	}, instruments...)
	return err
}
