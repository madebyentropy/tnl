//go:build !js || !wasm

package observability

import (
	"context"
	"errors"
	"math"
	"runtime"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/process"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

type processStatsFixture struct {
	t       *testing.T
	cpuErr  error
	osErr   error
	invalid bool
}

func (f processStatsFixture) TimesWithContext(ctx context.Context) (*cpu.TimesStat, error) {
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > time.Second {
		f.t.Fatal("process collection lost its bounded deadline")
	}
	if f.invalid {
		return &cpu.TimesStat{User: math.NaN()}, nil
	}
	return &cpu.TimesStat{User: 12, System: .5}, f.cpuErr
}

func (f processStatsFixture) MemoryInfoWithContext(context.Context) (*process.MemoryInfoStat, error) {
	return &process.MemoryInfoStat{RSS: 4096, VMS: 8192}, f.osErr
}

func (f processStatsFixture) NumFDsWithContext(context.Context) (int32, error) {
	if f.invalid {
		return -1, nil
	}
	return 7, f.osErr
}

func (f processStatsFixture) RlimitWithContext(context.Context) ([]process.RlimitStat, error) {
	soft := uint64(1024)
	if f.invalid {
		soft = math.MaxUint64
	}
	return []process.RlimitStat{{Resource: process.RLIMIT_NOFILE, Soft: soft, Hard: 2048}}, f.osErr
}

func (f processStatsFixture) CreateTimeWithContext(context.Context) (int64, error) {
	if f.invalid {
		return 0, nil
	}
	return 1234567, f.osErr
}

func TestProcessMetricsUseOTelAndOmitUnavailableMeasurements(t *testing.T) {
	for _, mode := range []string{"all", "unsupported", "cpu-unavailable", "invalid"} {
		t.Run(mode, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			defer provider.Shutdown(context.Background())
			fixture := processStatsFixture{t: t, invalid: mode == "invalid"}
			if mode == "unsupported" {
				fixture.osErr, fixture.cpuErr = errors.New("unsupported OS measurements"), errors.New("unsupported CPU")
			}
			if mode == "cpu-unavailable" {
				fixture.cpuErr = errors.New("CPU read failed")
			}
			if err := registerProcessMetrics(provider.Meter(scope), fixture); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				var data metricdata.ResourceMetrics
				if err := reader.Collect(t.Context(), &data); err != nil {
					t.Fatal("one missing OS measurement blocked collection", err)
				}
				values := map[string]float64{}
				for _, scope := range data.ScopeMetrics {
					for _, m := range scope.Metrics {
						switch d := m.Data.(type) {
						case metricdata.Sum[float64]:
							if m.Name != "process_cpu_seconds_total" || !d.IsMonotonic || d.Temporality != metricdata.CumulativeTemporality || len(d.DataPoints) != 1 {
								t.Fatal("process CPU is not a cumulative counter")
							}
							values[m.Name] = d.DataPoints[0].Value
						case metricdata.Gauge[float64]:
							if len(d.DataPoints) != 1 {
								t.Fatal("process gauge lost its sample")
							}
							values[m.Name] = d.DataPoints[0].Value
						default:
							t.Fatal("process measurements acquired a non-native type", m.Name)
						}
					}
				}
				want := map[string]float64{
					"process_cpu_seconds_total": 12.5, "process_resident_memory_bytes": 4096,
					"process_virtual_memory_bytes": 8192, "process_start_time_seconds": 1234.567,
					"process_open_fds": 7, "process_max_fds": 1024,
				}
				if mode == "unsupported" {
					clear(want)
				}
				if mode == "cpu-unavailable" || mode == "invalid" {
					delete(want, "process_cpu_seconds_total")
				}
				if mode == "invalid" {
					for _, name := range []string{"process_start_time_seconds", "process_open_fds", "process_max_fds"} {
						delete(want, name)
					}
				}
				if len(values) != len(want) {
					t.Fatal("unavailable observations became zero or stale values", values, want)
				}
				for name, expected := range want {
					if actual, ok := values[name]; !ok || actual != expected {
						t.Fatal("process measurement changed", name, actual, expected)
					}
				}
			}
		})
	}
}

func TestProcessMetricsReadCurrentProcess(t *testing.T) {
	m := New("control")
	defer m.Shutdown(t.Context())
	var start float64
	for range 2 {
		families, err := m.Gather()
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]float64{}
		for _, family := range families {
			if len(family.Metric) == 1 && family.Metric[0].Gauge != nil {
				seen[family.GetName()] = family.Metric[0].GetGauge().GetValue()
			}
		}
		for _, name := range []string{"process_resident_memory_bytes", "process_start_time_seconds"} {
			if seen[name] <= 0 {
				t.Fatal("current process observation is missing", name)
			}
		}
		if runtime.GOOS == "linux" && (seen["process_open_fds"] <= 0 || seen["process_max_fds"] < seen["process_open_fds"]) {
			t.Fatal("Linux file descriptor observations are missing or inconsistent", seen)
		}
		if start != 0 && seen["process_start_time_seconds"] != start {
			t.Fatal("one process changed its start time across collections")
		}
		start = seen["process_start_time_seconds"]
	}
}

func TestProcessMetricsDoNotReuseUnavailableSamples(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer provider.Shutdown(context.Background())
	fixture := &processStatsFixture{t: t}
	if err := registerProcessMetrics(provider.Meter(scope), fixture); err != nil {
		t.Fatal(err)
	}
	var before metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &before); err != nil || len(before.ScopeMetrics) == 0 {
		t.Fatal("initial OS measurements missing", err)
	}
	fixture.osErr, fixture.cpuErr = errors.New("OS readings unavailable"), errors.New("CPU unavailable")
	var after metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &after); err != nil {
		t.Fatal(err)
	}
	for _, scope := range after.ScopeMetrics {
		if len(scope.Metrics) != 0 {
			t.Fatal("failed OS readings reused a previous sample", scope.Metrics)
		}
	}
}
