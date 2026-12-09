//go:build !js || !wasm

package observability

import (
	"math"
	"reflect"
	"testing"
	"time"
)

func TestHostCounterOverflowDoesNotWrap(t *testing.T) {
	for _, total := range []uint64{0, math.MaxUint64 - 1} {
		var sampler hostSampler
		sampler.previous[hostSwapIn] = []uint64{0, 0}
		sampler.total[hostSwapIn] = total
		var next hostSample
		next.counters[hostSwapIn].raw = []uint64{math.MaxUint64, 2}
		got := sampler.sample(next, time.Now())
		if got.counters[hostSwapIn].valid || sampler.total[hostSwapIn] != total {
			t.Fatal("overflow wrapped or published a partial delta", got)
		}
		// a valid zero-delta interval can resume without replaying the bad one.
		got = sampler.sample(next, time.Now())
		if !got.counters[hostSwapIn].valid || sampler.total[hostSwapIn] != total {
			t.Fatal("overflow corrupted the next baseline", got)
		}
	}
	var sampler hostSampler
	sampler.previous[hostSwapIn] = []uint64{0}
	sampler.total[hostSwapIn] = math.MaxUint64
	var next hostSample
	next.counters[hostSwapIn].raw = []uint64{1}
	if got := sampler.sample(next, time.Now()); got.counters[hostSwapIn].valid || sampler.total[hostSwapIn] != math.MaxUint64 {
		t.Fatal("cumulative total overflowed", got)
	}
}

func TestHostPressureAvailabilityIsIndependent(t *testing.T) {
	proc := hostProcFixture()
	got := readHostSample(proc)
	for gauge, value := range map[int]float64{hostMemoryTotal: 8000000 * 1024, hostSwapTotal: 8192 * 1024, hostSwapUsed: 2048 * 1024} {
		if got.gauges[gauge] != (hostValue{value, true}) {
			t.Fatal(gauge, got.gauges[gauge])
		}
	}
	delete(proc, "pressure/memory")
	proc["vmstat"].Data = []byte("pswpin 100\npswpout invalid\n")
	got = readHostSample(proc)
	if !reflect.DeepEqual(got.counters[hostSwapIn].raw, []uint64{100}) ||
		got.counters[hostSwapOut].raw != nil || got.counters[hostOOMKills].raw != nil ||
		got.counters[hostMemoryPressureSome].raw != nil || !got.gauges[hostMemoryAvailable].valid {
		t.Fatal("optional sources hid independent counters", got)
	}
}

func TestHostPressureRejectsInvalidIndividualFields(t *testing.T) {
	for _, tc := range []struct {
		path, text string
		counter    int
	}{
		{"vmstat", "pswpin -1\npswpout 2", hostSwapIn},
		{"vmstat", "pswpin 18446744073709551616\npswpout 2", hostSwapIn},
		{"vmstat", "pswpin 1\npswpin 2\npswpout 2", hostSwapIn},
		{"vmstat", "oom_kill secret\npswpout 2", hostOOMKills},
		{"pressure/memory", "some total=-1\nfull total=2", hostMemoryPressureSome},
		{"pressure/memory", "some total=18446744073709551616\nfull total=2", hostMemoryPressureSome},
		{"pressure/memory", "some avg10=0.00\nfull total=2", hostMemoryPressureSome},
		{"pressure/memory", "some total=1 total=2\nfull total=2", hostMemoryPressureSome},
		{"pressure/memory", "some total=1\nsome total=2\nfull total=2", hostMemoryPressureSome},
	} {
		proc := hostProcFixture()
		proc[tc.path].Data = []byte(tc.text)
		got := readHostSample(proc)
		if got.counters[tc.counter].raw != nil || !got.gauges[hostMemoryTotal].valid {
			t.Fatal(tc, got)
		}
		other := hostSwapOut
		if tc.path == "pressure/memory" {
			other = hostMemoryPressureFull
		}
		if !reflect.DeepEqual(got.counters[other].raw, []uint64{2}) {
			t.Fatal("bad field hid another valid field", tc, got)
		}
	}
	for _, memory := range []string{
		"MemTotal: invalid kB\nMemAvailable: 1 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB",
		"MemAvailable: 1 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB",
	} {
		proc := hostProcFixture()
		proc["meminfo"].Data = []byte(memory)
		got := readHostSample(proc)
		if got.gauges[hostMemoryTotal].valid || got.gauges[hostMemoryAvailable] != (hostValue{1024, true}) ||
			got.gauges[hostSwapUsed] != (hostValue{0, true}) {
			t.Fatal("memory fields were not independent", got)
		}
	}
	proc := hostProcFixture()
	proc["meminfo"].Data = []byte("SwapTotal: 1 kB\nSwapFree: 2 kB")
	got := readHostSample(proc)
	if got.gauges[hostSwapUsed].valid || !got.gauges[hostSwapTotal].valid {
		t.Fatal("invalid swap usage became zero", got)
	}
}

func TestHostConntrackColumnsAndCounterBaselinesAreIndependent(t *testing.T) {
	proc := hostProcFixture()
	proc["net/stat/nf_conntrack"].Data = []byte("entries drop early_drop insert_failed\n0 5 2 invalid\n0 a 4 1\n")
	got := readHostSample(proc)
	if !reflect.DeepEqual(got.counters[hostConnectionDrops].raw, []uint64{5, 10}) ||
		!reflect.DeepEqual(got.counters[hostConnectionEarlyDrops].raw, []uint64{2, 4}) ||
		got.counters[hostConnectionInsertFailures].raw != nil {
		t.Fatal(got)
	}
	proc["net/stat/nf_conntrack"].Data = []byte("entries drop\n0 5\n")
	got = readHostSample(proc)
	if got.counters[hostConnectionDrops].raw == nil || got.counters[hostConnectionEarlyDrops].raw != nil {
		t.Fatal("older kernel lost supported counter", got)
	}
	var sampler hostSampler
	sampler.sample(readHostSample(hostProcFixture()), time.Now())
	next := readHostSample(hostProcFixture())
	next.counters[hostConnectionDrops].raw[0] = 0
	next.counters[hostOOMKills].raw[0]++
	next.counters[hostMemoryPressureFull].raw = nil
	got = sampler.sample(next, time.Now())
	if got.counters[hostConnectionDrops].valid || got.counters[hostMemoryPressureFull].valid ||
		!got.counters[hostOOMKills].valid || got.counters[hostOOMKills].value != 1 ||
		!got.counters[hostMemoryPressureSome].valid {
		t.Fatal("one reset or missing source invalidated unrelated counters", got)
	}
}
