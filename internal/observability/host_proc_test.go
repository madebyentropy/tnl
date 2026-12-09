//go:build !js || !wasm

package observability

import (
	"context"
	"errors"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"
)

func hostProcFixture() fstest.MapFS {
	return fstest.MapFS{
		"sys/net/netfilter/nf_conntrack_count": {Data: []byte("32768\n")},
		"sys/net/netfilter/nf_conntrack_max":   {Data: []byte("65536\n")},
		"net/stat/nf_conntrack":                {Data: []byte("entries clash_resolve drop early_drop insert_failed\n00008000 00000000 00000005 00000000 00000000\n00008000 00000000 0000000a 00000000 00000000\n")},
		"meminfo":                              {Data: []byte("MemTotal: 8000000 kB\nMemAvailable: 12345 kB\nSUnreclaim: 456 kB\nSwapTotal: 8192 kB\nSwapFree: 6144 kB\n")},
		"vmstat":                               {Data: []byte("pswpin 100\npswpout 200\noom_kill 30\n")},
		"pressure/memory":                      {Data: []byte("some avg10=0.00 avg60=0.00 avg300=0.00 total=1000000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=200000\n")},
	}
}

func TestHostSamplerWorkerUsesItsOwnScheduleAndStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := New("ingress")
		defer m.Shutdown(context.Background())
		proc := hostProcFixture()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			m.runHostSampling(ctx, proc)
		}()
		synctest.Wait()
		first := m.host.sample.Load()
		if first == nil || first.counters[hostConnectionDrops].valid {
			t.Fatal("startup must establish a baseline")
		}
		for range 2 {
			_, _ = m.Gather()
		}
		if m.host.sample.Load() != first {
			t.Fatal("scrape triggered sampling")
		}
		time.Sleep(hostSampleInterval)
		synctest.Wait()
		if next := m.host.sample.Load(); next == first || !next.counters[hostConnectionDrops].valid || next.counters[hostConnectionDrops].value != 0 {
			t.Fatal("scheduled sample did not preserve stable zero", next)
		}
		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("worker did not stop")
		}
	})
}

func TestHostProcSourcesFailIndependently(t *testing.T) {
	proc := hostProcFixture()
	got := readHostSample(proc)
	if got.gauges[hostConnections] != (hostValue{32768, true}) ||
		got.gauges[hostConnectionLimit] != (hostValue{65536, true}) ||
		got.gauges[hostMemoryAvailable] != (hostValue{12345 * 1024, true}) ||
		got.gauges[hostKernelUnreclaimable] != (hostValue{456 * 1024, true}) ||
		!reflect.DeepEqual(got.counters[hostConnectionDrops].raw, []uint64{5, 10}) {
		t.Fatal(got)
	}
	for _, value := range []string{"-1", "4294967296", "secret\nforged"} {
		proc["sys/net/netfilter/nf_conntrack_count"].Data = []byte(value)
		got = readHostSample(proc)
		if got.gauges[hostConnections].valid || !got.gauges[hostConnectionLimit].valid ||
			got.gauges[hostConnectionUtilization].valid || !got.gauges[hostMemoryAvailable].valid || len(got.counters[hostConnectionDrops].raw) != 2 {
			t.Fatal("bad connection count hid another source", got)
		}
		_, err := readHostUint(proc, "sys/net/netfilter/nf_conntrack_count")
		var typed *hostReadError
		if !errors.As(err, &typed) || typed.code != "host_metrics.invalid_counter" || errors.Unwrap(err) == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("unclassified or unsafe counter error", err)
		}
	}
	proc = hostProcFixture()
	proc["sys/net/netfilter/nf_conntrack_max"].Data = []byte("0")
	got = readHostSample(proc)
	if got.gauges[hostConnectionLimit].valid || got.gauges[hostConnectionUtilization].valid || !got.gauges[hostConnections].valid {
		t.Fatal("zero limit is not a reading")
	}
	delete(proc, "net/stat/nf_conntrack")
	got = readHostSample(proc)
	if got.counters[hostConnectionDrops].raw != nil || !got.gauges[hostMemoryAvailable].valid {
		t.Fatal("missing conntrack stats hid memory", got)
	}
	_, err := readHostConntrack(proc)
	var typed *hostReadError
	if !errors.As(err, &typed) || typed.code != "host_metrics.read_failed" || !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("read error lost cause", err)
	}
	proc["meminfo"].Data = []byte(strings.Repeat("x", (1<<20)+1))
	if _, err := readHostFile(proc, "meminfo"); !errors.As(err, &typed) || typed.code != "host_metrics.invalid_counter" {
		t.Fatal("unbounded read", err)
	}
}

func TestHostProcRejectsMalformedDropAndMemoryCounters(t *testing.T) {
	for _, text := range []string{
		"", "entries other\n0 0", "entries drop", "entries drop\n0",
		"entries drop\n0 100000000", "entries drop\n0 secret",
	} {
		proc := hostProcFixture()
		proc["net/stat/nf_conntrack"].Data = []byte(text)
		drops, err := readHostConntrack(proc)
		var typed *hostReadError
		if drops[0] != nil || !errors.As(err, &typed) || typed.code != "host_metrics.invalid_counter" || errors.Unwrap(err) == nil {
			t.Fatal(drops, err)
		}
	}
	for _, text := range []string{
		"SUnreclaim: 1 kB", "MemAvailable: 1 bytes\nSUnreclaim: 1 kB",
		"MemAvailable: -1 kB\nSUnreclaim: 1 kB", "MemAvailable: 18446744073709551615 kB\nSUnreclaim: 1 kB",
		"MemAvailable: 1 kB\nMemAvailable: 2 kB\nSUnreclaim: 1 kB",
	} {
		proc := hostProcFixture()
		proc["meminfo"].Data = []byte(text)
		if readHostSample(proc).gauges[hostMemoryAvailable].valid {
			t.Fatal("accepted malformed memory", text)
		}
	}
}

func TestHostSamplerDoesNotReplayHistoryResetOrUnknownIntervals(t *testing.T) {
	for counter, spec := range hostCounters {
		t.Run(spec.name, func(t *testing.T) {
			var sampler hostSampler
			for _, tc := range []struct {
				drops []uint64
				valid bool
				total uint64
			}{
				{[]uint64{100, 200}, false, 0},
				{[]uint64{103, 204}, true, 7},
				{[]uint64{103, 204}, true, 7},
				{[]uint64{1, 999}, false, 7}, // one CPU reset cannot hide in the sum.
				{[]uint64{2, 999}, true, 8},
				{[]uint64{2}, false, 8},
				{[]uint64{3}, true, 9},
				{nil, false, 9},
				{[]uint64{999}, false, 9},
				{[]uint64{1000}, true, 10},
				{[]uint64{0xffffffff}, true, 10 + 0xffffffff - 1000},
				{[]uint64{0}, false, 10 + 0xffffffff - 1000},
			} {
				var next hostSample
				next.counters[counter].raw = tc.drops
				got := sampler.sample(next, time.Now()).counters[counter]
				if got.valid != tc.valid || got.value != float64(tc.total)/spec.divisor {
					t.Fatalf("%+v for %+v", got, tc)
				}
			}
			drops := []uint64{1}
			var next hostSample
			next.counters[counter].raw = drops
			sampler.sample(next, time.Now())
			drops[0] = 100
			next.counters[counter].raw = []uint64{2}
			if got := sampler.sample(next, time.Now()); !got.counters[counter].valid {
				t.Fatal("sampler borrowed the read buffer")
			}
		})
	}
}
