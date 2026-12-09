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
		"meminfo":                              {Data: []byte("MemTotal: 8000000 kB\nMemAvailable: 12345 kB\nSUnreclaim: 456 kB\n")},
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
		if first == nil || first.dropBaseline {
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
		if next := m.host.sample.Load(); next == first || !next.dropBaseline || next.dropTotal != 0 {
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
	if !got.connections || !got.memory || got.count != 32768 || got.limit != 65536 || got.available != 12345*1024 || got.unreclaimable != 456*1024 || !reflect.DeepEqual(got.drops, []uint64{5, 10}) {
		t.Fatal(got)
	}
	for _, value := range []string{"-1", "4294967296", "secret\nforged"} {
		proc["sys/net/netfilter/nf_conntrack_count"].Data = []byte(value)
		got = readHostSample(proc)
		if got.connections || !got.memory || len(got.drops) != 2 {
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
	if readHostSample(proc).connections {
		t.Fatal("zero limit is not a reading")
	}
	delete(proc, "net/stat/nf_conntrack")
	got = readHostSample(proc)
	if got.drops != nil || !got.memory {
		t.Fatal("missing conntrack stats hid memory", got)
	}
	_, err := readHostDrops(proc)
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
		drops, err := readHostDrops(proc)
		var typed *hostReadError
		if drops != nil || !errors.As(err, &typed) || typed.code != "host_metrics.invalid_counter" || errors.Unwrap(err) == nil {
			t.Fatal(drops, err)
		}
	}
	for _, text := range []string{
		"MemAvailable: 1 kB", "MemAvailable: 1 bytes\nSUnreclaim: 1 kB",
		"MemAvailable: -1 kB\nSUnreclaim: 1 kB", "MemAvailable: 18446744073709551615 kB\nSUnreclaim: 1 kB",
		"MemAvailable: 1 kB\nMemAvailable: 2 kB\nSUnreclaim: 1 kB",
	} {
		proc := hostProcFixture()
		proc["meminfo"].Data = []byte(text)
		if readHostSample(proc).memory {
			t.Fatal("accepted malformed memory", text)
		}
	}
}

func TestHostSamplerDoesNotReplayHistoryResetOrUnknownIntervals(t *testing.T) {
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
		got := sampler.sample(hostSample{drops: tc.drops}, time.Now())
		if got.dropBaseline != tc.valid || got.dropTotal != tc.total {
			t.Fatalf("%+v for %+v", got, tc)
		}
	}
	drops := []uint64{1}
	sampler.sample(hostSample{drops: drops}, time.Now())
	drops[0] = 100
	if got := sampler.sample(hostSample{drops: []uint64{2}}, time.Now()); !got.dropBaseline {
		t.Fatal("sampler borrowed the read buffer")
	}
}
