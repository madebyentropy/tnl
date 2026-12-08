package hostmetrics

import (
	"errors"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func procFixture() fstest.MapFS {
	return fstest.MapFS{
		"sys/net/netfilter/nf_conntrack_count": {Data: []byte("32768\n")},
		"sys/net/netfilter/nf_conntrack_max":   {Data: []byte("65536\n")},
		"net/stat/nf_conntrack": {Data: []byte(
			"entries clash_resolve drop early_drop insert_failed\n" +
				"00008000 00000000 00000005 00000000 00000000\n" +
				"00008000 00000000 0000000a 00000000 00000000\n")},
		"meminfo": {Data: []byte("MemTotal: 8000000 kB\nMemAvailable: 12345 kB\nSUnreclaim: 456 kB\n")},
	}
}

func TestReadLinuxHostCounters(t *testing.T) {
	got, err := Read(procFixture())
	want := Snapshot{ConnectionCount: 32768, ConnectionLimit: 65536, MemoryAvailableBytes: 12345 * 1024, KernelUnreclaimableBytes: 456 * 1024, Drops: []uint64{5, 10}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("read = %+v, %v", got, err)
	}
	// a lowered limit may temporarily be smaller than the current entry count.
	proc := procFixture()
	proc["sys/net/netfilter/nf_conntrack_max"].Data = []byte("100")
	got, err = Read(proc)
	if err != nil || got.ConnectionLimit != 100 {
		t.Fatal(got, err)
	}
	// the older kernel shape has additional columns, and drop is not fixed.
	proc["net/stat/nf_conntrack"].Data = []byte("entries searched found new invalid ignore delete delete_list insert insert_failed drop early_drop error search_restart\n00000001 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 0000000f 00000000 00000000 00000000\n")
	got, err = Read(proc)
	if err != nil || !reflect.DeepEqual(got.Drops, []uint64{15}) {
		t.Fatal(got, err)
	}
}

func TestReadFailuresAreClassifiedRetryableAndSafe(t *testing.T) {
	for _, tc := range []struct {
		name, path, value string
		code              Code
	}{
		{"missing", "meminfo", "", ReadFailed},
		{"count", "sys/net/netfilter/nf_conntrack_count", "-1", InvalidCounter},
		{"count overflow", "sys/net/netfilter/nf_conntrack_count", "4294967296", InvalidCounter},
		{"zero limit", "sys/net/netfilter/nf_conntrack_max", "0", InvalidCounter},
		{"invalid input", "sys/net/netfilter/nf_conntrack_max", "secret\nforged", InvalidCounter},
		{"missing drops", "net/stat/nf_conntrack", "entries other\n00000000 00000000", InvalidCounter},
		{"no CPUs", "net/stat/nf_conntrack", "entries drop", InvalidCounter},
		{"partial CPU", "net/stat/nf_conntrack", "entries drop\n00000000", InvalidCounter},
		{"drop overflow", "net/stat/nf_conntrack", "entries drop\n00000000 100000000", InvalidCounter},
		{"bad drop", "net/stat/nf_conntrack", "entries drop\n00000000 secret", InvalidCounter},
		{"missing memory", "meminfo", "MemAvailable: 1 kB", InvalidCounter},
		{"memory unit", "meminfo", "MemAvailable: 1 bytes\nSUnreclaim: 1 kB", InvalidCounter},
		{"negative memory", "meminfo", "MemAvailable: -1 kB\nSUnreclaim: 1 kB", InvalidCounter},
		{"memory overflow", "meminfo", "MemAvailable: 18446744073709551615 kB\nSUnreclaim: 1 kB", InvalidCounter},
		{"repeated memory", "meminfo", "MemAvailable: 1 kB\nMemAvailable: 2 kB\nSUnreclaim: 1 kB", InvalidCounter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proc := procFixture()
			if tc.value == "" {
				delete(proc, tc.path)
			} else {
				proc[tc.path].Data = []byte(tc.value)
			}
			_, err := Read(proc)
			var typed *Error
			if !errors.As(err, &typed) || typed.Code != tc.code || !typed.Retryable() || errors.Unwrap(typed) == nil {
				t.Fatalf("unclassified error: %v", err)
			}
			if strings.Contains(typed.Error(), "secret") || strings.Contains(typed.Error(), "forged") {
				t.Fatal("unsafe message", typed)
			}
			if tc.code == ReadFailed && !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("read lost cause identity")
			}
		})
	}
}

func TestSamplerNeverReplaysHistoryOrClaimsUnknownIntervals(t *testing.T) {
	var sampler Sampler
	snapshot, err := Read(procFixture())
	if err != nil {
		t.Fatal(err)
	}
	cause := errors.New("secret read failure")
	now := time.Unix(1000, 0)
	take := func(drops []uint64, err error) Sample {
		t.Helper()
		now = now.Add(Interval)
		snapshot.Drops = drops
		return sampler.Sample(now, func() (Snapshot, error) { return snapshot, err })
	}
	for _, tc := range []struct {
		drops          []uint64
		err            error
		valid, healthy bool
		delta          uint64
	}{
		{[]uint64{100, 200}, nil, true, false, 0},
		{[]uint64{103, 204}, nil, true, true, 7},
		{[]uint64{103, 204}, nil, true, true, 0},
		// one CPU reset must not be hidden by growth on another CPU.
		{[]uint64{1, 999}, nil, true, false, 0},
		{[]uint64{2, 999}, nil, true, true, 1},
		{[]uint64{2}, nil, true, false, 0},
		{[]uint64{3}, nil, true, true, 1},
		{nil, cause, false, false, 0},
		{[]uint64{999}, nil, true, false, 0},
		{[]uint64{1000}, nil, true, true, 1},
		{[]uint64{0xffffffff}, nil, true, true, 0xffffffff - 1000},
		{[]uint64{0}, nil, true, false, 0},
	} {
		sample := take(tc.drops, tc.err)
		if sample.Time != now || sample.Valid != tc.valid || sample.Healthy != tc.healthy || sample.DroppedPackets != tc.delta {
			t.Fatalf("sample = %+v for %+v", sample, tc)
		}
		if tc.err != nil && (!errors.Is(sample.Error, cause) || sample.Error.Code != ReadFailed) {
			t.Fatal("failure lost cause", sample.Error)
		}
	}
	// the stored baseline is not a borrowed reader buffer.
	drops := []uint64{1}
	take(drops, nil)
	drops[0] = 100
	if got := take([]uint64{2}, nil); !got.Healthy || got.DroppedPackets != 1 {
		t.Fatal(got)
	}
	var restarted Sampler
	got := restarted.Sample(now, func() (Snapshot, error) { return snapshot, nil })
	if got.Healthy || got.DroppedPackets != 0 {
		t.Fatal("restart replayed lifetime drops")
	}
}
