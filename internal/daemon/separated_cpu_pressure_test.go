package daemon

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
)

// pressure stall information counts time with runnable work waiting for cpu,
// including contention outside this container's quota. concurrent totals overlap.
// a missing file is unknown, not zero pressure, and never changes the workload.
func separatedCPUPressure(read func(string) (string, error), path string) (*uint64, error) {
	text, err := read(path)
	if err != nil {
		return nil, nil
	}
	if len(text) > 2048 {
		return nil, errors.New("oversized CPU pressure observation")
	}
	var total *uint64
	var seen bool
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "some" {
			continue
		}
		if seen {
			return nil, errors.New("duplicate CPU pressure observation")
		}
		seen = true
		for _, field := range fields[1:] {
			if value, found := strings.CutPrefix(field, "total="); found {
				if total != nil {
					return nil, errors.New("duplicate CPU pressure total")
				}
				parsed, err := strconv.ParseUint(value, 10, 64)
				if err != nil {
					return nil, err
				}
				total = &parsed
			}
		}
	}
	if total == nil {
		return nil, errors.New("missing CPU pressure total")
	}
	return total, nil
}

func TestSeparatedCPUPressureDistinguishesWaitFromMissingEvidence(t *testing.T) {
	for _, text := range []string{
		"some avg10=1.25 avg60=0.10 avg300=0.02 total=123456\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0",
		"some total=123456\n",
	} {
		got, err := separatedCPUPressure(func(path string) (string, error) {
			if path != "/sys/fs/cgroup/cpu.pressure" {
				t.Fatal("pressure read changed its scope", path)
			}
			return text, nil
		}, "/sys/fs/cgroup/cpu.pressure")
		if err != nil || got == nil || *got != 123456 {
			t.Fatal("lost CPU scheduling wait", got, err)
		}
	}
	got, err := separatedCPUPressure(func(string) (string, error) {
		return "", errors.New("PSI unavailable")
	}, "/proc/pressure/cpu")
	if got != nil || err != nil {
		t.Fatal("unavailable pressure was not left unknown", got, err)
	}
	for _, text := range []string{
		"", "full total=0", "some total=-1", "some total=18446744073709551616",
		"some total=0 total=1", "some total=0\nsome total=1", "some avg10=0\nsome total=1",
		strings.Repeat("x", 2049),
	} {
		if _, err := separatedCPUPressure(func(string) (string, error) { return text, nil }, "fixture"); err == nil {
			t.Fatal("malformed CPU pressure accepted", text)
		}
	}
	zero, err := separatedCPUPressure(func(string) (string, error) { return "some total=0", nil }, "fixture")
	if err != nil || zero == nil || *zero != 0 {
		t.Fatal("observed zero pressure was not retained", zero, err)
	}
}

func TestSeparatedCPUPressureSamplesPreserveUnknownAndObservedZero(t *testing.T) {
	var zero uint64
	for _, value := range []*uint64{nil, &zero} {
		data, err := json.Marshal(separatedSampledResource{CPUSomePressureUsec: value, HostCPUSomePressureUsec: value})
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"cpu_some_pressure_usec", "host_cpu_some_pressure_usec"} {
			got, present := fields[key]
			if present != (value != nil) || present && string(got) != "0" {
				t.Fatal("pressure sample changed unknown or observed zero", string(data))
			}
		}
	}
}
