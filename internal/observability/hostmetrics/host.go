// package hostmetrics reads Linux host pressure without depending on a metrics
// backend. the daemon owns sampling and export lifetimes; reads never gate traffic.
package hostmetrics

import (
	"errors"
	"io/fs"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

const Interval = 10 * time.Second

type Code string

const (
	ReadFailed     Code = "host_metrics.read_failed"
	InvalidCounter Code = "host_metrics.invalid_counter"
)

// Error retains the cause for local inspection, not for export.
type Error struct {
	Code  Code
	cause error
}

func (e *Error) Error() string {
	if e.Code == ReadFailed {
		return "host counters could not be read"
	}
	return "host counters are invalid"
}
func (e *Error) Unwrap() error   { return e.cause }
func (e *Error) Retryable() bool { return true }

type Snapshot struct {
	ConnectionCount, ConnectionLimit               uint64
	MemoryAvailableBytes, KernelUnreclaimableBytes uint64
	// drops are per CPU. a sum alone cannot detect a reset on one CPU.
	Drops []uint64
}

type Sample struct {
	Snapshot
	Time           time.Time
	Valid, Healthy bool
	DroppedPackets uint64
	Error          *Error
}

func (s Sample) ConnectionUtilization() float64 {
	return float64(s.ConnectionCount) * 100 / float64(s.ConnectionLimit)
}

type Sampler struct{ previous []uint64 }

// Sample emits no drop delta until two consecutive complete reads share a stable
// baseline. failures, CPU-count changes and counter decreases discard that proof.
func (s *Sampler) Sample(now time.Time, read func() (Snapshot, error)) Sample {
	snapshot, err := read()
	sample := Sample{Time: now}
	if err != nil {
		s.previous = nil
		if !errors.As(err, &sample.Error) {
			sample.Error = &Error{Code: ReadFailed, cause: err}
		}
		return sample
	}
	sample.Snapshot, sample.Valid = snapshot, true
	sample.Healthy = len(s.previous) != 0 && len(s.previous) == len(snapshot.Drops)
	if sample.Healthy {
		for i, value := range snapshot.Drops {
			if value < s.previous[i] {
				sample.Healthy = false
				break
			}
			sample.DroppedPackets += value - s.previous[i]
		}
	}
	if !sample.Healthy {
		sample.DroppedPackets = 0
	}
	s.previous = slices.Clone(snapshot.Drops)
	return sample
}

// Read expects a proc filesystem for the network namespace being measured.
// host networking is required to measure the host connection table in a container.
func Read(proc fs.FS) (Snapshot, error) {
	var result Snapshot
	inputs := make([]string, 4)
	for i, path := range []string{"sys/net/netfilter/nf_conntrack_count", "sys/net/netfilter/nf_conntrack_max", "net/stat/nf_conntrack", "meminfo"} {
		data, err := fs.ReadFile(proc, path)
		if err != nil {
			return result, &Error{Code: ReadFailed, cause: err}
		}
		inputs[i] = string(data)
	}
	invalid := func(cause error) (Snapshot, error) {
		return Snapshot{}, &Error{Code: InvalidCounter, cause: cause}
	}
	var err error
	result.ConnectionCount, err = strconv.ParseUint(strings.TrimSpace(inputs[0]), 10, 32)
	if err != nil {
		return invalid(err)
	}
	result.ConnectionLimit, err = strconv.ParseUint(strings.TrimSpace(inputs[1]), 10, 32)
	if err != nil {
		return invalid(err)
	}
	if result.ConnectionLimit == 0 {
		return invalid(errors.New("connection limit must be positive"))
	}
	lines := strings.Split(strings.TrimSpace(inputs[2]), "\n")
	columns := strings.Fields(lines[0])
	drop := slices.Index(columns, "drop")
	if drop < 0 || len(lines) < 2 {
		return invalid(errors.New("per-CPU drops are missing"))
	}
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) != len(columns) {
			return invalid(errors.New("per-CPU counter shape changed"))
		}
		value, err := strconv.ParseUint(fields[drop], 16, 32)
		if err != nil {
			return invalid(err)
		}
		result.Drops = append(result.Drops, value)
	}
	memory := make(map[string]uint64, 2)
	for _, line := range strings.Split(inputs[3], "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "MemAvailable:" && fields[0] != "SUnreclaim:" {
			continue
		}
		if len(fields) != 3 || fields[2] != "kB" {
			return invalid(errors.New("memory counter must use kB"))
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return invalid(err)
		}
		if value > math.MaxInt64/1024 {
			return invalid(errors.New("memory counter exceeds supported range"))
		}
		if _, exists := memory[fields[0]]; exists {
			return invalid(errors.New("memory counter is repeated"))
		}
		memory[fields[0]] = value * 1024
	}
	var available, unreclaimable bool
	result.MemoryAvailableBytes, available = memory["MemAvailable:"]
	result.KernelUnreclaimableBytes, unreclaimable = memory["SUnreclaim:"]
	if !available || !unreclaimable {
		return invalid(errors.New("host memory counters are missing"))
	}
	return result, nil
}
