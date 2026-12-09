//go:build !js || !wasm

package observability

import (
	"errors"
	"io"
	"io/fs"
	"math"
	"slices"
	"strconv"
	"strings"
)

type hostReadError struct {
	code  string
	cause error
}

func (e *hostReadError) Error() string { return "host counter is unavailable" }
func (e *hostReadError) Unwrap() error { return e.cause }

// each source is independent: missing conntrack support does not hide memory.
// unavailable or invalid counters stay absent, without affecting readiness.
func readHostSample(proc fs.FS) hostSample {
	var sample hostSample
	count, countErr := readHostUint(proc, "sys/net/netfilter/nf_conntrack_count")
	limit, limitErr := readHostUint(proc, "sys/net/netfilter/nf_conntrack_max")
	sample.count, sample.limit = count, limit
	sample.connections = countErr == nil && limitErr == nil && limit > 0
	sample.drops, _ = readHostDrops(proc)
	sample.available, sample.unreclaimable, sample.memory = readHostMemory(proc)
	return sample
}

func readHostFile(proc fs.FS, path string) (string, error) {
	file, err := proc.Open(path)
	if err != nil {
		return "", &hostReadError{"host_metrics.read_failed", err}
	}
	// fixed kernel paths only; cap even a malformed per-CPU file at 1 MiB.
	const limit = 1 << 20
	data, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	if err := errors.Join(readErr, file.Close()); err != nil {
		return "", &hostReadError{"host_metrics.read_failed", err}
	}
	if len(data) > limit {
		return "", &hostReadError{"host_metrics.invalid_counter", errors.New("host counter exceeds read limit")}
	}
	return string(data), nil
}

func readHostUint(proc fs.FS, path string) (uint64, error) {
	text, err := readHostFile(proc, path)
	if err != nil {
		return 0, err
	}
	value, err := strconv.ParseUint(strings.TrimSpace(text), 10, 32)
	if err != nil {
		return 0, &hostReadError{"host_metrics.invalid_counter", err}
	}
	return value, nil
}

func readHostDrops(proc fs.FS) ([]uint64, error) {
	text, err := readHostFile(proc, "net/stat/nf_conntrack")
	if err != nil {
		return nil, err
	}
	invalid := func(cause error) ([]uint64, error) {
		return nil, &hostReadError{"host_metrics.invalid_counter", cause}
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	columns := strings.Fields(lines[0])
	drop := slices.Index(columns, "drop")
	if drop < 0 || len(lines) < 2 {
		return invalid(errors.New("per-CPU drops are missing"))
	}
	var drops []uint64
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) != len(columns) {
			return invalid(errors.New("per-CPU counter shape changed"))
		}
		value, err := strconv.ParseUint(fields[drop], 16, 32)
		if err != nil {
			return invalid(err)
		}
		drops = append(drops, value)
	}
	return drops, nil
}

func readHostMemory(proc fs.FS) (available, unreclaimable uint64, valid bool) {
	text, err := readHostFile(proc, "meminfo")
	if err != nil {
		return 0, 0, false
	}
	memory := make(map[string]uint64, 2)
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "MemAvailable:" && fields[0] != "SUnreclaim:" {
			continue
		}
		if len(fields) != 3 || fields[2] != "kB" {
			return 0, 0, false
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || value > math.MaxInt64/1024 {
			return 0, 0, false
		}
		if _, duplicate := memory[fields[0]]; duplicate {
			return 0, 0, false
		}
		memory[fields[0]] = value * 1024
	}
	var foundAvailable, foundUnreclaimable bool
	available, foundAvailable = memory["MemAvailable:"]
	unreclaimable, foundUnreclaimable = memory["SUnreclaim:"]
	return available, unreclaimable, foundAvailable && foundUnreclaimable
}
