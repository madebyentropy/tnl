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
	if countErr == nil {
		sample.gauges[hostConnections] = hostValue{float64(count), true}
	}
	if limitErr == nil && limit > 0 {
		sample.gauges[hostConnectionLimit] = hostValue{float64(limit), true}
	}
	if countErr == nil && limitErr == nil && limit > 0 {
		sample.gauges[hostConnectionUtilization] = hostValue{float64(count) * 100 / float64(limit), true}
	}
	conntrack, _ := readHostConntrack(proc)
	for counter, raw := range conntrack {
		sample.counters[counter].raw = raw
	}
	readHostMemory(proc, &sample)
	readHostPressure(proc, &sample)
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

func readHostConntrack(proc fs.FS) ([3][]uint64, error) {
	var result [3][]uint64
	text, err := readHostFile(proc, "net/stat/nf_conntrack")
	if err != nil {
		return result, err
	}
	invalid := func(cause error) ([3][]uint64, error) {
		return [3][]uint64{}, &hostReadError{"host_metrics.invalid_counter", cause}
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	columns := strings.Fields(lines[0])
	indices := [3]int{slices.Index(columns, "drop"), slices.Index(columns, "insert_failed"), slices.Index(columns, "early_drop")}
	if len(lines) < 2 || indices == [3]int{-1, -1, -1} {
		return invalid(errors.New("per-CPU counters are missing"))
	}
	var failed [3]bool
	var firstErr error
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) != len(columns) {
			return invalid(errors.New("per-CPU counter shape changed"))
		}
		for counter, index := range indices {
			if index < 0 || failed[counter] {
				continue
			}
			value, err := strconv.ParseUint(fields[index], 16, 32)
			if err != nil {
				failed[counter], result[counter] = true, nil
				if firstErr == nil {
					firstErr = &hostReadError{"host_metrics.invalid_counter", err}
				}
				continue
			}
			result[counter] = append(result[counter], value)
		}
	}
	return result, firstErr
}

func readHostMemory(proc fs.FS, sample *hostSample) {
	text, err := readHostFile(proc, "meminfo")
	if err != nil {
		return
	}
	memory := make(map[string]uint64, 5)
	invalid := make(map[string]bool, 5)
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		key := fields[0]
		switch key {
		case "MemTotal:", "MemAvailable:", "SUnreclaim:", "SwapTotal:", "SwapFree:":
		default:
			continue
		}
		if _, duplicate := memory[key]; duplicate {
			invalid[key] = true
		}
		if len(fields) != 3 || fields[2] != "kB" {
			invalid[key] = true
			continue
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || value > math.MaxInt64/1024 {
			invalid[key] = true
			continue
		}
		memory[key] = value * 1024
	}
	for key, gauge := range map[string]int{
		"MemAvailable:": hostMemoryAvailable, "SUnreclaim:": hostKernelUnreclaimable,
		"MemTotal:": hostMemoryTotal, "SwapTotal:": hostSwapTotal,
	} {
		if value, found := memory[key]; found && !invalid[key] {
			sample.gauges[gauge] = hostValue{float64(value), true}
		}
	}
	total, totalOK := memory["SwapTotal:"]
	free, freeOK := memory["SwapFree:"]
	if totalOK && freeOK && !invalid["SwapTotal:"] && !invalid["SwapFree:"] && free <= total {
		sample.gauges[hostSwapUsed] = hostValue{float64(total - free), true}
	}
}
