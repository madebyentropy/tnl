//go:build !js || !wasm

package observability

import (
	"io/fs"
	"math"
	"os"
	"path"
	"strconv"
	"strings"
)

func hostPageSize() int { return os.Getpagesize() }

// resolve only this process's membership through the mounted hierarchy. paths
// are filesystem-relative; private cgroup namespaces commonly expose "/" here.
func readContainer(proc, sys fs.FS, s *hostSample) {
	membership, err := readHostFile(proc, "self/cgroup")
	if err != nil {
		return
	}
	mounts, err := readHostFile(proc, "self/mountinfo")
	if err != nil {
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(membership), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 || !path.IsAbs(parts[2]) || strings.Contains(parts[2], "..") {
			continue
		}
		for _, mount := range strings.Split(mounts, "\n") {
			left, right, ok := strings.Cut(mount, " - ")
			f, kind := strings.Fields(left), strings.Fields(right)
			if !ok || len(f) < 6 || len(kind) < 3 || !strings.HasPrefix(f[4], "/sys/") {
				continue
			}
			v2 := parts[0] == "0" && parts[1] == "" && kind[0] == "cgroup2"
			if !v2 && kind[0] != "cgroup" {
				continue
			}
			if !v2 && !sharesController(parts[1], kind[2]) {
				continue
			}
			root := path.Clean(f[3])
			member := path.Clean(parts[2])
			// a private namespace reports membership relative to its mount root.
			relative := member
			if root != "/" && member != "/" {
				if member != root && !strings.HasPrefix(member, root+"/") {
					continue
				}
				relative = strings.TrimPrefix(member, root)
			}
			base := path.Join(strings.TrimPrefix(f[4], "/sys/"), relative)
			mountBase := strings.TrimPrefix(f[4], "/sys/")
			if v2 {
				readCgroupV2(sys, base, mountBase, s)
			} else {
				readCgroupV1(sys, base, mountBase, parts[1], s)
			}
		}
	}
}

func sharesController(a, b string) bool {
	for _, x := range strings.Split(a, ",") {
		for _, y := range strings.Split(b, ",") {
			if x == y {
				return true
			}
		}
	}
	return false
}

func cgroupUint(sys fs.FS, name string) (uint64, bool) {
	text, err := readHostFile(sys, name)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(text), 10, 64)
	return v, err == nil
}

func cgroupFields(sys fs.FS, name string) map[string]uint64 {
	text, err := readHostFile(sys, name)
	if err != nil {
		return nil
	}
	result := map[string]uint64{}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			return nil
		}
		if _, duplicate := result[f[0]]; duplicate {
			return nil
		}
		result[f[0]] = v
	}
	return result
}

func setCgroupCounter(s *hostSample, fields map[string]uint64, key string, id int, multiplier uint64) {
	if v, ok := fields[key]; ok && v <= math.MaxUint64/multiplier {
		s.counters[id].raw = []uint64{v * multiplier}
	}
}

func ancestors(base, root string) []string {
	var result []string
	for {
		result = append(result, base)
		if base == root {
			return result
		}
		parent := path.Dir(base)
		if parent == base || parent == "." || !strings.HasPrefix(parent+"/", root+"/") {
			return result
		}
		base = parent
	}
}

func readCgroupV2(sys fs.FS, base, root string, s *hostSample) {
	if v, ok := cgroupUint(sys, base+"/memory.current"); ok {
		setHostGauge(s, containerMemory, float64(v))
	}
	memoryKnown, cpuKnown := true, true
	memoryLimit, quota := math.Inf(1), math.Inf(1)
	for _, dir := range ancestors(base, root) {
		text, err := readHostFile(sys, dir+"/memory.max")
		if err != nil {
			if dir != root || !isMissingHostFile(err) {
				memoryKnown = false
			}
		} else if strings.TrimSpace(text) != "max" {
			v, err := strconv.ParseUint(strings.TrimSpace(text), 10, 64)
			if err != nil || v == 0 {
				memoryKnown = false
			} else {
				memoryLimit = min(memoryLimit, float64(v))
			}
		}
		text, err = readHostFile(sys, dir+"/cpu.max")
		if err != nil {
			if dir != root || !isMissingHostFile(err) {
				cpuKnown = false
			}
			continue
		}
		f := strings.Fields(text)
		if len(f) != 2 {
			cpuKnown = false
			continue
		}
		period, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil || period == 0 {
			cpuKnown = false
			continue
		}
		if f[0] != "max" {
			v, err := strconv.ParseUint(f[0], 10, 64)
			if err != nil || v == 0 {
				cpuKnown = false
			} else {
				quota = min(quota, float64(v)/float64(period))
			}
		}
	}
	if memoryKnown {
		setHostGauge(s, containerMemoryLimit, memoryLimit)
	}
	if cpuKnown {
		setHostGauge(s, containerCPUQuota, quota)
	}
	cpu := cgroupFields(sys, base+"/cpu.stat")
	setCgroupCounter(s, cpu, "nr_throttled", containerThrottledPeriods, 1)
	setCgroupCounter(s, cpu, "throttled_usec", containerThrottledTime, 1000)
	memory := cgroupFields(sys, base+"/memory.events")
	setCgroupCounter(s, memory, "oom", containerOOMEvents, 1)
	setCgroupCounter(s, memory, "oom_kill", containerOOMKills, 1)
}

func readCgroupV1(sys fs.FS, base, root, controllers string, s *hostSample) {
	if sharesController(controllers, "memory") {
		if v, ok := cgroupUint(sys, base+"/memory.usage_in_bytes"); ok {
			setHostGauge(s, containerMemory, float64(v))
		}
		limit, known := math.Inf(1), true
		for _, dir := range ancestors(base, root) {
			v, ok := cgroupUint(sys, dir+"/memory.limit_in_bytes")
			if !ok || v == 0 {
				known = false
			} else if v < 1<<60 {
				limit = min(limit, float64(v))
			}
		}
		if known {
			setHostGauge(s, containerMemoryLimit, limit)
		}
		// v1 memory.failcnt counts failed charges, not OOM events.
		setCgroupCounter(s, cgroupFields(sys, base+"/memory.oom_control"), "oom_kill", containerOOMKills, 1)
	}
	if sharesController(controllers, "cpu") {
		quota, known := math.Inf(1), true
		for _, dir := range ancestors(base, root) {
			text, err := readHostFile(sys, dir+"/cpu.cfs_quota_us")
			period, ok := cgroupUint(sys, dir+"/cpu.cfs_period_us")
			if err != nil || !ok || period == 0 {
				known = false
				continue
			}
			if strings.TrimSpace(text) == "-1" {
				continue
			}
			v, err := strconv.ParseUint(strings.TrimSpace(text), 10, 64)
			if err != nil || v == 0 {
				known = false
			} else {
				quota = min(quota, float64(v)/float64(period))
			}
		}
		if known {
			setHostGauge(s, containerCPUQuota, quota)
		}
		fields := cgroupFields(sys, base+"/cpu.stat")
		setCgroupCounter(s, fields, "nr_throttled", containerThrottledPeriods, 1)
		setCgroupCounter(s, fields, "throttled_time", containerThrottledTime, 1)
	}
}
