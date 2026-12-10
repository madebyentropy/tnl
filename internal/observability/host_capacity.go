//go:build !js || !wasm

package observability

import (
	"errors"
	"io/fs"
	"math"
	"strconv"
	"strings"
	"time"
)

type capacitySampler struct {
	previous         capacitySample
	at               time.Time
	pressure         [3]time.Time
	idle             time.Time
	lastPressure     time.Time
	zram             []zramPoint
	previousOOM      []uint64
	previousCounters [hostCounterCount][]uint64
	pageBytes        int
	connections      []connectionPoint
}

type connectionPoint struct {
	at      time.Time
	percent float64
}

type zramPoint struct {
	at      time.Time
	devices map[string]uint64
}

func setHostGauge(s *hostSample, id int, value float64) {
	if !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0 {
		s.gauges[id] = hostValue{value, true}
	}
}

// these optional readers never gate serving. only the capacity assessment
// requires a complete, timely set of its own inputs.
func readCapacity(proc, sys fs.FS, s *hostSample) {
	readHostCPU(proc, s)
	readPressureAverages(proc, s)
	readSwapDevices(proc, sys, s)
	readNetworkCounters(proc, "net/netstat", "TcpExt", map[string]int{
		"ListenOverflows": hostListenOverflows, "ListenDrops": hostListenDrops,
	}, s)
	readNetworkCounters(proc, "net/snmp", "Tcp", map[string]int{"RetransSegs": hostRetransmits}, s)
	readContainer(proc, sys, s)
}

func readHostCPU(proc fs.FS, s *hostSample) {
	text, err := readHostFile(proc, "stat")
	if err != nil {
		return
	}
	cpus := map[string][8]uint64{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.HasPrefix(fields[0], "cpu") {
			continue
		}
		name := fields[0]
		if name != "cpu" {
			if _, err := strconv.ParseUint(strings.TrimPrefix(name, "cpu"), 10, 32); err != nil {
				continue
			}
		}
		if len(fields) < 9 {
			return
		}
		if _, duplicate := cpus[name]; duplicate {
			return
		}
		var values [8]uint64
		for i := range values {
			value, err := strconv.ParseUint(fields[i+1], 10, 64)
			if err != nil {
				return
			}
			values[i] = value
		}
		cpus[name] = values
	}
	if _, ok := cpus["cpu"]; ok && len(cpus) > 1 {
		s.capacity.cpus = cpus
	}
}

func readPressureAverages(proc fs.FS, s *hostSample) {
	text, err := readHostFile(proc, "pressure/memory")
	if err != nil {
		return
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "some" && f[0] != "full" {
			continue
		}
		if seen[f[0]] {
			s.gauges[hostSome10] = hostValue{}
			s.gauges[hostFull10] = hostValue{}
			return
		}
		seen[f[0]] = true
		base := hostSome10
		if f[0] == "full" {
			base = hostFull10
		}
		for _, key := range []string{"avg10", "avg60"} {
			index := base
			if key == "avg60" {
				index++
			}
			found := false
			var value float64
			for _, field := range f[1:] {
				k, raw, _ := strings.Cut(field, "=")
				if k != key {
					continue
				}
				if found {
					s.gauges[index] = hostValue{}
					return
				}
				found = true
				v, err := strconv.ParseFloat(raw, 64)
				if err != nil || v < 0 || v > 100 || math.IsNaN(v) || math.IsInf(v, 0) {
					return
				}
				value = v
			}
			if found {
				setHostGauge(s, index, value)
			}
		}
	}
}

func readSwapDevices(proc, sys fs.FS, s *hostSample) {
	text, err := readHostFile(proc, "swaps")
	if err != nil {
		return
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) == 0 || strings.Join(strings.Fields(lines[0]), " ") != "Filename Type Size Used Priority" {
		return
	}
	devices := map[string]uint64{}
	seen := map[string]bool{}
	var physical, capacity uint64
	disk := 0
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) != 5 || seen[f[0]] {
			return
		}
		seen[f[0]] = true
		size, e1 := strconv.ParseUint(f[2], 10, 64)
		used, e2 := strconv.ParseUint(f[3], 10, 64)
		if e1 != nil || e2 != nil || size == 0 || used > size || size > (math.MaxUint64-capacity)/1024 {
			return
		}
		capacity += size * 1024
		if f[1] != "partition" || !strings.HasPrefix(f[0], "/dev/zram") {
			if f[1] != "partition" && f[1] != "file" {
				return
			}
			disk++
			continue
		}
		suffix := strings.TrimPrefix(f[0], "/dev/zram")
		if _, err := strconv.ParseUint(suffix, 10, 32); err != nil {
			return
		}
		base := "block/zram" + suffix + "/"
		stats, err := readHostFile(sys, base+"mm_stat")
		if err != nil {
			return
		}
		values := strings.Fields(stats)
		if len(values) < 7 {
			return
		}
		statsValues := make([]uint64, len(values))
		for i, value := range values {
			parsed, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return
			}
			statsValues[i] = parsed
		}
		allocated := statsValues[2]
		if statsValues[1] > allocated || allocated > math.MaxUint64-physical {
			return
		}
		backing, err := readHostFile(sys, base+"backing_dev")
		if err != nil && !isMissingHostFile(err) {
			return
		}
		if err == nil && strings.TrimSpace(backing) != "none" {
			disk++
		}
		devices[f[0]] = allocated
		physical += allocated
	}
	if !s.gauges[hostSwapTotal].valid || float64(capacity) != s.gauges[hostSwapTotal].value {
		return
	}
	s.capacity.swapKnown, s.capacity.compressed, s.capacity.zram = true, disk == 0 && len(devices) > 0, devices
	setHostGauge(s, hostDiskSwap, float64(disk))
	setHostGauge(s, hostZramBytes, float64(physical))
}

func readNetworkCounters(proc fs.FS, path, prefix string, names map[string]int, s *hostSample) {
	text, err := readHostFile(proc, path)
	if err != nil {
		return
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	for i := 0; i+1 < len(lines); i += 2 {
		keys, values := strings.Fields(lines[i]), strings.Fields(lines[i+1])
		if len(keys) != len(values) || len(keys) == 0 || keys[0] != prefix+":" || values[0] != keys[0] {
			continue
		}
		for j, key := range keys {
			index, ok := names[key]
			if !ok {
				continue
			}
			v, err := strconv.ParseUint(values[j], 10, 64)
			if err == nil {
				s.counters[index].raw = []uint64{v}
			}
		}
	}
}

func (a *capacitySampler) assess(s *hostSample, raw hostSample, now time.Time) {
	if a.pageBytes == 0 {
		a.pageBytes = hostPageSize()
	}
	interval := now.Sub(a.at)
	timely := !a.at.IsZero() && interval > 0 && interval <= 15*time.Second
	if !timely {
		a.connections = nil
	}
	if raw.gauges[hostConnectionUtilization].valid {
		a.connections = append(a.connections, connectionPoint{now, raw.gauges[hostConnectionUtilization].value})
		for len(a.connections) > 0 && now.Sub(a.connections[0].at) > 90*time.Second {
			a.connections = a.connections[1:]
		}
		var peak float64
		for _, p := range a.connections {
			peak = max(peak, p.percent)
		}
		setHostGauge(s, hostConnectionPeak, peak)
	}
	if timely && len(raw.capacity.cpus) > 1 && len(raw.capacity.cpus) == len(a.previous.cpus) {
		valid, busiest := true, float64(0)
		for name, values := range raw.capacity.cpus {
			old, ok := a.previous.cpus[name]
			var change [8]uint64
			var total uint64
			for i, v := range values {
				if !ok || v < old[i] || v-old[i] > math.MaxUint64-total {
					valid = false
					break
				}
				change[i] = v - old[i]
				total += change[i]
			}
			if !valid || total == 0 {
				valid = false
				break
			}
			busy := 100 * float64(total-change[3]-change[4]-change[7]) / float64(total)
			if name == "cpu" {
				setHostGauge(s, hostCPU, busy)
				setHostGauge(s, hostIOWait, 100*float64(change[4])/float64(total))
				setHostGauge(s, hostSteal, 100*float64(change[7])/float64(total))
			} else {
				busiest = max(busiest, busy)
			}
		}
		if valid {
			setHostGauge(s, hostBusiestCPU, busiest)
		}
	}
	if !timely || !sameDevices(a.previous.zram, raw.capacity.zram) || !raw.capacity.compressed {
		a.zram = nil
	}
	if raw.capacity.compressed && raw.capacity.swapKnown {
		a.zram = append(a.zram, zramPoint{now, raw.capacity.zram})
		for len(a.zram) > 1 && now.Sub(a.zram[1].at) >= time.Minute {
			a.zram = a.zram[1:]
		}
		if first := a.zram[0]; now.Sub(first.at) >= time.Minute {
			var growth float64
			for name, value := range raw.capacity.zram {
				if value > first.devices[name] {
					growth += float64(value - first.devices[name])
				}
			}
			setHostGauge(s, hostZramGrowth, growth/now.Sub(first.at).Seconds())
		}
	}
	g := func(i int) float64 { return s.gauges[i].value }
	healthy := timely && raw.capacity.swapKnown
	for _, i := range []int{hostConnectionUtilization, hostMemoryAvailable, hostCPU, hostBusiestCPU, hostIOWait, hostSteal, hostSome10, hostSome60, hostFull10, hostFull60} {
		healthy = healthy && s.gauges[i].valid
	}
	for _, i := range []int{hostConnectionDrops, hostConnectionInsertFailures, hostConnectionEarlyDrops, hostSwapIn, hostSwapOut, hostOOMKills} {
		healthy = healthy && s.counters[i].valid
	}
	if raw.capacity.compressed {
		healthy = healthy && s.gauges[hostZramGrowth].valid
	}
	oom := len(raw.counters[hostOOMKills].raw) > 0 && len(a.previousOOM) > 0 && raw.counters[hostOOMKills].raw[0] > a.previousOOM[0]
	for _, i := range []int{containerOOMKills, containerOOMEvents} {
		oom = oom || len(raw.counters[i].raw) == 1 && len(a.previousCounters[i]) == 1 && raw.counters[i].raw[0] > a.previousCounters[i][0]
	}
	critical := s.gauges[hostMemoryAvailable].valid && g(hostMemoryAvailable) < 32*1024*1024 || oom
	signals := [3]bool{
		s.gauges[hostMemoryAvailable].valid && g(hostMemoryAvailable) < 64*1024*1024,
		g(hostFull10) >= 1 || g(hostSome10) >= 10,
		g(hostCPU) >= 55 || g(hostBusiestCPU) >= 85 || g(hostIOWait) >= 10 || g(hostSteal) >= 10,
	}
	qualified := critical
	validSources := [3]bool{
		s.gauges[hostMemoryAvailable].valid,
		s.gauges[hostFull10].valid && s.gauges[hostSome10].valid,
		s.gauges[hostCPU].valid && s.gauges[hostBusiestCPU].valid && s.gauges[hostIOWait].valid && s.gauges[hostSteal].valid,
	}
	for i, active := range signals {
		if !timely || !validSources[i] || !active {
			a.pressure[i] = time.Time{}
			continue
		}
		if a.pressure[i].IsZero() {
			a.pressure[i] = now
		}
		qualified = qualified || now.Sub(a.pressure[i]) >= time.Minute
	}
	if qualified {
		a.lastPressure = now
	}
	idle := healthy && !qualified && g(hostConnectionUtilization) < 20 &&
		g(hostMemoryAvailable) >= 96*1024*1024 && g(hostCPU) < 20 && g(hostBusiestCPU) < 40 &&
		g(hostIOWait) < 5 && g(hostSteal) < 5 && !oom
	if raw.capacity.compressed {
		idle = idle && g(hostFull60) < 1 && g(hostSome60) < 1 && g(hostZramGrowth) < 64*1024
	} else {
		swap := float64(0)
		for _, i := range []int{hostSwapIn, hostSwapOut} {
			if len(a.previousCounters[i]) == 1 && len(raw.counters[i].raw) == 1 && raw.counters[i].raw[0] >= a.previousCounters[i][0] && interval > 0 {
				swap += float64(raw.counters[i].raw[0]-a.previousCounters[i][0]) * float64(a.pageBytes) / interval.Seconds()
			}
		}
		idle = idle && !signals[0] && !signals[1] && !signals[2] && g(hostFull10) < 0.1 && g(hostSome10) < 1 && swap < 64*1024
	}
	if !idle {
		a.idle = time.Time{}
	} else if a.idle.IsZero() {
		a.idle = now
	}
	if healthy {
		setHostGauge(s, hostSampleTime, float64(now.UnixNano())/1e9)
	}
	setHostGauge(s, hostIdleSince, unixOrZero(a.idle))
	setHostGauge(s, hostPressureTime, unixOrZero(a.lastPressure))
	a.at, a.previous = now, raw.capacity
	if len(raw.counters[hostOOMKills].raw) > 0 {
		a.previousOOM = raw.counters[hostOOMKills].raw
	}
	for i := range raw.counters {
		// an OOM increment still proves pressure after an intervening read
		// failure. rate-based swap evidence needs an uninterrupted baseline.
		if len(raw.counters[i].raw) > 0 || i != containerOOMKills && i != containerOOMEvents {
			a.previousCounters[i] = raw.counters[i].raw
		}
	}
}

func unixOrZero(t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return float64(t.UnixNano()) / 1e9
}

func sameDevices(a, b map[string]uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for name := range a {
		if _, ok := b[name]; !ok {
			return false
		}
	}
	return true
}

func isMissingHostFile(err error) bool { return errors.Is(err, fs.ErrNotExist) }
