//go:build !js || !wasm

package observability

import (
	"io/fs"
	"strconv"
	"strings"
)

// optional kernel fields are independent. missing psi or oom_kill must not hide
// swap activity, other pressure counters, or the existing connection readings.
func readHostPressure(proc fs.FS, sample *hostSample) {
	if text, err := readHostFile(proc, "vmstat"); err == nil {
		var seen, invalid [3]bool
		for _, line := range strings.Split(text, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			counter := -1
			switch fields[0] {
			case "pswpin":
				counter = hostSwapIn
			case "pswpout":
				counter = hostSwapOut
			case "oom_kill":
				counter = hostOOMKills
			}
			if counter < 0 {
				continue
			}
			index := counter - hostSwapIn
			if seen[index] || len(fields) != 2 {
				invalid[index] = true
				sample.counters[counter].raw = nil
				continue
			}
			seen[index] = true
			value, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil || invalid[index] {
				invalid[index] = true
				continue
			}
			sample.counters[counter].raw = []uint64{value}
		}
	}
	if text, err := readHostFile(proc, "pressure/memory"); err == nil {
		var seen [2]bool
		for _, line := range strings.Split(text, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 || fields[0] != "some" && fields[0] != "full" {
				continue
			}
			index := 0
			if fields[0] == "full" {
				index = 1
			}
			counter := hostMemoryPressureSome + index
			if seen[index] {
				sample.counters[counter].raw = nil
				continue
			}
			seen[index] = true
			var total *uint64
			valid := true
			for _, field := range fields[1:] {
				key, text, _ := strings.Cut(field, "=")
				if key != "total" {
					continue
				}
				value, err := strconv.ParseUint(text, 10, 64)
				if err != nil || total != nil {
					valid = false
					break
				}
				total = &value
			}
			if valid && total != nil {
				sample.counters[counter].raw = []uint64{*total}
			}
		}
	}
}
