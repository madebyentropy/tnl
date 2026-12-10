//go:build !js || !wasm

package observability

import (
	"context"
	"io/fs"
	"math"
	"os"
	"runtime"
	"slices"
	"time"
)

// startHostSampling belongs to the native process owner, not request handlers.
// isolated test owners and the offline vocabulary do not start OS readers.
func (m *Metrics) startHostSampling(role string) {
	if runtime.GOOS != "linux" || m.meterProvider == nil {
		return
	}
	switch role {
	case "control", "ingress", "relay", "standalone":
	default:
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.hostCancel, m.hostDone = cancel, make(chan struct{})
	go func() {
		defer close(m.hostDone)
		m.runHostSampling(ctx, os.DirFS("/proc"))
	}()
}

func (m *Metrics) runHostSampling(ctx context.Context, proc fs.FS) {
	ticker := time.NewTicker(hostSampleInterval)
	defer ticker.Stop()
	var sampler hostSampler
	for ctx.Err() == nil {
		raw := readHostSample(proc)
		readCapacity(proc, os.DirFS("/sys"), &raw)
		sample := sampler.sample(raw, time.Now())
		m.host.sample.Store(&sample)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type hostSampler struct {
	previous [hostCounterCount][]uint64
	total    [hostCounterCount]uint64
	capacity capacitySampler
}

func (s *hostSampler) sample(next hostSample, now time.Time) hostSample {
	raw := next
	next.at = now
	for counter, reading := range next.counters {
		stable := len(reading.raw) > 0 && len(reading.raw) == len(s.previous[counter])
		var delta uint64
		if stable {
			for cpu, value := range reading.raw {
				if value < s.previous[counter][cpu] {
					stable = false
					break
				}
				increase := value - s.previous[counter][cpu]
				if increase > math.MaxUint64-delta {
					stable = false
					break
				}
				delta += increase
			}
		}
		stable = stable && delta <= math.MaxUint64-s.total[counter]
		if stable {
			s.total[counter] += delta
		}
		s.previous[counter] = slices.Clone(reading.raw)
		next.counters[counter] = hostCounterValue{hostValue: hostValue{
			value: float64(s.total[counter]) / hostCounters[counter].divisor, valid: stable,
		}}
	}
	s.capacity.assess(&next, raw, now)
	return next
}
