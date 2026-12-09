//go:build !js || !wasm

package observability

import (
	"context"
	"io/fs"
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
		sample := sampler.sample(readHostSample(proc), time.Now())
		m.host.sample.Store(&sample)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type hostSampler struct {
	previous []uint64
	total    uint64
}

func (s *hostSampler) sample(next hostSample, now time.Time) hostSample {
	next.at = now
	next.dropBaseline = len(next.drops) > 0 && len(next.drops) == len(s.previous)
	var delta uint64
	if next.dropBaseline {
		for i, value := range next.drops {
			if value < s.previous[i] {
				next.dropBaseline = false
				break
			}
			delta += value - s.previous[i]
		}
	}
	if next.dropBaseline {
		s.total += delta
	}
	s.previous = slices.Clone(next.drops)
	next.drops, next.dropTotal = nil, s.total
	return next
}
