package daemon

import (
	"context"
	"io"
	"log"
	"os"
	"time"

	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/hostmetrics"
)

func (d *daemon) startHostMetrics(cfg daemonconfig.Config, metrics *observability.Metrics) {
	if !cfg.HostMetrics {
		return
	}
	d.background(func() {
		ticker := time.NewTicker(hostmetrics.Interval)
		defer ticker.Stop()
		runHostMetrics(d.ctx, cfg, metrics, d.processRunID, os.Stdout, func() (hostmetrics.Snapshot, error) {
			return hostmetrics.Read(os.DirFS("/proc"))
		}, ticker.C)
	})
}

// runHostMetrics samples once at startup and once per tick, never on a scrape.
// missed ticks are not replayed: missing CloudWatch samples must remain unknown.
func runHostMetrics(ctx context.Context, cfg daemonconfig.Config, metrics *observability.Metrics, collectorID string, output io.Writer, read func() (hostmetrics.Snapshot, error), ticks <-chan time.Time) {
	var sampler hostmetrics.Sampler
	now := time.Now()
	for {
		if ctx.Err() != nil {
			return
		}
		sample := sampler.Sample(now, read)
		metrics.ObserveHostSample(sample)
		if cfg.HostMetricsCloudWatchCluster != "" {
			if err := writeHostCloudWatch(output, cfg, collectorID, sample); err != nil {
				// only authored classification is rendered; the writer's cause
				// may contain paths or payloads. retry on the next scheduled tick.
				log.Printf("host metrics code=%s retryable=true", err.Code)
			}
		}
		select {
		case <-ctx.Done():
			return
		case now = <-ticks:
		}
	}
}
