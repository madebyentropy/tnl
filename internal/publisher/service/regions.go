package service

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/region"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

const regionProbeBudget = 3 * time.Second
const regionProbeConcurrency = 4
const regionCacheCapacity = 64

type regionCacheEntry struct {
	done    chan struct{}
	regions []string
	err     error
	until   time.Time
}

type regionCache struct {
	mu      sync.Mutex
	entries map[string]*regionCacheEntry
}

var publicationRegions regionCache

// cached order is only a placement hint. it never supplies an endpoint, lease,
// readiness proof, or permission for an existing publisher connection.
func (c *regionCache) order(ctx context.Context, key string, load func(context.Context) ([]string, error)) ([]string, error) {
	now := time.Now()
	c.mu.Lock()
	if entry := c.entries[key]; entry != nil && (entry.until.IsZero() || entry.until.After(now)) {
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-entry.done:
			return slices.Clone(entry.regions), entry.err
		}
	}
	if c.entries == nil {
		c.entries = make(map[string]*regionCacheEntry)
	}
	// evict only completed work. live callers retain and join their own workers.
	if len(c.entries) >= regionCacheCapacity {
		var oldest string
		var expiry time.Time
		for candidate, entry := range c.entries {
			if !entry.until.IsZero() && (oldest == "" || entry.until.Before(expiry)) {
				oldest, expiry = candidate, entry.until
			}
		}
		if oldest == "" {
			c.mu.Unlock()
			return nil, nil
		}
		delete(c.entries, oldest)
	}
	entry := &regionCacheEntry{done: make(chan struct{})}
	c.entries[key] = entry
	c.mu.Unlock()
	bounded, cancel := context.WithTimeout(ctx, regionProbeBudget)
	regions, err := load(bounded)
	cancel()
	ttl := 5 * time.Minute
	if len(regions) == 0 || err != nil {
		ttl = 10 * time.Second
	}
	c.mu.Lock()
	entry.regions, entry.err, entry.until = slices.Clone(regions), err, time.Now().Add(ttl)
	close(entry.done)
	c.mu.Unlock()
	return slices.Clone(regions), err
}

func measuredPublicationRegions(ctx context.Context, cfg *RunConfig, options ConnectOptions) ([]string, error) {
	if len(cfg.PreferredRegions) != 0 {
		return slices.Clone(cfg.PreferredRegions), nil
	}
	key := cfg.Control.ControlURL()
	if options.PreferWebSocket {
		key += "\x00wss"
	} else {
		key += "\x00quic"
	}
	return publicationRegions.order(ctx, key, func(ctx context.Context) ([]string, error) {
		facts := cfg.Discovery
		if facts == nil {
			observed, err := cfg.Control.Discovery(ctx)
			if err != nil {
				return nil, nil
			}
			cfg.Discovery = &observed
			facts = cfg.Discovery
		}
		if facts.RelayEntrypoints == nil {
			// discovery and probe failures leave control free to use available
			// capacity. they do not turn a latency hint into a startup requirement.
			return nil, nil
		}
		return rankRelayEntrypoints(ctx, *facts.RelayEntrypoints, func(ctx context.Context, r controlv1.InfrastructureEntrypoint) (time.Duration, error) {
			return measureRelayEntrypoint(ctx, r, options)
		})
	})
}

func rankRelayEntrypoints(ctx context.Context, relays []controlv1.InfrastructureEntrypoint, probe func(context.Context, controlv1.InfrastructureEntrypoint) (time.Duration, error)) ([]string, error) {
	if len(relays) > region.MaxPreferences {
		return nil, nil
	}
	seen := make(map[string]bool, len(relays))
	for _, r := range relays {
		if r.Region == nil || !region.ID(*r.Region).Valid() || seen[*r.Region] {
			return nil, nil
		}
		if _, err := naming.ParseInfrastructureOrigin(r.Url); err != nil {
			return nil, nil
		}
		seen[*r.Region] = true
	}
	type measurement struct {
		id       string
		duration time.Duration
		err      error
	}
	results := make([]measurement, len(relays))
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range min(regionProbeConcurrency, len(relays)) {
		workers.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					continue
				}
				duration, err := probe(ctx, relays[i])
				results[i] = measurement{id: *relays[i].Region, duration: duration, err: err}
			}
		})
	}
dispatch:
	for i := range relays {
		select {
		case <-ctx.Done():
			break dispatch
		case jobs <- i:
		}
	}
	close(jobs)
	workers.Wait()
	slices.SortFunc(results, func(a, b measurement) int {
		if a.duration != b.duration {
			if a.duration == 0 {
				return 1
			}
			if b.duration == 0 {
				return -1
			}
			if a.duration < b.duration {
				return -1
			}
			return 1
		}
		return strings.Compare(a.id, b.id)
	})
	var regions []string
	var cleanup error
	for _, r := range results {
		cleanup = errors.Join(cleanup, r.err)
		if r.duration > 0 && r.err == nil {
			regions = append(regions, r.id)
		}
	}
	return regions, cleanup
}

func measureRelayEntrypoint(ctx context.Context, r controlv1.InfrastructureEntrypoint, options ConnectOptions) (time.Duration, error) {
	origin, err := naming.ParseInfrastructureOrigin(r.Url)
	if err != nil {
		return 0, err
	}
	port := origin.Port()
	if port == "" {
		port = "443"
	}
	endpoint := muxsession.Endpoint{Address: net.JoinHostPort(origin.Hostname(), port), ServerName: origin.Hostname()}
	candidates := []muxsession.Connector{options.QUIC, options.WebSocket}
	if options.PreferWebSocket {
		candidates = []muxsession.Connector{options.WebSocket}
	}
	var samples []time.Duration
	for range 3 {
		for _, candidate := range candidates {
			if candidate == nil || ctx.Err() != nil {
				continue
			}
			attempt, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
			started := time.Now()
			session, err := candidate.Connect(attempt, endpoint)
			// zero marks an unavailable relay, not a successful handshake
			// completed within the clock's resolution.
			duration := max(time.Nanosecond, time.Since(started))
			cancel()
			if err != nil {
				var cleanup *muxsession.QUICTransportCloseError
				if errors.As(err, &cleanup) {
					return 0, err
				}
				continue
			}
			// the transport handshake measures the actual QUIC or WSS path.
			// no publisher credential, stream, or service operation is sent.
			if err := session.Close(); err != nil {
				return 0, err
			}
			samples = append(samples, duration)
			break
		}
	}
	if len(samples) == 0 {
		return 0, nil
	}
	slices.Sort(samples)
	return samples[len(samples)/2], nil
}
