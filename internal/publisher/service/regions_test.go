package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/region"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestExplicitRegionsSkipAutomaticDiscovery(t *testing.T) {
	manual := []string{"local"}
	cfg := RunConfig{PreferredRegions: manual}
	order, err := measuredPublicationRegions(t.Context(), &cfg, ConnectOptions{})
	if err != nil || !slices.Equal(order, manual) {
		t.Fatal("explicit preferences did not override measurements", order, err)
	}
	order[0] = "changed"
	if manual[0] != "local" {
		t.Fatal("region selection mutated caller preferences")
	}
}

func TestRegionalRankingBeyondEightRegions(t *testing.T) {
	var relays []controlv1.InfrastructureEntrypoint
	for i, r := range region.All()[:12] {
		host := fmt.Sprintf("relay-%d.example.test", i)
		relays = append(relays, controlv1.InfrastructureEntrypoint{Region: new(string(r.ID)), Url: "https://" + host})
	}
	var active, peak atomic.Int32
	ranked, err := rankRelayEntrypoints(t.Context(), relays, func(_ context.Context, r controlv1.InfrastructureEntrypoint) (time.Duration, error) {
		current := active.Add(1)
		defer active.Add(-1)
		for {
			previous := peak.Load()
			if current <= previous || peak.CompareAndSwap(previous, current) {
				break
			}
		}
		index := slices.IndexFunc(relays, func(candidate controlv1.InfrastructureEntrypoint) bool { return *candidate.Region == *r.Region })
		return time.Duration(len(relays)-index) * time.Millisecond, nil
	})
	if err != nil || len(ranked) != 12 || ranked[0] != *relays[11].Region || ranked[11] != *relays[0].Region || peak.Load() > regionProbeConcurrency {
		t.Fatal("regional ranking lost ordering or bounded work", ranked, peak.Load(), err)
	}
}

func TestRegionalRankingJoinsCanceledWorkersAndPreservesCleanup(t *testing.T) {
	r := controlv1.InfrastructureEntrypoint{Region: new("local"), Url: "https://relay.example.test"}
	for _, cleanupFailure := range []bool{false, true} {
		t.Run(fmt.Sprint(cleanupFailure), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			started, exited := make(chan struct{}), make(chan struct{})
			done := make(chan error, 1)
			sentinel := errors.New("close failed")
			go func() {
				_, err := rankRelayEntrypoints(ctx, []controlv1.InfrastructureEntrypoint{r}, func(ctx context.Context, _ controlv1.InfrastructureEntrypoint) (time.Duration, error) {
					close(started)
					<-ctx.Done()
					defer close(exited)
					if cleanupFailure {
						return 0, sentinel
					}
					return 0, nil
				})
				done <- err
			}()
			<-started
			cancel()
			err := <-done
			select {
			case <-exited:
			default:
				t.Fatal("ranker returned before workers exited")
			}
			if errors.Is(err, sentinel) != cleanupFailure {
				t.Fatal("cancellation lost independent cleanup failure", err)
			}
		})
	}
}

func TestRegionalCacheCoalescesAndReturnsIndependentOrders(t *testing.T) {
	var cache regionCache
	var loads atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	load := func(context.Context) ([]string, error) {
		loads.Add(1)
		close(entered)
		<-release
		return []string{"local"}, nil
	}
	var workers sync.WaitGroup
	results := make(chan []string, 10)
	for range 10 {
		workers.Go(func() {
			order, err := cache.order(t.Context(), "control", load)
			if err != nil {
				t.Error(err)
			}
			results <- order
		})
	}
	<-entered
	close(release)
	workers.Wait()
	close(results)
	if loads.Load() != 1 {
		t.Fatal("publications repeated regional probes", loads.Load())
	}
	for order := range results {
		if !slices.Equal(order, []string{"local"}) {
			t.Fatal(order)
		}
		order[0] = "mutated"
	}
	if order, err := cache.order(t.Context(), "control", load); err != nil || !slices.Equal(order, []string{"local"}) {
		t.Fatal("caller mutated cached ordering", order, err)
	}
}

func TestRegionProbeUsesWSSFallbackWithoutSendingPublisherAuthority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := controlv1.InfrastructureEntrypoint{Region: new("local"), Url: "https://relay.example.test"}
		var quic, wss, closed atomic.Int32
		options := ConnectOptions{
			QUIC: muxsession.ConnectorFunc(func(context.Context, muxsession.Endpoint) (muxsession.Session, error) {
				quic.Add(1)
				return nil, errors.New("UDP unavailable")
			}),
			WebSocket: muxsession.ConnectorFunc(func(_ context.Context, endpoint muxsession.Endpoint) (muxsession.Session, error) {
				time.Sleep(time.Millisecond)
				if endpoint.Address != "relay.example.test:443" || endpoint.ServerName != "relay.example.test" {
					t.Fatal("discovery lost the relay's port or TLS identity", endpoint)
				}
				wss.Add(1)
				return &regionProbeSession{closed: &closed}, nil
			}),
		}
		if elapsed, err := measureRelayEntrypoint(t.Context(), r, options); err != nil || elapsed <= 0 || quic.Load() != 3 || wss.Load() != 3 || closed.Load() != 3 {
			t.Fatal("probe lost fallback or cleanup", elapsed, quic.Load(), wss.Load(), closed.Load(), err)
		}
		options.PreferWebSocket = true
		if _, err := measureRelayEntrypoint(t.Context(), r, options); err != nil || quic.Load() != 3 || wss.Load() != 6 || closed.Load() != 6 {
			t.Fatal("WSS-only publication attempted QUIC", err)
		}
	})
}

func TestRelayDiscoveryRejectsInvalidOriginsAndUnknownRegions(t *testing.T) {
	for _, relay := range []controlv1.InfrastructureEntrypoint{
		{Url: "https://relay.example.test", Region: nil},
		{Url: "https://relay.example.test", Region: new("invalid")},
		{Url: "http://relay.example.test", Region: new("local")},
		{Url: "https://relay.example.test/path", Region: new("local")},
		{Url: "https://user:secret@relay.example.test", Region: new("local")},
		{Url: "https://relay.example.test:0", Region: new("local")},
	} {
		ranked, err := rankRelayEntrypoints(t.Context(), []controlv1.InfrastructureEntrypoint{relay}, func(context.Context, controlv1.InfrastructureEntrypoint) (time.Duration, error) {
			t.Fatal("probed an invalid discovery endpoint")
			return 0, nil
		})
		if err != nil || len(ranked) != 0 {
			t.Fatal("invalid hints prevented capacity fallback", ranked, err)
		}
	}
}

func TestRelayOriginRetainsNonDefaultPortForBothTransports(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := controlv1.InfrastructureEntrypoint{Url: "https://relay.example.test:8443", Region: new("local")}
		var closed atomic.Int32
		connect := muxsession.ConnectorFunc(func(_ context.Context, endpoint muxsession.Endpoint) (muxsession.Session, error) {
			// advance simulated handshake time, not a runner's wall clock.
			time.Sleep(time.Millisecond)
			if endpoint.Address != "relay.example.test:8443" || endpoint.ServerName != "relay.example.test" {
				t.Fatal("origin changed the relay endpoint", endpoint)
			}
			return &regionProbeSession{closed: &closed}, nil
		})
		for _, options := range []ConnectOptions{{QUIC: connect}, {WebSocket: connect, PreferWebSocket: true}} {
			if measured, err := measureRelayEntrypoint(t.Context(), relay, options); err != nil || measured != time.Millisecond {
				t.Fatal("could not measure the configured origin", measured, err)
			}
		}
		if closed.Load() != 6 {
			t.Fatal("measurement did not close every transport", closed.Load())
		}
	})
}

func TestRegionProbeRetainsSuccessWithinClockResolution(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := controlv1.InfrastructureEntrypoint{Url: "https://relay.example.test", Region: new("local")}
		var closed atomic.Int32
		connect := muxsession.ConnectorFunc(func(context.Context, muxsession.Endpoint) (muxsession.Session, error) {
			return &regionProbeSession{closed: &closed}, nil
		})
		for _, options := range []ConnectOptions{{QUIC: connect}, {WebSocket: connect, PreferWebSocket: true}} {
			if measured, err := measureRelayEntrypoint(t.Context(), relay, options); err != nil || measured != time.Nanosecond {
				t.Fatal("successful handshake was lost within clock resolution", measured, err)
			}
		}
		if closed.Load() != 6 {
			t.Fatal("measurement did not close every transport", closed.Load())
		}
	})
}

type regionDiscoveryControl struct {
	RunControl
	url     string
	facts   controlv1.ControlDiscovery
	failure error
	calls   atomic.Int32
}

func (c *regionDiscoveryControl) ControlURL() string { return c.url }
func (c *regionDiscoveryControl) Discovery(context.Context) (controlv1.ControlDiscovery, error) {
	c.calls.Add(1)
	return c.facts, c.failure
}

func TestRegionalDiscoveryAndProbeFailuresFallBackToCapacity(t *testing.T) {
	for _, failDiscovery := range []bool{false, true} {
		t.Run(fmt.Sprint(failDiscovery), func(t *testing.T) {
			control := &regionDiscoveryControl{url: "https://control.example.test" + t.TempDir(), facts: controlv1.ControlDiscovery{
				RelayEntrypoints: new([]controlv1.InfrastructureEntrypoint{{Region: new("local"), Url: "https://relay.example.test"}}),
			}}
			if failDiscovery {
				control.failure = errors.New("discovery unavailable")
			}
			var probes atomic.Int32
			options := ConnectOptions{PreferWebSocket: true, WebSocket: muxsession.ConnectorFunc(func(context.Context, muxsession.Endpoint) (muxsession.Session, error) {
				probes.Add(1)
				return nil, errors.New("relay unavailable")
			})}
			for range 2 {
				cfg := RunConfig{Control: control}
				if order, err := measuredPublicationRegions(t.Context(), &cfg, options); err != nil || len(order) != 0 {
					t.Fatal("failed latency hint prevented capacity placement", order, err)
				}
			}
			if control.calls.Load() != 1 || failDiscovery && probes.Load() != 0 || !failDiscovery && probes.Load() != 3 {
				t.Fatal("failed measurements were not coalesced", control.calls.Load(), probes.Load())
			}
		})
	}
}

func TestRegionalMeasurementsReuseCapturedDiscovery(t *testing.T) {
	control := &regionDiscoveryControl{url: "https://" + t.Name() + ".example.test", failure: errors.New("must use captured facts")}
	facts := controlv1.ControlDiscovery{BrowserLoginAvailable: new(true)}
	cfg := RunConfig{Control: control, Discovery: &facts}
	if order, err := measuredPublicationRegions(t.Context(), &cfg, ConnectOptions{}); err != nil || len(order) != 0 || control.calls.Load() != 0 {
		t.Fatal("regional placement repeated successful discovery", order, err, control.calls.Load())
	}
}

type regionProbeSession struct{ closed *atomic.Int32 }

func (*regionProbeSession) OpenStream(context.Context) (muxsession.Stream, error) {
	panic("probe must not open a publisher stream")
}
func (*regionProbeSession) AcceptStream(context.Context) (muxsession.Stream, error) {
	panic("probe must not accept visitor streams")
}
func (s *regionProbeSession) Close() error        { s.closed.Add(1); return nil }
func (*regionProbeSession) Done() <-chan struct{} { return nil }
func (*regionProbeSession) Err() error            { return nil }
