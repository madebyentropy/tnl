package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	controlclient "github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/ingress"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func checkIngressPeerRevokedPublisherExit(t *testing.T, revoked bool, err error) {
	t.Helper()
	if err == nil {
		return
	}
	var problem *controlclient.ProblemError
	if !revoked || !errors.As(err, &problem) || problem.Status != http.StatusNotFound ||
		problem.Problem.Code != controlv1.NotFound || !failure.OnlyAny(err, controlclient.ErrNotFound, problem) {
		t.Errorf("revoked publisher shutdown: %v", err)
	}
}

// retain control's first signed authority verbatim. current relay observations
// still arrive, but neither a refresh nor direct renewal may extend this grant.
type ingressPeerPinnedAuthority struct {
	mu    sync.Mutex
	state *ingress.ServicePeerState
}

func (a *ingressPeerPinnedAuthority) configure(config *ingress.ForwarderConfig) {
	source := config.PeerState
	config.PeerState = func(ctx context.Context, run, ingressRun string) (ingress.ServicePeerState, error) {
		state, err := source(ctx, run, ingressRun)
		if err != nil {
			return state, err
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.state == nil {
			first := state
			a.state = &first
		}
		state.Authority, state.Key, state.Until = a.state.Authority, a.state.Key, a.state.Until
		return state, nil
	}
}

func (a *ingressPeerPinnedAuthority) deadline(t *testing.T) time.Time {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state == nil {
		t.Fatal("publisher never received signed ingress authority")
	}
	until := time.Unix(a.state.Authority.ValidUntil, 0)
	if a.state.Until.Before(until) {
		until = a.state.Until
	}
	return until
}

type ingressPeerOutageFixture struct {
	f            *privateSeparatedFixture
	service      controlv1.Service
	runtime      *ingressRuntime
	packets      [2]*connectorDirectPacketConn
	observations [2]*connectorDirectObservation
	targets      *publicUpgradeTarget
	visitors     [2]publicUpgradeVisitor
}

func newIngressPeerOutageFixture(t *testing.T, configure ...func(*privateSeparatedFixture)) *ingressPeerOutageFixture {
	t.Helper()
	target := newPublicUpgradeTarget(t)
	f, service, runtime, packets, observations := ingressPeerFixture(t, pathselection.PreferDirect, controlv1.ServiceProtocolHTTP,
		target.address(), configure...)
	outage := &ingressPeerOutageFixture{f: f, service: service, runtime: runtime, packets: packets, observations: observations, targets: target}
	t.Cleanup(func() {
		for _, visitor := range outage.visitors {
			if visitor.connection != nil {
				_ = visitor.connection.Close()
			}
		}
	})
	dial := workloadPublicEndpointDialer(t, runtime.server, 443)
	for index := range outage.visitors {
		visitor, err := openPublicUpgrade(t.Context(), dial, f.visitorRoots, service.Endpoint.Hostname, fmt.Sprintf("/%d", index))
		if err != nil {
			t.Fatal(err)
		}
		outage.visitors[index] = visitor
	}
	privateWait(t, 10*time.Second, func(context.Context) (bool, error) {
		snapshot := runtime.forwarder.PeerSnapshot()
		return snapshot.Peers == 1 && snapshot.Visitors == 2 && snapshot.HealthyCarriers == 2, nil
	})
	outage.echo(t, "before direct")
	packets[0].blockDirect.Store(false)
	waitConnectorDirectState(t, observations, peer.ConnectivityDirect)
	outage.echo(t, "before relay loss")
	return outage
}

func (f *ingressPeerOutageFixture) echo(t *testing.T, phase string) {
	t.Helper()
	for index, visitor := range f.visitors {
		message := fmt.Sprintf("%s visitor %d\n", phase, index)
		if err := visitor.echo(message); err != nil {
			t.Fatal("retained outage visitor", index, err)
		}
	}
	f.requireExactRequests(t)
}

func (f *ingressPeerOutageFixture) loseRelays(t *testing.T, direct bool) {
	t.Helper()
	for slot := range 2 {
		_ = stopRebindingRelay(t, f.f, fmt.Sprintf("private-relay-%d", slot))
	}
	lost := time.Now()
	privateWait(t, 5*time.Second, func(context.Context) (bool, error) {
		return f.runtime.forwarder.PeerSnapshot().HealthyCarriers == 0 && f.runtime.server.RoutingObservedAt().After(lost), nil
	})
	f.targets.requireOpen(t)
	if !direct {
		f.packets[0].blockDirect.Store(true)
	}
}

func (f *ingressPeerOutageFixture) queueUndeliverable(t *testing.T) {
	t.Helper()
	for _, visitor := range f.visitors {
		_ = visitor.connection.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := io.WriteString(visitor.connection, "must not reach target\n"); err != nil {
			t.Fatal("buffer visitor bytes during outage", err)
		}
		_ = visitor.connection.SetWriteDeadline(time.Time{})
	}
}

func (f *ingressPeerOutageFixture) requireVisitorsClosed(t *testing.T) {
	t.Helper()
	for index, visitor := range f.visitors {
		_ = visitor.connection.SetReadDeadline(time.Now().Add(8 * time.Second))
		_, err := visitor.reader.ReadByte()
		var timeout net.Error
		if err == nil || errors.As(err, &timeout) && timeout.Timeout() {
			t.Fatal("authority change did not close visitor", index, err)
		}
	}
}

func (f *ingressPeerOutageFixture) requireExactRequests(t *testing.T) {
	t.Helper()
	if f.targets.requests.Load() != 2 {
		t.Fatal("relay outage replayed an application request", f.targets.requests.Load())
	}
}
