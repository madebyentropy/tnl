package ingress

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type stalledBootstrapConnector struct{ alternate atomic.Int32 }

func (c *stalledBootstrapConnector) Credential() string { return forwardingClusterSecret }
func (c *stalledBootstrapConnector) Connect(ctx context.Context, target relayTarget) (muxsession.Session, error) {
	if target.relayID == "relay-a" {
		<-ctx.Done()
		return nil, context.Cause(ctx)
	}
	c.alternate.Add(1)
	return nil, errors.New("alternate relay reached")
}

func TestSharedPeerColdBootstrapLeavesAlternateBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, control, _, lease := publicServiceTestConfig(t)
		connector := &stalledBootstrapConnector{}
		f := newForwarder(connector)
		defer f.Close()
		relay := control.relays[1]
		header := restorationPoolHeader(t, control, lease, relay)
		header.Peer = &tunnelv1.ServicePeerOffer{ServerName: "app.example"}
		configureFixtureSharedPeerForwarder(t, f, &tls.Config{}, relay, header)
		readState := f.peerState
		f.peerState = func(ctx context.Context, run, ingressRun string) (ServicePeerState, error) {
			state, err := readState(ctx, run, ingressRun)
			state.Relays = append([]ingressv1.ServiceRelay(nil), control.relays...)
			return state, err
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		_, err := f.OpenService(ctx, relay, header, nil)
		if connector.alternate.Load() != 1 || ctx.Err() != nil || err == nil {
			t.Fatal("stalled first relay consumed the alternate's setup budget", connector.alternate.Load(), err)
		}
	})
}

type delayedCommandReply struct {
	net.Conn
	once  sync.Once
	delay time.Duration
}

func (c *delayedCommandReply) Write(b []byte) (int, error) {
	// simulated wire latency, not readiness synchronization.
	c.once.Do(func() { time.Sleep(c.delay) })
	return c.Conn.Write(b)
}

func replacePeerCommandSession(t *testing.T, f *peerRepairFixture, delay time.Duration, closeErr error) {
	t.Helper()
	transport := newRepairTestSession(f.ctx, func(stream net.Conn, index int) {
		if index == 0 {
			if _, err := tunnelv1.ReadControl(stream); err != nil {
				t.Error(err)
				return
			}
			_ = tunnelv1.WriteControl(stream, tunnelv1.Message{Type: tunnelv1.HelloAccepted, ProtocolVersion: tunnelv1.Version})
			<-f.ctx.Done()
			return
		}
		f.command(t, &delayedCommandReply{Conn: stream, delay: delay})
	})
	transport.closeStream = func(index int) error {
		if index > 0 {
			return closeErr
		}
		return nil
	}
	session, err := tunnel.Dial(f.ctx, transport, tunnelv1.Message{
		Type: tunnelv1.Hello, ProtocolVersion: tunnelv1.Version, Role: tunnelv1.Ingress, Credential: forwardingClusterSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.cancel(); _ = session.Close() })
	relay := f.state.Relays[0]
	key := relayTarget{address: relay.InternalRelayAddress, serverName: relay.TlsServerName, relayServiceID: relay.RelayServiceId,
		relayID: relay.RelayId, relayRunID: relay.RelayRunId, relayLeaseRevision: uint64(relay.RelayLeaseRevision)}.key()
	f.p.owner.sessions[key].session = session
}

func TestSharedPeerConcurrentAdmissionsDoNotSerializeRelayLatency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 0)
		replacePeerCommandSession(t, f, 100*time.Millisecond, nil)
		type result struct {
			conn net.Conn
			err  error
		}
		results := make(chan result, 128)
		headers := make([]tunnelv1.ServiceForwardingHeader, cap(results))
		for i := range headers {
			headers[i] = f.visitorHeader(t, 0)
		}
		started := time.Now()
		for _, header := range headers {
			go func() {
				conn, err := f.p.openVisitor(f.ctx, header, nil)
				results <- result{conn, err}
			}()
		}
		var connections []net.Conn
		for range headers {
			r := <-results
			if r.err != nil {
				t.Error("healthy relay rejected a concurrent visitor", r.err)
			} else {
				connections = append(connections, r.conn)
			}
		}
		if elapsed := time.Since(started); elapsed != 100*time.Millisecond {
			t.Error("unrelated visitor admissions serialized network latency", elapsed)
		}
		// releases use the same latency and must also progress independently.
		started = time.Now()
		var closed sync.WaitGroup
		for _, conn := range connections {
			closed.Go(func() { _ = conn.Close() })
		}
		// cancel delivery completion, but not the peer's release commands.
		f.p.mu.Lock()
		for _, v := range f.p.visitors {
			v.cancel()
		}
		f.p.mu.Unlock()
		closed.Wait()
		if elapsed := time.Since(started); elapsed != 100*time.Millisecond {
			t.Error("unrelated visitor releases serialized network latency", elapsed)
		}
	})
}

func TestSharedPeerReleaseRetainsCommandCleanupFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 1)
		independent := errors.New("release command physical close failed")
		replacePeerCommandSession(t, f, 0, independent)
		id := repairVisitorID(0)
		err := f.p.releaseVisitor(id, f.p.visitors[id])
		if cleanup := f.p.cleanup.Err(); !errors.Is(err, independent) || !errors.Is(cleanup, independent) {
			t.Fatal("release discarded an independent command-stream cleanup failure", err, cleanup)
		}
	})
}

func TestSharedPeerLateCommandCannotRetireReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 1)
		borrowed := f.p.carriers[0]
		replacement := *borrowed
		f.p.carriers[0] = &replacement
		before := f.p.paths[0].Generation()
		if err := f.p.retireCarrier(0, borrowed); err != nil {
			t.Fatal(err)
		}
		if f.p.carriers[0] != &replacement || f.p.paths[0].Generation() != before {
			t.Fatal("late command removed a carrier it never borrowed")
		}
		f.assertSurvivor(t)
	})
}

func TestSharedPeerRepairUsesLocalAuthorityDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 0)
		// control's signed wall time differs from the local deadline already
		// calculated by the routing owner.
		f.state.Authority.ValidUntil = time.Now().Add(-time.Hour).Unix()
		if !peerRepairUntil(f.state, f.state.Relays[1]).Equal(f.state.Until) {
			t.Fatal("repair mixed control wall time with local expiry")
		}
		<-f.start(t).done
		f.assertInstalled(t, 0)
	})
}

func TestSharedPeerRoutingOmissionKeepsEstablishedCarrierUntilExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 1)
		current := f.p.carriers[0]
		state := f.state
		state.Relays = nil
		if err := f.p.refreshCarriers(state); err != nil || f.p.carriers[0] != current {
			t.Fatal("routing omission retired established delivery before its captured expiry", err)
		}
		f.assertSurvivor(t)
		// no omission or renewed routing observation may extend the old carrier.
		time.Sleep(time.Until(current.header.ExpiresAt))
		if err := f.p.refreshCarriers(state); err != nil || f.p.carriers[0] != nil {
			t.Fatal("omitted carrier outlived its original authority", err)
		}
	})
}
