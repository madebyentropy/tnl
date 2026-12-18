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

func TestSharedPeerIdleRetirementFencesQueuedAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 0)
		h := f.visitorHeader(t, 0)
		f.p.lastUsed = time.Now().Add(-10 * time.Second)
		f.p.gate <- struct{}{}
		result := make(chan error, 1)
		go func() {
			_, err := f.p.openVisitor(f.ctx, h, nil)
			result <- err
		}()
		synctest.Wait()
		if !f.p.beginIdleClose() {
			t.Fatal("idle peer did not start retirement")
		}
		<-f.p.gate
		if err := <-result; !errors.Is(err, ErrServiceAdmission) || f.singles.Load() != 0 || len(f.p.visitors) != 0 {
			t.Fatal("visitor entered a retiring peer", err)
		}
	})
}

func TestSharedPeerAdmissionWaitsForRetiringPeer(t *testing.T) {
	for _, phase := range []string{"already stopped", "stopped at gate", "idle at gate", "deadline during cleanup"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newPeerRepairFixture(t, 0)
				h := f.visitorHeader(t, 0)
				key := servicePeerKey{h.PublicService.IngressRunID, h.ServiceRunID}
				owner := f.p.owner
				owner.peerLimit = 1
				life, stop := context.WithCancel(f.ctx)
				defer stop()
				old := &ingressPeer{owner: owner, ctx: life, gate: make(chan struct{}, 1), ready: make(chan struct{}), done: make(chan struct{}),
					carriers: f.p.carriers, visitors: make(map[string]*ingressPeerVisitor), streams: 1}
				close(old.ready)
				old.gate <- struct{}{}
				owner.sharedPeers = map[servicePeerKey]*ingressPeer{key: old}
				if phase == "already stopped" {
					stop()
				}
				var conn net.Conn
				var err error
				ctx, cancel := context.WithTimeout(f.ctx, time.Second)
				defer cancel()
				done := make(chan struct{})
				go func() {
					conn, err = owner.openSharedServicePeer(ctx, f.state.Relays[0], h, nil)
					close(done)
				}()
				synctest.Wait()
				if phase == "idle at gate" {
					if !old.beginIdleClose() {
						t.Fatal("peer did not retire")
					}
				} else {
					stop()
				}
				<-old.gate
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("visitor returned before physical retirement", err)
				default:
				}
				if f.singles.Load() != 0 || len(old.visitors) != 0 {
					t.Fatal("visitor entered the retiring peer")
				}
				if phase == "deadline during cleanup" {
					<-done
					if conn != nil || !errors.Is(err, context.DeadlineExceeded) || owner.sharedPeers[key] != old || f.singles.Load() != 0 {
						t.Fatal("wait lost the caller's deadline or released the retiring peer", err)
					}
					return
				}
				// another caller wins the pool slot as the old owner finishes.
				f.p.ready = make(chan struct{})
				close(f.p.ready)
				owner.mu.Lock()
				owner.sharedPeers[key] = f.p
				owner.mu.Unlock()
				close(old.done)
				<-done
				if err != nil || conn == nil || f.singles.Load() != 1 {
					t.Fatal("replacement did not admit exactly once", err, f.singles.Load())
				}
				f.cancel()
				_ = conn.Close()
			})
		})
	}
}

func TestSharedPeerSiblingCapacityDenialReleasesSelection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 1)
		<-f.start(t).done
		before := f.p.carriers
		f.reservationFull[1] = true
		conn, err := f.p.openVisitor(f.ctx, f.visitorHeader(t, 0), nil)
		var rejection *tunnel.ProtocolError
		if conn != nil || !errors.As(err, &rejection) || rejection.Code != tunnelv1.CapacityExceeded {
			t.Fatal("admitted without sibling capacity", err)
		}
		if f.p.carriers != before {
			t.Fatal("capacity rejection retired a healthy carrier")
		}
		f.assertInstalled(t, 1)
		f.assertSurvivor(t)
	})
}

func TestSharedPeerRenewalIsolatesSilentRelayBeforeAdmission(t *testing.T) {
	for _, stalled := range []uint8{0, 1} {
		t.Run([2]string{"first", "second"}[stalled], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newPeerRepairFixture(t, 1)
				<-f.start(t).done
				f.stalledRenewal[stalled] = true
				f.stalledReservation = &stalled
				h := f.visitorHeader(t, 1-stalled)
				started := time.Now()
				if err := f.p.refreshCarriers(f.state); err != nil {
					t.Fatal(err)
				}
				if elapsed := time.Since(started); elapsed > alternateAttemptTimeout {
					t.Error("unresponsive renewal delayed the next peer refresh", elapsed)
				}
				started = time.Now()
				conn, err := f.p.openVisitor(f.ctx, h, nil)
				if err != nil {
					t.Fatal("survivor could not admit", err)
				}
				if elapsed := time.Since(started); elapsed != 0 || f.stalledCommands.Load() != 1 {
					t.Error("visitor waited for a known silent relay", elapsed, f.stalledCommands.Load())
				}
				if f.p.carriers[stalled] != nil || f.p.carriers[1-stalled] == nil {
					t.Fatal("unreserved path eligible for visitor traffic")
				}
				f.mu.Lock()
				charges := len(f.charged[1-stalled])
				f.mu.Unlock()
				if charges != 2 {
					t.Fatal("survivor lost a visitor reservation", charges)
				}
				f.p.visitors[h.VisitorConnectionID].cancel()
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
				f.mu.Lock()
				defer f.mu.Unlock()
				if len(f.charged[1-stalled]) != 1 {
					t.Error("survivor did not release exactly one visitor")
				}
			})
		})
	}
}

func TestSharedPeerRenewalWithoutSurvivorKeepsExistingDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 1)
		<-f.start(t).done
		f.stalledRenewal = [2]bool{true, true}
		before := f.p.carriers
		if err := f.p.refreshCarriers(f.state); err != nil {
			t.Fatal(err)
		}
		if f.p.carriers != before || f.stalledCommands.Load() != 2 {
			t.Fatal("a missed renewal retired delivery without a confirmed survivor")
		}
		f.assertSurvivor(t)
	})
}

func TestSharedPeerDrainingRelayDoesNotBlockSurvivor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 1)
		f.finReceived, f.returnEnd = make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(f.returnEnd) })
		defer release()
		f.closeErr = errors.New("retired relay close failed")
		<-f.start(t).done
		old := f.p.carriers[1]
		h := f.visitorHeader(t, 0)
		f.stalledRenewal[1] = true
		refreshed := make(chan error, 1)
		go func() { refreshed <- f.p.refreshCarriers(f.state) }()
		<-f.finReceived
		if old.life.Err() == nil || old.admit(tunnelv1.PeerPacket{}) {
			t.Fatal("retiring relay still admits packets or commands")
		}
		start := time.Now()
		ctx, cancel := context.WithTimeout(f.ctx, alternateAttemptTimeout)
		defer cancel()
		conn, err := f.p.openVisitor(ctx, h, nil)
		if err != nil || time.Since(start) != 0 {
			t.Fatal("survivor waited for the other relay's physical close", time.Since(start), err)
		}
		if err := <-refreshed; err != nil {
			t.Fatal(err)
		}
		f.assertSurvivor(t)
		f.p.visitors[h.VisitorConnectionID].cancel()
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.p.refreshCarriers(f.state); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if f.opens.Load() != 1 || f.p.carriers[1] != nil {
			t.Fatal("repair overlapped physical retirement")
		}
		f.p.repairs[1].cancel()
		<-f.p.repairs[1].done
		release()
		if err := f.p.packets.Close(); !errors.Is(err, f.closeErr) {
			t.Fatal("shutdown lost the retired relay's close failure", err)
		}
		<-f.retired
		if !f.ended.Load() {
			t.Fatal("shutdown reset the retired relay before ReturnEnded")
		}
	})
}

func TestSharedPeerReservationRetirementWakesConcurrentAdmissions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 1)
		<-f.start(t).done
		stalled := uint8(1)
		f.stalledReservation = &stalled
		started := time.Now()
		results := make(chan error, 3)
		for i := range cap(results) {
			if i != 0 {
				// stagger offered visitors within one silent reservation interval.
				time.Sleep(alternateAttemptTimeout / 4)
			}
			h := f.visitorHeader(t, 0)
			go func() {
				conn, err := f.p.openVisitor(f.ctx, h, nil)
				if err == nil {
					f.p.mu.Lock()
					f.p.visitors[h.VisitorConnectionID].cancel()
					f.p.mu.Unlock()
					err = conn.Close()
				}
				results <- err
			}()
		}
		for range cap(results) {
			if err := <-results; err != nil {
				t.Fatal("visitor lost its survivor", err)
			}
		}
		if elapsed := time.Since(started); elapsed != alternateAttemptTimeout {
			t.Fatal("each visitor spent its own timeout on the retired revision", elapsed)
		}
		f.assertSurvivor(t)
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
