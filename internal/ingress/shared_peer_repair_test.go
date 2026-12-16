package ingress

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestSharedPeerPacketAuthorityFollowsOnlyItsRevision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &ingressPeer{ctx: t.Context()}
		p.paths[0] = peer.NewCarrierSlot()
		defer p.paths[0].Close()
		c := &ingressPeerCarrier{until: new(atomic.Pointer[time.Time])}
		p.carriers[0] = c
		h := tunnelv1.ServiceForwardingHeader{ServingUntil: time.Now().Add(time.Second), ExpiresAt: time.Now().Add(3 * time.Second)}
		c.renew(h)
		snapshot := *c
		packet := tunnelv1.PeerPacket{Kind: tunnelv1.PeerData}
		if !snapshot.admit(packet) {
			t.Fatal("live carrier refused data")
		}
		time.Sleep(time.Second)
		if snapshot.admit(packet) {
			t.Fatal("accepted at serving cutoff")
		}
		h.ServingUntil = time.Now().Add(time.Minute)
		c.renew(h)
		if !snapshot.admit(packet) {
			t.Fatal("renewal did not reach the packet reader")
		}
		time.Sleep(2 * time.Second)
		if snapshot.admit(packet) {
			t.Fatal("accepted at expiry")
		}
		h.ExpiresAt = h.ServingUntil
		c.renew(h)
		if err := p.removeCarrierLocked(0); err != nil {
			t.Fatal(err)
		}
		p.carriers[0] = &ingressPeerCarrier{until: new(atomic.Pointer[time.Time])}
		p.carriers[0].renew(h)
		if snapshot.admit(packet) || !p.carriers[0].admit(packet) {
			t.Fatal("replacement revived retired admission")
		}
	})
}

func TestSharedPeerRepairBatchesVisitorsWithCommandLatency(t *testing.T) {
	for _, count := range []int{96, 257} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newPeerRepairFixture(t, count)
				f.latency = 30 * time.Millisecond
				started := time.Now()
				repair := f.start(t)
				<-repair.done
				batches := (count + tunnelv1.MaxServicePeerReserveBatchIDs - 1) / tunnelv1.MaxServicePeerReserveBatchIDs
				if elapsed := time.Since(started); elapsed != time.Duration(batches)*f.latency {
					t.Fatal("restoration did not use bounded batches", elapsed)
				}
				f.assertInstalled(t, count)
				if f.batches.Load() != int32(batches) || f.singles.Load() != 0 {
					t.Fatal("restoration serialized per-visitor commands", f.batches.Load(), f.singles.Load())
				}
				f.assertSurvivor(t)
			})
		})
	}
}

func TestSharedPeerRepairReconcilesAdmissionsAndClosuresOutsideGate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 96)
		f.hold = make(chan struct{})
		repair := f.start(t)
		<-f.entered
		// spend more than the old whole-repair budget while the first batch is
		// held. new admission and retirement must finish on the survivor.
		time.Sleep(3 * time.Second)
		h := f.visitorHeader(t, 0)
		visitor, err := f.p.openVisitor(f.ctx, h, func(context.Context) error { return nil })
		if err != nil {
			t.Fatal("held restoration blocked survivor admission", err)
		}
		seed := repairVisitorID(0)
		f.p.mu.Lock()
		v := f.p.visitors[seed]
		f.p.mu.Unlock()
		f.p.releaseVisitor(seed, v)
		f.assertSurvivor(t)
		if f.p.carriers[1] != nil || f.activations.Load() != 0 {
			t.Fatal("replacement carried packets before restoring visitors")
		}
		close(f.hold)
		<-repair.done
		f.assertInstalled(t, 96)
		f.mu.Lock()
		_, removed := f.charged[1][seed]
		_, added := f.charged[1][h.VisitorConnectionID]
		f.mu.Unlock()
		if removed || !added || f.batches.Load() != 2 || f.releases.Load() != 2 {
			t.Fatal("restoration missed concurrent visitor changes", removed, added, f.batches.Load(), f.releases.Load())
		}
		// cancellation closes this visitor's streams and releases its charge on
		// both installed carriers.
		f.p.mu.Lock()
		f.p.visitors[h.VisitorConnectionID].cancel()
		f.p.mu.Unlock()
		if err := visitor.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSharedPeerRepairCapacityFailurePreservesSurvivor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 129)
		f.capacity = 128
		repair := f.start(t)
		<-repair.done
		<-f.retired
		if !f.ended.Load() {
			t.Fatal("failed reservation reset the reply before ReturnEnded")
		}
		if f.p.carriers[1] != nil || f.activations.Load() != 0 {
			t.Fatal("partially reserved replacement became eligible")
		}
		f.mu.Lock()
		remaining := len(f.charged[1])
		old := len(f.charged[0])
		f.mu.Unlock()
		if remaining != 0 || old != 129 {
			t.Fatal("failed restoration leaked charges or touched the survivor", remaining, old)
		}
		f.assertSurvivor(t)
		h := f.visitorHeader(t, 0)
		connection, err := f.p.openVisitor(f.ctx, h, func(context.Context) error { return nil })
		if err != nil {
			t.Fatal("absent replacement blocked later survivor admission", err)
		}
		f.p.mu.Lock()
		f.p.visitors[h.VisitorConnectionID].cancel()
		f.p.mu.Unlock()
		if err := connection.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSharedPeerSelectedRelayReservationLeavesSurvivorBudget(t *testing.T) {
	for _, stalled := range []uint8{0, 1} {
		t.Run(fmt.Sprint(stalled), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newPeerRepairFixture(t, 1)
				<-f.start(t).done
				f.assertInstalled(t, 1)
				f.stalledReservation = &stalled
				selected, survivor := f.visitorHeader(t, stalled), f.visitorHeader(t, 1-stalled)
				call, cancel := context.WithTimeout(f.ctx, 10*time.Second)
				defer cancel()
				diagnostic := &visitorDiagnostic{}
				call = context.WithValue(call, visitorDiagnosticKey{}, diagnostic)
				started := time.Now()
				connection, err := f.p.openVisitor(call, selected, func(context.Context) error { return nil })
				if connection != nil || err == nil || call.Err() != nil || time.Since(started) > alternateAttemptTimeout {
					t.Fatal("selected relay spent the survivor's admission budget", time.Since(started), err)
				}
				if got := diagnostic.peerAdmission; got.Gate != 0 || got.Reservation != alternateAttemptTimeout || got.Streams != 0 {
					t.Fatal("reservation delay was attributed to another opening phase", got)
				}
				if f.p.carriers[stalled] != nil || f.p.carriers[1-stalled] == nil || f.p.session.Err() != nil {
					t.Fatal("failed reservation retained the dead carrier or closed the peer")
				}
				connection, err = f.p.openVisitor(call, survivor, func(context.Context) error { return nil })
				if err != nil {
					t.Fatal("survivor could not admit after selected relay stopped replying", err)
				}
				f.cancel()
				_ = connection.Close()
			})
		})
	}
}

func TestSharedPeerAdmissionTimingsSeparateGateAndInnerStreams(t *testing.T) {
	t.Run("gate", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := &ingressPeer{ctx: t.Context(), gate: make(chan struct{}, 1)}
			p.gate <- struct{}{}
			diagnostic := &visitorDiagnostic{}
			call, cancel := context.WithTimeout(context.WithValue(t.Context(), visitorDiagnosticKey{}, diagnostic), 100*time.Millisecond)
			defer cancel()
			connection, err := p.openVisitor(call, tunnelv1.ServiceForwardingHeader{}, nil)
			if connection != nil || !errors.Is(err, context.DeadlineExceeded) ||
				diagnostic.peerAdmission != (PeerAdmissionTimings{Gate: 100 * time.Millisecond}) {
				t.Fatal("gate wait changed admission or timing", diagnostic.peerAdmission, err)
			}
		})
	})
	for _, phase := range []struct {
		name  string
		delay PeerAdmissionTimings
	}{
		{"create", PeerAdmissionTimings{Create: 10 * time.Millisecond}},
		{"introduction", PeerAdmissionTimings{Introduction: 10 * time.Millisecond}},
		{"acceptance", PeerAdmissionTimings{Acceptance: 10 * time.Millisecond}},
	} {
		t.Run(phase.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newPeerRepairFixture(t, 0)
				<-f.start(t).done
				f.p.session = delayedPeerOpeningSession{MeasuredSession: f.p.session, delay: phase.delay}
				diagnostic := &visitorDiagnostic{}
				call := context.WithValue(f.ctx, visitorDiagnosticKey{}, diagnostic)
				connection, err := f.p.openVisitor(call, f.visitorHeader(t, 0), nil)
				if err != nil {
					t.Fatal(err)
				}
				f.cancel()
				_ = connection.Close()
				want := PeerAdmissionTimings{Streams: 20 * time.Millisecond, Create: 2 * phase.delay.Create,
					Introduction: 2 * phase.delay.Introduction, Acceptance: 2 * phase.delay.Acceptance}
				if diagnostic.peerAdmission != want {
					t.Fatal("inner stream delay was attributed to another operation", diagnostic.peerAdmission, want)
				}
			})
		})
	}
}

type delayedPeerOpeningSession struct {
	muxsession.MeasuredSession
	delay PeerAdmissionTimings
}

func (s delayedPeerOpeningSession) OpenStream(ctx context.Context) (muxsession.Stream, error) {
	// simulated stream-credit latency, not fixture readiness synchronization.
	time.Sleep(s.delay.Create)
	stream, err := s.MeasuredSession.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	return &delayedPeerOpeningStream{Stream: stream, delay: s.delay}, nil
}

type delayedPeerOpeningStream struct {
	muxsession.Stream
	delay               PeerAdmissionTimings
	readOnce, writeOnce sync.Once
}

func (s *delayedPeerOpeningStream) Read(b []byte) (int, error) {
	s.readOnce.Do(func() { time.Sleep(s.delay.Acceptance) })
	return s.Stream.Read(b)
}

func (s *delayedPeerOpeningStream) Write(b []byte) (int, error) {
	s.writeOnce.Do(func() { time.Sleep(s.delay.Introduction) })
	return s.Stream.Write(b)
}

func TestSharedPeerRepairCancelsStaleAndExpiredAttempts(t *testing.T) {
	for _, cause := range []string{"assignment", "relay absent", "authority", "relay deadline", "run deadline", "owner"} {
		t.Run(cause, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newPeerRepairFixture(t, 4)
				f.hold = make(chan struct{})
				switch cause {
				case "authority":
					f.state.Authority.ValidUntil = time.Now().Add(time.Second).Unix()
				case "relay deadline":
					f.state.Relays[1].ServingUntil = time.Now().Add(time.Second)
				case "run deadline":
					f.state.Until = time.Now().Add(time.Second)
				}
				repair := f.start(t)
				<-f.entered
				// another observation cannot overlap a second attempt in this slot.
				if err := f.p.refreshCarriers(f.state); err != nil || f.p.repairs[1] != repair {
					t.Fatal("observation replaced an outstanding repair", err)
				}
				next := f.state
				next.Relays = slices.Clone(next.Relays)
				switch cause {
				case "assignment":
					next.Relays[1].ConnectionAssignmentRevision++
					if err := f.p.refreshCarriers(next); err != nil {
						t.Fatal(err)
					}
				case "relay absent":
					next.Relays = next.Relays[:1]
					if err := f.p.refreshCarriers(next); err != nil {
						t.Fatal(err)
					}
				case "owner":
					f.cancel()
				default:
					time.Sleep(time.Second)
				}
				<-repair.done
				close(f.hold)
				<-f.retired
				if f.p.carriers[1] != nil || f.activations.Load() != 0 {
					t.Fatal("stale or expired repair installed")
				}
				if f.opens.Load() != 1 {
					t.Fatal("slot had concurrent repair attempts", f.opens.Load())
				}
			})
		})
	}
}

func TestSharedPeerRepairOwnerJoinsPhysicalCleanupFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 4)
		f.hold = make(chan struct{})
		f.closeEntered, f.closeRelease = make(chan struct{}), make(chan struct{})
		f.closeErr = errors.New("repair physical close failed")
		repair := f.start(t)
		<-f.entered
		f.cancel()
		<-f.closeEntered
		joined := make(chan struct{})
		go func() { f.p.workers.Wait(); close(joined) }()
		synctest.Wait()
		select {
		case <-joined:
			t.Fatal("owner returned before repair cleanup")
		case <-repair.done:
			t.Fatal("repair returned before cancellation callback joined")
		default:
		}
		close(f.closeRelease)
		<-joined
		close(f.hold)
		if err := f.p.cleanup.Err(); !errors.Is(err, f.closeErr) {
			t.Fatal("owner lost independent physical cleanup failure", err)
		}
	})
}

func TestSharedPeerRepairExpiryDuringActivationCannotInstall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 4)
		f.state.Until = time.Now().Add(time.Second)
		repair, refreshed := f.startHeldActivation(t)
		if repair.ctx.Err() != nil {
			t.Fatal("activation expired before its deadline was exercised")
		}
		time.Sleep(time.Second)
		<-repair.done
		if err := <-refreshed; err != nil {
			t.Fatal(err)
		}
		if f.p.carriers[1] != nil || f.p.packets.Stats(1).SentFrames != 0 {
			t.Fatal("expired activation installed packet delivery")
		}
		close(f.activationHold)
		<-f.retired
		f.assertSurvivor(t)
	})
}

func TestSharedPeerBootstrapOffersOnlyItsSetupLifetime(t *testing.T) {
	for _, change := range []string{"routing estimate", "relay estimate", "routing expiry", "relay expiry"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newPeerRepairFixture(t, 0)
				// the fixture already owns the peer session; exercise initial
				// carrier admission without dialing another inner connection.
				f.p.transport = peer.NewSessionTransport(f.p.packets)
				defer f.p.transport.Close()
				setup, cancel := context.WithTimeout(f.ctx, 10*time.Second)
				defer cancel()
				until, _ := setup.Deadline()
				current := f.state
				current.Relays = slices.Clone(current.Relays)
				switch change {
				case "routing estimate":
					current.Until = current.Until.Add(-time.Millisecond)
				case "relay estimate":
					current.Relays[1].ServingUntil = current.Relays[1].ServingUntil.Add(-time.Millisecond)
				case "routing expiry":
					current.Until = until.Add(-time.Millisecond)
				case "relay expiry":
					current.Relays[1].ServingUntil = until.Add(-time.Millisecond)
				}
				f.p.owner.peerState = func(context.Context, string, string) (ServicePeerState, error) { return current, nil }
				err := f.p.openCarrier(setup, f.state, f.state.Relays[1], nil)
				if strings.HasSuffix(change, "expiry") {
					if !errors.Is(err, ErrServiceAdmission) || f.p.carriers[1] != nil || f.activations.Load() != 0 {
						t.Fatal("bootstrap outran the current routing or relay deadline", err)
					}
				} else {
					if err != nil {
						t.Fatal("current authority rejected within the complete setup lifetime", err)
					}
					h := f.p.carriers[1].header
					if !h.ExpiresAt.Equal(until) || !h.ServingUntil.Equal(until) ||
						h.Peer.Authority.ValidUntil != f.state.Authority.ValidUntil {
						t.Fatal("bootstrap extended setup or rewrote signed authority")
					}
					f.assertInstalled(t, 0)
				}
				f.assertSurvivor(t)
			})
		})
	}
}

func TestSharedPeerRepairRoutingChangesDuringActivationCannotInstall(t *testing.T) {
	for _, change := range []string{"endpoint", "unavailable", "renewal"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newPeerRepairFixture(t, 4)
				var current atomic.Pointer[ServicePeerState]
				current.Store(&f.state)
				f.p.owner.peerState = func(ctx context.Context, _, _ string) (ServicePeerState, error) {
					if state := current.Load(); state != nil {
						return *state, nil
					}
					<-ctx.Done()
					return ServicePeerState{}, context.Cause(ctx)
				}
				generation := f.p.paths[1].Generation()
				repair, refreshed := f.startHeldActivation(t)
				select {
				case f.p.gate <- struct{}{}:
					<-f.p.gate
					t.Fatal("activation did not hold the refresh gate")
				default:
				}
				current.Store(repairRoutingChange(f.state, change))
				// the routing owner has changed, but refreshCarriers cannot cancel
				// this worker while activation owns its gate.
				if repair.ctx.Err() != nil {
					t.Fatal("repair was already canceled before its final fence")
				}
				close(f.activationHold)
				<-repair.done
				if err := <-refreshed; err != nil {
					t.Fatal(err)
				}
				if change == "renewal" {
					f.assertInstalled(t, 4)
					header := f.p.carriers[1].header
					if !header.ExpiresAt.Equal(repair.state.Until) || header.Peer.Authority.ValidUntil != repair.state.Authority.ValidUntil {
						t.Fatal("current routing renewal extended the captured repair authority")
					}
				} else {
					if f.p.carriers[1] != nil || f.p.paths[1].Generation() != generation {
						t.Fatal("stale activation physically installed a carrier")
					}
					<-f.retired
					if !f.ended.Load() {
						t.Fatal("rejected activation reset the reply before ReturnEnded")
					}
				}
				f.assertSurvivor(t)
			})
		})
	}
}

func TestSharedPeerRepairFenceChecksCurrentRouting(t *testing.T) {
	for change, reason := range map[string]string{
		"endpoint":          "endpoint_or_policy_changed",
		"policy":            "endpoint_or_policy_changed",
		"assignment":        "connected_relay_changed_or_expired",
		"relay absent":      "connected_relay_changed_or_expired",
		"ingress lease":     "run_or_ingress_changed",
		"shorter authority": "authority_lifetime_shortened",
		"shorter routing":   "routing_lifetime_shortened",
		"unavailable":       "routing_lookup",
		"renewal":           "",
	} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				state := peerRepairState(t, "app.example")
				current := repairRoutingChange(state, change)
				owner := &Forwarder{peerState: func(ctx context.Context, _, _ string) (ServicePeerState, error) {
					if current == nil {
						<-ctx.Done()
						return ServicePeerState{}, context.Cause(ctx)
					}
					return *current, nil
				}}
				p := &ingressPeer{ctx: t.Context(), owner: owner, id: "ipp_" + strings.Repeat("a", 22)}
				repair := &ingressPeerRepair{ctx: t.Context(), state: state, relay: state.Relays[1]}
				p.repairs[1], p.revisions[1] = repair, 1
				header := p.header(state, state.Relays[1], tunnelv1.ServicePeerCarrier, 1, "")
				err := p.carrierRepairFence(header, repair)
				if (err == nil) != (change == "renewal") {
					t.Fatal("repair fence accepted changed authority or rejected its renewal", err)
				}
				if PeerCarrierRejection(err) != reason || err != nil && !errors.Is(err, ErrServiceAdmission) {
					t.Fatal("repair fence lost its stable admission cause or diagnostic reason", err)
				}
				if change == "unavailable" && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("routing wait lost its original deadline", err)
				}
			})
		})
	}
}

func TestPeerCarrierRejectionKeepsPrivateCauses(t *testing.T) {
	private := errors.New("private authority material")
	cause := errors.Join(ErrServiceAdmission, private)
	rejection := &peerCarrierRejection{"routing_lookup", cause}
	wrapped := fmt.Errorf("opening: %w", errors.Join(context.Canceled, rejection))
	if PeerCarrierRejection(wrapped) != "routing_lookup" || !errors.Is(wrapped, private) ||
		!errors.Is(wrapped, ErrServiceAdmission) || strings.Contains(rejection.Error(), private.Error()) {
		t.Fatal("carrier rejection lost its safe category or private cause")
	}
	if PeerCarrierRejection(private) != "" || PeerCarrierRejection(nil) != "" {
		t.Fatal("ordinary errors acquired a carrier rejection category")
	}
}

func repairRoutingChange(state ServicePeerState, change string) *ServicePeerState {
	state.Relays = slices.Clone(state.Relays)
	switch change {
	case "endpoint":
		state.Authority.EndpointRevision++
	case "policy":
		state.Authority.VisitorPolicyRevision++
	case "assignment":
		state.Relays[1].ConnectionAssignmentRevision++
	case "relay absent":
		state.Relays = state.Relays[:1]
	case "ingress lease":
		state.Ingress.IngressLeaseRevision++
	case "shorter authority":
		state.Authority.ValidUntil--
	case "shorter routing":
		state.Until = state.Until.Add(-time.Millisecond)
	case "unavailable":
		return nil
	case "renewal":
		state.Until = state.Until.Add(time.Second)
		state.Authority.ValidUntil++
		state.Relays[1].ServingUntil = state.Relays[1].ServingUntil.Add(time.Second)
	}
	return &state
}

func TestSharedPeerRepairKeepsNewCarrierBeforeFirstProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 0)
		local, remote := net.Pipe()
		defer remote.Close()
		if err := f.p.paths[0].Install(&peer.StreamCarrier{Conn: local}); err != nil {
			t.Fatal(err)
		}
		current := f.p.carriers[0]
		current.probeUntil = time.Now().Add(f.p.packets.PathTimeout())
		if f.p.packets.PathHealthy(0) {
			t.Fatal("fixture already has a probe reply")
		}
		state := f.state
		state.Relays = state.Relays[:1]
		if err := f.p.refreshCarriers(state); err != nil {
			t.Fatal(err)
		}
		if f.p.carriers[0] != current || f.p.repairs[0] != nil {
			t.Fatal("initial refresh retired the only carrier before its first probe")
		}
	})
}

func TestSharedPeerRepairBatchShrinksForEscapedMetadata(t *testing.T) {
	state := peerRepairState(t, "app.example")
	p := &ingressPeer{owner: &Forwarder{}, id: "ipp_" + strings.Repeat("a", 22)}
	h := p.header(state, state.Relays[1], tunnelv1.ServicePeerCarrier, 1, "")
	maximum := strings.Repeat("\x01", 256)
	h.PublicService.IngressID, h.Peer.Authority.IngressID = maximum, maximum
	h.RelayID, h.RelayServiceID = maximum, maximum
	ids := make([]string, 128)
	for i := range ids {
		ids[i] = repairVisitorID(i)
	}
	batch, count, err := peerReservationBatch(t.Context(), h, ids)
	if err != nil || count < 1 || count >= len(ids) {
		t.Fatal("escaped metadata was not bounded before sending", count, err)
	}
	if !slices.Equal(batch.Peer.VisitorConnectionIDs, ids[:count]) {
		t.Fatal("shrinking changed visitor identity or order")
	}
	if err := tunnelv1.WriteServiceForwardingHeader(io.Discard, batch); err != nil {
		t.Fatal("shrunk batch exceeded the frame bound", err)
	}
}

func TestSharedPeerSetupFallbackRequiresEveryAttemptUnsupported(t *testing.T) {
	for _, outcome := range []string{"unsupported", "capacity", "authority", "invalid header", "bootstrap accepted", "cleanup"} {
		t.Run(outcome, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newPeerRepairFixture(t, 0)
				f.rejections[0] = tunnelv1.ServicePeerUnsupported
				switch outcome {
				case "unsupported", "cleanup":
					f.rejections[1] = tunnelv1.ServicePeerUnsupported
				case "capacity":
					f.rejections[1] = tunnelv1.CapacityExceeded
				case "authority":
					f.rejections[1] = tunnelv1.Unauthenticated
				case "invalid header":
					f.rejections[1] = tunnelv1.InvalidMessage
				case "bootstrap accepted":
					f.activationReject = true
				}
				if outcome == "cleanup" {
					f.closeErr = errors.New("rejected stream cleanup failed")
				}
				owner := f.p.owner
				owner.peerState = func(context.Context, string, string) (ServicePeerState, error) { return f.state, nil }
				owner.peerVisitorCapacity = 512
				h := f.visitorHeader(t, 0)
				_, err := owner.openSharedServicePeer(f.ctx, f.state.Relays[0], h, nil)
				owner.workers.Wait()
				if err == nil || errors.Is(err, errSharedPeerUnsupported) != (outcome == "unsupported") {
					t.Fatal("mixed attempts changed the ordinary fallback boundary", err)
				}
				if f.attempts[0].Load() != 1 || f.attempts[1].Load() != 1 {
					t.Fatal("test did not exercise both carrier attempts", f.attempts[0].Load(), f.attempts[1].Load())
				}
				if outcome == "bootstrap accepted" && f.activations.Load() != 1 {
					t.Fatal("second attempt never completed bootstrap")
				}
				if outcome == "cleanup" && !errors.Is(err, f.closeErr) {
					t.Fatal("setup lost independent stream cleanup failure", err)
				}
			})
		})
	}
}

func TestSharedPeerPoolSaturationKeepsExistingPeerAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 0)
		h := f.visitorHeader(t, 0)
		key := servicePeerKey{h.PublicService.IngressRunID, h.ServiceRunID}
		f.p.owner.peerLimit = 1
		f.p.owner.sharedPeers = map[servicePeerKey]*ingressPeer{key: f.p}
		f.p.ready = make(chan struct{})
		close(f.p.ready)
		other := h
		other.ServiceRunID = "srun_" + strings.Repeat("b", 22)
		_, err := f.p.owner.openSharedServicePeer(f.ctx, f.state.Relays[0], other, nil)
		var rejected *tunnel.ProtocolError
		if !errors.As(err, &rejected) || rejected.Code != tunnelv1.CapacityExceeded || errors.Is(err, errSharedPeerUnsupported) {
			t.Fatal("saturated peer pool escaped shared admission", err)
		}
		connection, err := f.p.owner.openSharedServicePeer(f.ctx, f.state.Relays[0], h, func(context.Context) error { return nil })
		if err != nil {
			t.Fatal("pool saturation rejected an existing peer's visitor", err)
		}
		f.p.mu.Lock()
		f.p.visitors[h.VisitorConnectionID].cancel()
		f.p.mu.Unlock()
		if err := connection.Close(); err != nil {
			t.Fatal(err)
		}
		f.assertSurvivor(t)
	})
}

func TestSharedPeerSnapshotSeparatesServiceRunHealth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		run, oldRun := "srun_"+strings.Repeat("a", 22), "srun_"+strings.Repeat("b", 22)
		owner := &Forwarder{sharedPeers: make(map[servicePeerKey]*ingressPeer)}
		for id, count := range map[string]int{run: 1, oldRun: 3} {
			local, remote := net.Pipe()
			packets, err := peer.New(t.Context(), peer.Config{Key: [32]byte{1}, Role: 0, Paths: [2]peer.Carrier{&peer.StreamCarrier{Conn: local}, peer.NewCarrierSlot()}})
			if err != nil {
				t.Fatal(err)
			}
			other, err := peer.New(t.Context(), peer.Config{Key: [32]byte{1}, Role: 1, Paths: [2]peer.Carrier{&peer.StreamCarrier{Conn: remote}, peer.NewCarrierSlot()}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = packets.Close(); _ = other.Close() })
			p := &ingressPeer{packets: packets, ready: make(chan struct{}), visitors: make(map[string]*ingressPeerVisitor)}
			for i := range count {
				p.visitors[repairVisitorID(i)] = &ingressPeerVisitor{}
			}
			close(p.ready)
			owner.sharedPeers[servicePeerKey{run: id}] = p
		}
		synctest.Wait()
		all := owner.PeerSnapshot()
		if all.Peers != 2 || all.Visitors != 4 || all.HealthyCarriers != 2 {
			t.Fatal("aggregate snapshot lost an owned peer", all)
		}
		active := owner.ServiceRunPeerSnapshot(run)
		if active.Peers != 1 || active.Visitors != 1 || active.HealthyCarriers != 1 {
			t.Fatal("another run made an incomplete carrier pair look healthy", active)
		}
		for _, missing := range []string{"", "srun_" + strings.Repeat("c", 22)} {
			absent := owner.ServiceRunPeerSnapshot(missing)
			if absent.Peers != 0 || absent.Visitors != 0 || absent.HealthyCarriers != 0 {
				t.Fatal("missing run borrowed another publication's health", absent)
			}
		}
	})
}

func TestSharedPeerPoolRetirementHoldsCapacityThroughPhysicalClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPeerRepairFixture(t, 0)
		f.closeEntered, f.closeRelease = make(chan struct{}), make(chan struct{})
		f.closeErr = errors.New("retiring peer physical close failed")
		owner := f.p.owner
		owner.peerLimit = 1
		// a valid bootstrap followed by an invalid local stream allowance enters
		// serve's real owner cleanup with an installed carrier and no visitors.
		owner.peerVisitorCapacity = 0
		state := f.state
		state.Relays = state.Relays[1:]
		owner.peerState = func(context.Context, string, string) (ServicePeerState, error) { return state, nil }
		h := f.visitorHeader(t, 0)
		result := make(chan error, 1)
		go func() {
			_, err := owner.openSharedServicePeer(f.ctx, state.Relays[0], h, nil)
			result <- err
		}()
		<-f.closeEntered
		other := h
		other.ServiceRunID = "srun_" + strings.Repeat("b", 22)
		_, err := owner.openSharedServicePeer(f.ctx, state.Relays[0], other, nil)
		var rejected *tunnel.ProtocolError
		if !errors.As(err, &rejected) || rejected.Code != tunnelv1.CapacityExceeded {
			t.Fatal("retiring peer returned pool capacity before physical close", err)
		}
		select {
		case err := <-result:
			t.Fatal("setup returned before owned cleanup joined", err)
		default:
		}
		close(f.closeRelease)
		if err := <-result; !errors.Is(err, f.closeErr) || errors.Is(err, errSharedPeerUnsupported) {
			t.Fatal("retirement lost cleanup failure or allowed fallback", err)
		}
		owner.workers.Wait()
		owner.mu.Lock()
		left, cleanup := len(owner.sharedPeers), owner.closeErr
		owner.mu.Unlock()
		if left != 0 || !errors.Is(cleanup, f.closeErr) {
			t.Fatal("joined peer retained pool capacity or lost its cleanup failure", left, cleanup)
		}
	})
}

type peerRepairFixture struct {
	p                          *ingressPeer
	ctx                        context.Context
	cancel                     context.CancelFunc
	state                      ServicePeerState
	remote                     *peer.Endpoint
	trust                      *tls.Config
	mu                         sync.Mutex
	charged                    [2]map[string]struct{}
	active                     bool
	capacity                   int
	latency                    time.Duration
	hold, entered, retired     chan struct{}
	enteredOnce, retiredOnce   sync.Once
	opens, batches, singles    atomic.Int32
	releases, activations      atomic.Int32
	closeEntered, closeRelease chan struct{}
	closeErr                   error
	finReceived, returnEnd     chan struct{}
	rejections                 [2]tunnelv1.ErrorCode
	attempts                   [2]atomic.Int32
	activationReject           bool
	ended                      atomic.Bool
	activated, activationHold  chan struct{}
	renewAfterActivation       bool
	stalledReservation         *uint8
	reservationFull            [2]bool
	stalledRenewal             [2]bool
	stalledCommands            atomic.Int32
}

func repairVisitorID(i int) string { return fmt.Sprintf("vc_%022d", i) }

func peerRepairState(t *testing.T, hostname string) ServicePeerState {
	t.Helper()
	relay, h := restorationPoolTuple(t, "127.0.0.1:1234", hostname)
	relay.ServingUntil = time.Now().Add(30 * time.Second)
	sibling := relay
	sibling.ConnectionSlot = 1
	sibling.PublisherConnectionId = "pc_" + strings.Repeat("b", 22)
	sibling.RelayId, sibling.RelayServiceId = "relay-b", "relay-service-b"
	ingress := *h.PublicService
	ingress.DestinationPort = 0
	state := ServicePeerState{ServiceID: h.ServiceID, RunID: h.ServiceRunID, Hostname: hostname, RunNumber: h.RunNumber,
		Ingress: ingress, Until: relay.ServingUntil, Relays: []ingressv1.ServiceRelay{relay, sibling}}
	authority := tunnelv1.VisitorSourceAuthority{ServiceID: h.ServiceID, ServiceRunID: h.ServiceRunID, RunNumber: h.RunNumber,
		EndpointRevision: 1, IngressID: ingress.IngressID, IngressRunID: ingress.IngressRunID, IngressLeaseRevision: ingress.IngressLeaseRevision,
		VisitorPolicyRevision: 1, ValidUntil: relay.ServingUntil.Unix()}
	var err error
	state.Authority, state.Key, err = visitortoken.IssueVisitorSourceAuthority([32]byte{1}, authority, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func newPeerRepairFixture(t *testing.T, visitors int) *peerRepairFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	f := &peerRepairFixture{ctx: ctx, cancel: cancel, capacity: 512, entered: make(chan struct{}), retired: make(chan struct{}), activated: make(chan struct{})}
	material := newForwardingTestMaterial(t)
	f.state = peerRepairState(t, material.serverName)
	relay := f.state.Relays[0]
	var err error
	owner := &Forwarder{context: ctx, connector: &restorationGateConnector{}, peerTLS: &tls.Config{RootCAs: material.roots}, peerLimit: 128, sessions: make(map[relaySessionKey]*relaySession)}
	owner.peerState = func(context.Context, string, string) (ServicePeerState, error) { return f.state, nil }
	p := &ingressPeer{owner: owner, ctx: ctx, cancel: cancel, id: "ipp_" + strings.Repeat("a", 22), secret: [32]byte{2},
		gate: make(chan struct{}, 1), visitors: make(map[string]*ingressPeerVisitor), streams: 512}
	f.p = p
	f.trust = &tls.Config{Certificates: []tls.Certificate{material.relay}}
	for slot, relay := range f.state.Relays {
		f.charged[slot] = make(map[string]struct{})
		transport := newRepairTestSession(ctx, func(stream net.Conn, index int) {
			if index == 0 {
				if _, err := tunnelv1.ReadControl(stream); err != nil {
					t.Error(err)
					return
				}
				if err := tunnelv1.WriteControl(stream, tunnelv1.Message{Type: tunnelv1.HelloAccepted, ProtocolVersion: tunnelv1.Version}); err != nil {
					t.Error(err)
				}
				<-ctx.Done()
				return
			}
			f.command(t, stream)
		})
		transport.closeStream = func(index int) error {
			if slot != 1 || index != 1 {
				return nil
			}
			if f.closeEntered != nil {
				close(f.closeEntered)
				<-f.closeRelease
			}
			return f.closeErr
		}
		session, err := tunnel.Dial(ctx, transport, tunnelv1.Message{Type: tunnelv1.Hello, ProtocolVersion: tunnelv1.Version,
			Role: tunnelv1.Ingress, Credential: forwardingClusterSecret})
		if err != nil {
			t.Fatal(err)
		}
		target := relayTarget{address: relay.InternalRelayAddress, serverName: relay.TlsServerName, relayServiceID: relay.RelayServiceId,
			relayID: relay.RelayId, relayRunID: relay.RelayRunId, relayLeaseRevision: uint64(relay.RelayLeaseRevision)}
		ready := make(chan struct{})
		close(ready)
		packets, err := peer.NewDispatchedSharedSession(ctx, transport)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = packets.Close() })
		owner.sessions[target.key()] = &relaySession{session: session, ready: ready, transport: tunnel.TransportWSS, packets: packets}
		t.Cleanup(func() { cancel(); _ = session.Close() })
	}
	p.paths = [2]*peer.CarrierSlot{peer.NewCarrierSlot(), peer.NewCarrierSlot()}
	local, remote := net.Pipe()
	if err := p.paths[0].Install(&peer.StreamCarrier{Conn: local}); err != nil {
		t.Fatal(err)
	}
	p.packets, err = peer.New(ctx, peer.Config{Key: p.secret, Role: 0, Paths: [2]peer.Carrier{p.paths[0], p.paths[1]}})
	if err != nil {
		t.Fatal(err)
	}
	f.remote, err = peer.New(ctx, peer.Config{Key: p.secret, Role: 1, Paths: [2]peer.Carrier{&peer.StreamCarrier{Conn: remote}, peer.NewCarrierSlot()}})
	if err != nil {
		t.Fatal(err)
	}
	life, ok := p.paths[0].InstalledContext()
	if !ok {
		t.Fatal("missing survivor")
	}
	p.carriers[0] = &ingressPeerCarrier{life: life, relay: relay, header: p.header(f.state, relay, tunnelv1.ServicePeerCarrier, 1, "")}
	p.revisions[0] = 1
	for i := range visitors {
		life, stop := context.WithCancel(ctx)
		p.visitors[repairVisitorID(i)] = &ingressPeerVisitor{ctx: life, cancel: stop}
		p.visitorWork.Add(1)
		f.charged[0][repairVisitorID(i)] = struct{}{}
	}
	p.session = newRepairTestSession(ctx, func(stream net.Conn, _ int) {
		_, _, err := tunnelv1.ReadServicePeerIntroduction(stream)
		if err != nil {
			t.Error(err)
			return
		}
		if err := tunnelv1.WriteReturnFrame(stream, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnAccepted}); err != nil {
			t.Error(err)
			return
		}
		_, _ = io.Copy(io.Discard, stream)
	})
	t.Cleanup(func() {
		cancel()
		_ = p.session.Close()
		_ = p.packets.Close()
		_ = f.remote.Close()
		p.workers.Wait()
		p.mu.Lock()
		left := make(map[string]*ingressPeerVisitor, len(p.visitors))
		for id, v := range p.visitors {
			left[id] = v
		}
		p.mu.Unlock()
		for id, v := range left {
			p.releaseVisitor(id, v)
		}
		p.visitorWork.Wait()
	})
	synctest.Wait()
	return f
}

func (f *peerRepairFixture) start(t *testing.T) *ingressPeerRepair {
	t.Helper()
	if err := f.p.refreshCarriers(f.state); err != nil {
		t.Fatal(err)
	}
	repair := f.p.repairs[1]
	if repair == nil {
		t.Fatal("missing restoration worker")
	}
	return repair
}

func (f *peerRepairFixture) startHeldActivation(t *testing.T) (*ingressPeerRepair, <-chan error) {
	t.Helper()
	f.activationHold = make(chan struct{})
	// force renewal's final gate acquisition to follow activation. synchronous
	// refresh would prevent the test from releasing activation before its timer.
	f.renewAfterActivation = true
	refreshed := make(chan error, 1)
	f.p.workers.Go(func() { refreshed <- f.p.refreshCarriers(f.state) })
	<-f.activated
	repair := f.p.repairs[1]
	if repair == nil {
		t.Fatal("missing restoration worker at activation")
	}
	return repair, refreshed
}

func (f *peerRepairFixture) visitorHeader(t *testing.T, slot uint8) tunnelv1.ServiceForwardingHeader {
	t.Helper()
	h := f.p.carriers[slot].header
	h.Kind, h.SourceIP, h.VisitorConnectionID = tunnelv1.ServiceForwardingStream, "192.0.2.1", publicServiceTestID(t, "vc_")
	admission := *h.PublicService
	admission.DestinationPort = 443
	h.PublicService = &admission
	h.Peer = &tunnelv1.ServicePeerOffer{ServerName: f.state.Hostname}
	return h
}

func (f *peerRepairFixture) assertInstalled(t *testing.T, count int) {
	t.Helper()
	if f.p.carriers[1] == nil || f.activations.Load() != 1 {
		t.Fatal("replacement did not install", f.p.cleanup.Err())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.charged[1]) != count {
		t.Fatal("activated without all live reservations", len(f.charged[1]), count)
	}
}

func (f *peerRepairFixture) assertSurvivor(t *testing.T) {
	t.Helper()
	if !f.p.packets.PathHealthy(0) || f.p.carriers[0] == nil {
		t.Fatal("repair retired the surviving path")
	}
	if _, err := f.p.packets.WriteTo([]byte("live visitor"), f.remote.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	var packet [64]byte
	n, _, err := f.remote.ReadFrom(packet[:])
	if err != nil || string(packet[:n]) != "live visitor" {
		t.Fatal("repair damaged existing visitor packets", err)
	}
}

func readRepairFixtureHeader(stream net.Conn) (tunnelv1.ServiceForwardingHeader, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(stream, prefix[:]); err != nil {
		return tunnelv1.ServiceForwardingHeader{}, err
	}
	var reader io.Reader = io.MultiReader(bytes.NewReader(prefix[:]), stream)
	if prefix == [4]byte{} {
		if err := tunnelv1.WriteReturnFrame(stream, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnPeerAccepted}); err != nil {
			return tunnelv1.ServiceForwardingHeader{}, err
		}
		reader = stream
	}
	return tunnelv1.ReadServiceForwardingHeader(reader)
}

func (f *peerRepairFixture) command(t *testing.T, stream net.Conn) {
	var first [1]byte
	if _, err := io.ReadFull(stream, first[:]); err != nil {
		t.Error(err)
		return
	}
	if first[0] == tunnelv1.Version {
		_, _ = io.Copy(io.Discard, stream)
		return
	}
	h, err := readRepairFixtureHeader(&repairPrefixedConn{stream, io.MultiReader(bytes.NewReader(first[:]), stream)})
	if err != nil {
		t.Error(err)
		return
	}
	if _, err := tunnelv1.ReadInitialBytes(stream); err != nil {
		t.Error(err)
		return
	}
	if h.Peer.Mode == tunnelv1.ServicePeerCarrier {
		f.attempts[h.ConnectionSlot].Add(1)
		if code := f.rejections[h.ConnectionSlot]; code != "" {
			_ = tunnelv1.WriteReturnFrame(stream, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnRejected, Code: code})
			_, _ = io.Copy(io.Discard, stream)
			return
		}
		f.opens.Add(1)
		f.mu.Lock()
		f.active = true
		f.mu.Unlock()
		defer func() {
			f.mu.Lock()
			clear(f.charged[1])
			f.active = false
			f.mu.Unlock()
			f.retiredOnce.Do(func() { close(f.retired) })
		}()
		if err := tunnelv1.WriteReturnFrame(stream, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnPeerAccepted}); err != nil {
			return
		}
		call, cancel := context.WithDeadline(f.ctx, h.ExpiresAt)
		defer cancel()
		connection, err := peer.BootstrapCarrier(call, repairReplyConn{stream}, f.trust, true, func(exchange io.ReadWriter) error {
			if _, err := tunnelv1.ReadServicePeerBootstrap(exchange); err != nil {
				return err
			}
			if err := tunnelv1.WriteServicePeerInstalled(exchange, tunnelv1.ServicePeerInstalled{Streams: 512}); err != nil {
				return err
			}
			if _, err := tunnelv1.ReadServicePeerActivation(exchange); err != nil {
				return err
			}
			f.activations.Add(1)
			close(f.activated)
			if f.activationHold != nil {
				select {
				case <-f.activationHold:
				case <-f.ctx.Done():
				}
			}
			f.mu.Lock()
			charged := len(f.charged[1])
			f.mu.Unlock()
			if charged != len(f.p.livePeerVisitors()) {
				t.Error("activation preceded current visitor reservations")
			}
			if f.activationReject {
				return tunnelv1.WriteReturnFrame(exchange, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnRejected, Code: tunnelv1.InvalidMessage})
			}
			return tunnelv1.WriteReturnFrame(exchange, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnAccepted})
		})
		if err == nil {
			_, _ = io.Copy(io.Discard, connection)
		}
		if err == nil || errors.Is(err, io.EOF) {
			if f.finReceived != nil {
				close(f.finReceived)
				<-f.returnEnd
			}
			f.ended.Store(tunnelv1.WriteReturnFrame(stream, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnEnded}) == nil)
		}
		return
	}
	reply := tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnAccepted}
	if h.Peer.Mode == tunnelv1.ServicePeerRenew && f.renewAfterActivation {
		<-f.activated
	}
	if h.Peer.Mode == tunnelv1.ServicePeerReserve && f.stalledReservation != nil && h.ConnectionSlot == *f.stalledReservation ||
		h.Peer.Mode == tunnelv1.ServicePeerRenew && f.stalledRenewal[h.ConnectionSlot] {
		f.stalledCommands.Add(1)
		_, _ = io.Copy(io.Discard, stream)
		return
	}
	if h.Peer.Mode == tunnelv1.ServicePeerReserveBatch {
		f.batches.Add(1)
		f.enteredOnce.Do(func() { close(f.entered) })
		if f.hold != nil {
			select {
			case <-f.hold:
			case <-f.ctx.Done():
			}
		}
		// simulated wire latency, not fixture readiness synchronization.
		time.Sleep(f.latency)
	}
	f.mu.Lock()
	charged := f.charged[h.ConnectionSlot]
	switch h.Peer.Mode {
	case tunnelv1.ServicePeerReserveBatch:
		additional := 0
		for _, id := range h.Peer.VisitorConnectionIDs {
			if _, exists := charged[id]; !exists {
				additional++
			}
		}
		if !f.active || f.ctx.Err() != nil {
			reply = tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnRejected, Code: tunnelv1.StaleConnectionAssignment}
		} else if len(charged)+additional > f.capacity {
			reply = tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnRejected, Code: tunnelv1.CapacityExceeded}
		} else {
			for _, id := range h.Peer.VisitorConnectionIDs {
				charged[id] = struct{}{}
			}
		}
	case tunnelv1.ServicePeerReserve:
		f.singles.Add(1)
		if f.reservationFull[h.ConnectionSlot] {
			reply = tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnRejected, Code: tunnelv1.CapacityExceeded}
		} else {
			charged[h.VisitorConnectionID] = struct{}{}
		}
	case tunnelv1.ServicePeerRelease:
		f.releases.Add(1)
		delete(charged, h.VisitorConnectionID)
	}
	f.mu.Unlock()
	_ = tunnelv1.WriteReturnFrame(stream, reply)
	_, _ = io.Copy(io.Discard, stream)
}

type repairPrefixedConn struct {
	net.Conn
	reader io.Reader
}

func (c *repairPrefixedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// each scripted stream uses the real tunnel framing over a separate in-memory
// connection. TLS bootstrap is real; virtual time makes network delay exact.
type repairTestSession struct {
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	streams     []net.Conn
	handler     func(net.Conn, int)
	closeStream func(int) error
	work        sync.WaitGroup
}

func newRepairTestSession(ctx context.Context, handler func(net.Conn, int)) *repairTestSession {
	ctx, cancel := context.WithCancel(ctx)
	return &repairTestSession{ctx: ctx, cancel: cancel, handler: handler}
}

func (s *repairTestSession) OpenStream(ctx context.Context) (muxsession.Stream, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := errors.Join(ctx.Err(), s.ctx.Err()); err != nil {
		return nil, err
	}
	// a carrier FIN ends the request while the lifetime reader still needs
	// the publisher's ReturnEnded. a single net.Pipe cannot half-close.
	request, readRequest := net.Pipe()
	reply, readReply := net.Pipe()
	client := &repairDuplex{Conn: readReply, writer: request}
	server := &repairDuplex{Conn: readRequest, writer: reply}
	index := len(s.streams)
	s.streams = append(s.streams, client)
	stream := &repairTestStream{repairDuplex: client}
	stream.close = sync.OnceValue(func() error {
		err := client.Close()
		if s.closeStream != nil {
			err = errors.Join(err, s.closeStream(index))
		}
		return err
	})
	s.work.Go(func() { defer server.Close(); s.handler(server, index) })
	return stream, nil
}
func (s *repairTestSession) AcceptStream(ctx context.Context) (muxsession.Stream, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}
func (s *repairTestSession) Close() error {
	s.mu.Lock()
	s.cancel()
	for _, stream := range s.streams {
		_ = stream.Close()
	}
	s.mu.Unlock()
	s.work.Wait()
	return nil
}
func (s *repairTestSession) Done() <-chan struct{}     { return s.ctx.Done() }
func (s *repairTestSession) Err() error                { return s.ctx.Err() }
func (s *repairTestSession) RTT() muxsession.RTTSample { return muxsession.RTTSample{} }

type repairDuplex struct {
	net.Conn
	writer net.Conn
}

func (c *repairDuplex) Write(p []byte) (int, error) { return c.writer.Write(p) }
func (c *repairDuplex) CloseWrite() error           { return c.writer.Close() }
func (c *repairDuplex) Close() error                { return errors.Join(c.CloseWrite(), c.Conn.Close()) }
func (c *repairDuplex) SetWriteDeadline(at time.Time) error {
	return c.writer.SetWriteDeadline(at)
}
func (c *repairDuplex) SetDeadline(at time.Time) error {
	// ingress can send FIN just as the publisher clears its bootstrap
	// deadline. net.Pipe has no read deadline left to clear after FIN,
	// but the independent reply pipe must still carry ReturnEnded.
	readErr := c.SetReadDeadline(at)
	if at.IsZero() && readErr == io.ErrClosedPipe {
		readErr = nil
	}
	return errors.Join(readErr, c.SetWriteDeadline(at))
}

type repairTestStream struct {
	*repairDuplex
	close func() error
}

func (s *repairTestStream) Close() error       { return s.close() }
func (s *repairTestStream) Reset(uint32) error { return s.close() }
func (s *repairTestStream) Read(b []byte) (int, error) {
	n, err := s.Conn.Read(b)
	if err == io.ErrClosedPipe {
		err = muxsession.ErrClosed
	}
	return n, err
}
func (s *repairTestStream) SetReadDeadline(until time.Time) error {
	err := s.Conn.SetReadDeadline(until)
	if err == io.ErrClosedPipe {
		return muxsession.ErrClosed
	}
	return err
}

type repairReplyConn struct{ net.Conn }

func (c repairReplyConn) Write(b []byte) (int, error) {
	written := 0
	for len(b) > 0 {
		n := min(len(b), tunnelv1.MaxStreamDataBytes)
		if err := tunnelv1.WriteReturnFrame(c.Conn, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnData, Data: b[:n]}); err != nil {
			return written, err
		}
		written += n
		b = b[n:]
	}
	return written, nil
}
