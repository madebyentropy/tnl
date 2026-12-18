package stream

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/testutil/transporttest"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestConnectorObservationProducerPinsInstalledLegAndKeepsOldPeer(t *testing.T) {
	for _, transport := range []string{"quic", "wss"} {
		t.Run(transport, func(t *testing.T) {
			f := newConnectorFixture(t, transport)
			setup, stop := context.WithTimeout(t.Context(), 5*time.Second)
			p, err := prepareConnectorConnection(t.Context(), setup, f.config, f.device)
			stop()
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close(context.WithoutCancel(t.Context()))
			if got := p.connection.ConnectionState().TLS.NegotiatedProtocol; got != muxsession.ALPN {
				t.Fatal("old publisher did not retain revision-2 protocol", got)
			}
			o := p.pathObservation()
			o.Number = 1
			if o.Validate() != nil || o.AccessPath != "connector" || o.Delivery != "relay" || len(o.Relays) != 2 {
				t.Fatal("lost current connector selection", o)
			}
			p.mu.Lock()
			pair := p.pair
			slot := int(*o.ConnectionSlot)
			old := p.paths[slot].leg.observation
			p.paths[slot].leg.observation = peer.DeliveryObservation{}
			p.mu.Unlock()
			stale := p.pathObservation()
			p.mu.Lock()
			p.paths[slot].leg.observation = old
			p.mu.Unlock()
			if stale.Delivery != "" || stale.ConnectionSlot != nil || len(stale.Relays) != 1 {
				t.Fatal("replacement token was attributed to the old session", stale)
			}
			for _, r := range o.Relays {
				want := pair.Relays[r.Connection.ConnectionSlot]
				if r.Connection.PublisherConnectionID != want.PublisherConnectionId || r.RelayRunID != want.RelayLease.RelayRunId ||
					r.Connection.ConnectionAssignmentRevision != uint64(want.AssignmentRevision) || r.Hop.Transport != transport || r.Region != "" {
					t.Fatal("producer inferred a relay identity, transport, or region", r, want)
				}
			}
		})
	}
}

func TestConnectorObservationOverlapsLegRenewal(t *testing.T) {
	for _, transport := range []string{"quic", "wss"} {
		transporttest.RunSimulated(t, transport, func(t *testing.T) {
			observations := make(chan tunnelv1.NetworkPathObservation, 32)
			f := newSimulatedConnectorFixture(t, transport, func(f *connectorFixture, _ *Config) {
				f.observe = func(ctx context.Context, o tunnelv1.NetworkPathObservation) {
					select {
					case observations <- o:
					case <-ctx.Done():
					}
				}
			})
			budget, stop := context.WithTimeout(t.Context(), 12*time.Second)
			defer stop()
			p, err := prepareConnectorConnection(budget, budget, f.config, f.device)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close(context.WithoutCancel(t.Context()))
			if got := p.connection.ConnectionState().TLS.NegotiatedProtocol; got != tunnelv1.ConnectorObservationALPN {
				t.Fatal("observation stream was not negotiated", got)
			}
			p.mu.Lock()
			pair, leg := p.pair, p.paths[0].leg
			p.mu.Unlock()
			nextObservation := func() tunnelv1.NetworkPathObservation {
				t.Helper()
				for {
					select {
					case o := <-observations:
						if o.PeerID != pair.PairId {
							continue
						}
						if o.Validate() != nil || len(o.Relays) != 2 || o.BindingGeneration != pair.DeliveryGeneration {
							t.Fatal("renewal lost the installed relay observations", o)
						}
						return o
					case <-budget.Done():
						t.Fatal("background observation stopped", context.Cause(p.ctx))
					}
				}
			}
			before := nextObservation()
			for _, extend := range []bool{true, false} {
				gate := &fixtureTLSGate{entered: make(chan struct{}), release: make(chan struct{})}
				release := sync.OnceFunc(func() { close(gate.release) })
				defer release()
				f.mu.Lock()
				remote := f.peers[pair.PairId]
				remote.renewalGate[0] = gate
				f.mu.Unlock()
				p.mu.Lock()
				p.notifyLocked()
				p.mu.Unlock()
				select {
				case <-gate.entered:
				case <-budget.Done():
					t.Fatal("renewal never reached its reply barrier", context.Cause(p.ctx))
				}
				// an earlier periodic reply can still be in flight when the gate
				// is installed. take the baseline once this renewal is held.
				p.mu.Lock()
				oldReceipt, oldUntil := leg.receipt, leg.until
				p.mu.Unlock()
				during := nextObservation()
				if during.Number <= before.Number {
					t.Fatal("background producer did not advance during renewal")
				}
				p.mu.Lock()
				unchanged := leg.receipt == oldReceipt && leg.until.Equal(oldUntil)
				p.mu.Unlock()
				if !unchanged {
					t.Fatal("in-flight renewal changed its receipt or deadline")
				}
				if !extend {
					// a fresh observation with the same remote expiry must not
					// slide the local deadline forward after reply transit.
					receipt := oldReceipt
					receipt.ObservedAt = time.Now()
					f.mu.Lock()
					remote.renewalReceipt[0] = &receipt
					f.mu.Unlock()
				}
				release()
				ticker := time.NewTicker(time.Millisecond)
				defer ticker.Stop()
				for {
					p.mu.Lock()
					receipt, until := leg.receipt, leg.until
					p.mu.Unlock()
					if receipt.ObservedAt != oldReceipt.ObservedAt {
						if extend && !until.After(oldUntil) || !extend && until.After(oldUntil) {
							t.Fatal("renewal changed the receipt deadline rule", extend, oldUntil, until)
						}
						break
					}
					select {
					case <-ticker.C:
					case <-budget.Done():
						t.Fatal("renewal was not installed", context.Cause(p.ctx))
					}
				}
				before = nextObservation()
				p.mu.Lock()
				retained := p.paths[0].leg == leg && p.pair.PairId == pair.PairId && p.ownerCurrentLocked()
				p.mu.Unlock()
				if !retained {
					t.Fatal("observation or renewal replaced the live leg owner", context.Cause(p.ctx))
				}
			}
		})
	}
}
