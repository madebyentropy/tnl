package stream

import (
	"context"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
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
