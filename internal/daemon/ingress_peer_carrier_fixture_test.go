package daemon

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/ingress"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
)

// reuse the transparent tcp proxy: tls still terminates at the real relay.
// only ingress peer carriers cross it; publisher connections keep their sockets.
type ingressPeerCarrierFaults struct {
	mu              sync.Mutex
	source          func(context.Context, string, string) (ingress.ServicePeerState, error)
	run, ingressRun string
	slots           [2]*wasmCarrierProxy
	relays          [2]ingressv1.ServiceRelay
}

func newIngressPeerCarrierFaults(t *testing.T, f *privateSeparatedFixture) *ingressPeerCarrierFaults {
	t.Helper()
	faults := &ingressPeerCarrierFaults{}
	proxies := make(map[string]*wasmCarrierProxy)
	for _, relay := range f.relayProcesses {
		address := relay.settings.internalAddress
		proxies[address] = newWASMCarrierProxy(t, f.owner, address, 0)
	}
	f.configurePeerForwarder = func(config *ingress.ForwarderConfig) {
		faults.source = config.PeerState
		config.PeerState = func(ctx context.Context, run, ingressRun string) (ingress.ServicePeerState, error) {
			state, err := faults.source(ctx, run, ingressRun)
			if err != nil {
				return state, err
			}
			state.Relays = slices.Clone(state.Relays)
			faults.mu.Lock()
			defer faults.mu.Unlock()
			if faults.run == "" {
				faults.run, faults.ingressRun = run, ingressRun
			}
			for index, relay := range state.Relays {
				proxy := proxies[relay.InternalRelayAddress]
				if proxy == nil || relay.ConnectionSlot < 0 || relay.ConnectionSlot >= len(faults.slots) {
					return ingress.ServicePeerState{}, fmt.Errorf("missing ingress carrier proxy for slot %d", relay.ConnectionSlot)
				}
				if faults.slots[relay.ConnectionSlot] == nil {
					faults.slots[relay.ConnectionSlot] = proxy
					faults.relays[relay.ConnectionSlot] = relay
				}
				state.Relays[index].InternalRelayAddress = proxy.listener.Addr().String()
			}
			return state, nil
		}
	}
	return faults
}

func (f *ingressPeerCarrierFaults) blockAll(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	slots := f.slots
	f.mu.Unlock()
	for slot, proxy := range slots {
		if proxy == nil {
			t.Fatal("ingress carrier never crossed its proxy", slot)
		}
		if closed := proxy.setBlocked(true); closed == 0 {
			t.Fatal("ingress carrier fault closed no established connections", slot)
		}
	}
}

func (f *ingressPeerCarrierFaults) restore(slot int) {
	f.mu.Lock()
	proxy := f.slots[slot]
	f.mu.Unlock()
	proxy.setBlocked(false)
}

func (f *ingressPeerCarrierFaults) requireAuthority(t *testing.T, parent context.Context) {
	t.Helper()
	f.mu.Lock()
	run, ingressRun, relays := f.run, f.ingressRun, f.relays
	f.mu.Unlock()
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	state, err := f.source(ctx, run, ingressRun)
	if err != nil {
		t.Fatal("carrier fault invalidated service run authority", err)
	}
	if state.RunID != run || len(state.Relays) != len(relays) {
		t.Fatal("carrier fault replaced the service run or removed publisher connections")
	}
	for _, current := range state.Relays {
		if current.ConnectionSlot < 0 || current.ConnectionSlot >= len(relays) {
			t.Fatal("invalid publisher connection slot", current.ConnectionSlot)
		}
		before := relays[current.ConnectionSlot]
		if current.PublisherConnectionId != before.PublisherConnectionId ||
			current.ConnectionAssignmentRevision != before.ConnectionAssignmentRevision ||
			current.RelayServiceId != before.RelayServiceId || current.RelayId != before.RelayId ||
			current.RelayRunId != before.RelayRunId || current.TlsServerName != before.TlsServerName ||
			current.InternalRelayAddress != before.InternalRelayAddress {
			t.Fatal("carrier fault replaced publisher connection or relay identity", current.ConnectionSlot)
		}
	}
}
