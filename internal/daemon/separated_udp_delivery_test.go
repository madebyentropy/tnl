package daemon

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func referenceIngress() bool { return *runtimeLoadWorkload == "ingress-peer" }
func referencePeerWorkload() bool {
	return referenceIngress() || *runtimeLoadWorkload == "connector-udp"
}
func referenceFirstWSS() bool     { return strings.Contains(*runtimeReference, "-wss-") }
func referencePublisherWSS() bool { return strings.HasSuffix(*runtimeReference, "-wss") }
func referenceAdaptive() bool     { return strings.HasSuffix(*runtimeReference, "-adaptive") }

// each separated component runs in its own process. the coordinator samples
// both endpoints inside the same prepared/done barriers as resource counters.
var referencePackets referencePacketCounts
var referencePath connectorDirectObservation

type referencePacketCounts [3][3][5]struct {
	data, probes atomic.Uint64
}

type referenceCarrierCounts struct {
	Attempted, Submitted, Received, SendDropped, ReceiveDropped uint64
	ProbeSent, ProbeReceived                                    uint64
}

func referencePacketObserver() peer.PacketObserver {
	if *runtimeReference == "" {
		return nil
	}
	return referencePackets.observe
}

func (p *referencePacketCounts) observe(event peer.PacketEvent) {
	counter := &p[event.Carrier][event.Path][event.Stage]
	if event.Kind == tunnelv1.PeerData {
		counter.data.Add(uint64(event.Bytes))
	} else {
		counter.probes.Add(1)
	}
}

func (p *referencePacketCounts) snapshot() map[string]referenceCarrierCounts {
	// read each counter once. a packet completing during the snapshot must
	// count towards both its carrier and its slot, or neither.
	read := func(carrier peer.PacketCarrier, path int) referenceCarrierCounts {
		c := &p[carrier][path]
		// sample attempts last so a concurrent completion never gets
		// ahead of its corresponding attempt in the same snapshot.
		return referenceCarrierCounts{
			Submitted:      c[peer.Submitted].data.Load(),
			Received:       c[peer.Received].data.Load(),
			SendDropped:    c[peer.SendDropped].data.Load(),
			Attempted:      c[peer.Attempted].data.Load(),
			ReceiveDropped: c[peer.ReceiveDropped].data.Load(),
			ProbeSent:      c[peer.Submitted].probes.Load(),
			ProbeReceived:  c[peer.Received].probes.Load(),
		}
	}
	ua, ub := read(peer.RelayUDP, peer.RelayA), read(peer.RelayUDP, peer.RelayB)
	wa, wb := read(peer.RelayWSS, peer.RelayA), read(peer.RelayWSS, peer.RelayB)
	return map[string]referenceCarrierCounts{
		"direct": read(peer.DirectUDP, peer.Direct),
		"udp":    ua.add(ub),
		"wss":    wa.add(wb),
		"slot0":  ua.add(wa),
		"slot1":  ub.add(wb),
	}
}

func (c referenceCarrierCounts) add(d referenceCarrierCounts) referenceCarrierCounts {
	c.Attempted += d.Attempted
	c.Submitted += d.Submitted
	c.Received += d.Received
	c.SendDropped += d.SendDropped
	c.ReceiveDropped += d.ReceiveDropped
	c.ProbeSent += d.ProbeSent
	c.ProbeReceived += d.ProbeReceived
	return c
}

func referencePathOptions(t *testing.T, path *connectorDirectObservation) peer.ConnectivityOptions {
	return peer.ConnectivityOptions{
		DisableDirect:  referenceLocalPaths() && !referenceAdaptive(),
		ObservePacket:  referencePackets.observe,
		ObserveAttempt: path.observeAttempt,
		Observe: func(state peer.ConnectivityState) {
			path.observe(state)
			t.Logf("connector_delivery at=%s state=%s", time.Now().UTC().Format(time.RFC3339Nano), state)
		},
	}
}

func waitReferencePath(t *testing.T, path *connectorDirectObservation) {
	if referenceAdaptive() {
		// require a working alternative, without dictating which path wins.
		privateWait(t, 25*time.Second, func(context.Context) (bool, error) { return path.directAvailable(), nil })
	}
}

func recordReferencePath(t *testing.T, role string, path *connectorDirectObservation) {
	path.mu.Lock()
	history := append([]peer.ConnectivityState{}, path.history...)
	attempts := path.succeeded
	path.mu.Unlock()
	separatedResult(t, "udp-"+role, map[string]any{"states": history, "direct_attempts_succeeded": attempts})
	if !referenceAdaptive() && (len(history) != 0 || attempts != 0) {
		t.Errorf("%s attempted direct delivery in relay-only workload", role)
	}
}

// count inner QUIC bytes, excluding health probes, ICE and relay envelopes.
// retransmissions and QUIC overhead make these lower-bound checks on coverage,
// never a substitute for the visitor's verified application goodput.
type udpPayload struct {
	sent, received atomic.Uint64
}

func observeDirectPayload(wire []byte, bytes *atomic.Uint64) {
	const header, tag = tunnelv1.ConnectorPeerDirectHeaderBytes, tunnelv1.ConnectorPeerDirectTagBytes
	if len(wire) <= header+tag || wire[0] != tunnelv1.Version {
		return
	}
	packet, err := tunnelv1.ParseDirectPeerPacket(wire[header : len(wire)-tag])
	if err == nil && packet.Path == peer.Direct && packet.Kind == tunnelv1.PeerData {
		bytes.Add(uint64(len(packet.Payload)))
	}
}

func measureLocalDelivery(t *testing.T, ctx context.Context, path *connectorDirectObservation, relay *udpRelayTraffic, wire *referenceUDPSocket, selection *rebindingControl) {
	for _, phase := range referenceUDPPhases(*referenceReverse) {
		if phase.plain {
			continue
		}
		if !separatedRead(t, ctx, phase.name+".prepared", nil) {
			return
		}
		tx, rx := relay.payload.sent.Load(), relay.payload.received.Load()
		directTx, directRx := wire.payload.sent.Load(), wire.payload.received.Load()
		separatedWrite(t, phase.name+".observing", true)
		if !separatedRead(t, ctx, phase.name+".done", nil) {
			return
		}
		tx, rx = relay.payload.sent.Load()-tx, relay.payload.received.Load()-rx
		directTx, directRx = wire.payload.sent.Load()-directTx, wire.payload.received.Load()-directRx
		separatedResult(t, phase.name+"-delivery", map[string]uint64{
			"relay_sent": tx, "relay_received": rx, "direct_sent": directTx, "direct_received": directRx,
		})
		if !referenceAdaptive() && (tx == 0 || rx == 0 || directTx != 0 || directRx != 0) {
			t.Errorf("%s: expected relay-only data in both directions", phase.name)
		}
		separatedWrite(t, phase.name+".observed", true)
	}
	if !separatedRead(t, ctx, "udp.stop", nil) {
		return
	}
	recordReferencePath(t, "connector", path)
	separatedWait(t, "udp.publisher-observed", 10*time.Second, nil)
	separatedResult(t, "udp-path", map[string]any{
		"profile": *runtimeReference, "policy": referenceUDPPolicy(), "relay_probes": relay.probes.Load(),
		"invalid": relay.invalid.Load(), "sessions": relay.sessions.Load(), "selections": selection.selections.Load(),
	})
	if relay.invalid.Load() != 0 || relay.probes.Load() == 0 || relay.sessions.Load() != 2 || selection.selections.Load() != 1 {
		t.Error("invalid connector traffic or replaced owner or relay legs")
	}
}
