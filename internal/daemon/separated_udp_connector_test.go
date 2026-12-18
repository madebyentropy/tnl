package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/benchworkload"
	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
)

func referenceUDPPolicy() pathselection.Mode {
	if *runtimeReference == "udp-prefer-direct" || *runtimeReference == "ingress-direct" {
		return pathselection.PreferDirect
	}
	return pathselection.Auto
}

func referenceLocalPaths() bool {
	return referencePeerWorkload() && *runtimeLoadScenario == "relay-restart"
}

// observe protected UDP separately from QUIC management traffic. preserve the
// native batch writer and borrowed receive buffers while recording each leg.
type udpRelayTraffic struct {
	sessions, sent, received, probes atomic.Uint64
	payload                          udpPayload
	invalid                          atomic.Uint64
	whole                            atomic.Uint64
}

type observedUDPRelay struct {
	muxsession.Session
	muxsession.DatagramSession
	traffic *udpRelayTraffic
}

func (f *udpRelayTraffic) wrap(dialer muxsession.Connector) muxsession.Connector {
	return muxsession.ConnectorFunc(func(ctx context.Context, endpoint muxsession.Endpoint) (muxsession.Session, error) {
		session, err := dialer.Connect(ctx, endpoint)
		if err != nil {
			return session, err
		}
		packets, ok := session.(muxsession.DatagramSession)
		if !ok || !packets.SupportsDatagrams() {
			return nil, errors.Join(peer.ErrConfiguration, session.Close())
		}
		f.sessions.Add(1)
		return &observedUDPRelay{session, packets, f}, nil
	})
}

func (f *udpRelayTraffic) observe(wire []byte, data, payload *atomic.Uint64) {
	// only exclude well-formed probes. production still authenticates every
	// envelope. count unknown framing against the direct-only assertion.
	const header, tag = tunnelv1.PeerDeliveryHeaderBytes, tunnelv1.PeerDeliveryTagBytes
	if len(wire) > header+tag {
		packet, err := tunnelv1.ParseRelayPeerPacket(wire[header : len(wire)-tag])
		if err == nil {
			switch packet.Kind {
			case tunnelv1.PeerProbe, tunnelv1.PeerProbeReply:
				f.probes.Add(1)
				return
			case tunnelv1.PeerData:
				if len(packet.Payload) > tunnelv1.PeerFragmentBytes {
					f.whole.Add(1)
				}
				data.Add(1)
				payload.Add(uint64(len(packet.Payload)))
				return
			}
		}
	}
	f.invalid.Add(1)
	data.Add(1)
}

func TestReferenceUDPRelayEvidence(t *testing.T) {
	// data can be exactly the same size as a probe. length alone would let
	// short relayed messages pass the direct-only check.
	var traffic udpRelayTraffic
	delivery := tunnelv1.PeerDelivery{Pair: [16]byte{1}, Generation: 1}
	for _, kind := range []tunnelv1.PeerPacketKind{tunnelv1.PeerProbe, tunnelv1.PeerProbeReply, tunnelv1.PeerData} {
		frame, err := tunnelv1.SignPeerPacketFrame(tunnelv1.PeerPacket{
			BindingGeneration: 1, Kind: kind, Sequence: 1, Total: 16, Payload: make([]byte, 16),
		}, [32]byte{1})
		if err != nil {
			t.Fatal(err)
		}
		packet, err := delivery.Seal(tunnelv1.PeerDeliveryDatagram, [32]byte{2}, frame)
		if err != nil {
			t.Fatal(err)
		}
		traffic.observe(packet, &traffic.sent, &traffic.payload.sent)
		traffic.observe(packet, &traffic.received, &traffic.payload.received)
	}
	traffic.observe(nil, &traffic.received, &traffic.payload.received)
	if traffic.probes.Load() != 4 || traffic.sent.Load() != 1 || traffic.received.Load() != 2 ||
		traffic.invalid.Load() != 1 || traffic.payload.sent.Load() != 16 || traffic.payload.received.Load() != 16 {
		t.Fatal("relay traffic must account for both directions and reject unknown framing")
	}
	inner := tunnelv1.NewPeerPacketAuth([32]byte{1}).WithWholeRelay()
	outer := tunnelv1.NewRelayDatagramAuth([32]byte{2})
	for _, kind := range []tunnelv1.PeerPacketKind{tunnelv1.PeerProbe, tunnelv1.PeerProbeReply, tunnelv1.PeerData} {
		frame, err := inner.Sign(tunnelv1.PeerPacket{BindingGeneration: 1, Kind: kind, Sequence: 2,
			Total: tunnelv1.MaxPeerPacketBytes, Payload: make([]byte, tunnelv1.MaxPeerPacketBytes)})
		if err != nil {
			t.Fatal(err)
		}
		packet, err := outer.Seal(delivery, frame)
		if err != nil {
			t.Fatal(err)
		}
		traffic.observe(packet, &traffic.sent, &traffic.payload.sent)
	}
	if traffic.probes.Load() != 6 || traffic.whole.Load() != 1 || traffic.sent.Load() != 2 ||
		traffic.invalid.Load() != 1 || traffic.payload.sent.Load() != 16+tunnelv1.MaxPeerPacketBytes {
		t.Fatal("whole data was counted as a size probe or malformed traffic")
	}
}

func (s *observedUDPRelay) SendDatagram(ctx context.Context, packet []byte) error {
	if err := s.DatagramSession.SendDatagram(ctx, packet); err != nil {
		return err
	}
	s.traffic.observe(packet, &s.traffic.sent, &s.traffic.payload.sent)
	return nil
}

func (s *observedUDPRelay) SendDatagrams(ctx context.Context, packets [][]byte) (int, error) {
	if batch, ok := s.DatagramSession.(muxsession.DatagramBatchSender); ok {
		n, err := batch.SendDatagrams(ctx, packets)
		for _, packet := range packets[:n] {
			s.traffic.observe(packet, &s.traffic.sent, &s.traffic.payload.sent)
		}
		return n, err
	}
	for i, packet := range packets {
		if err := s.SendDatagram(ctx, packet); err != nil {
			return i, err
		}
	}
	return len(packets), nil
}

func (s *observedUDPRelay) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	packet, _, err := s.ReceiveOwnedDatagram(ctx)
	return packet, err
}

func (s *observedUDPRelay) ReceiveOwnedDatagram(ctx context.Context) ([]byte, *muxsession.DatagramBuffer, error) {
	packet, buf, err := muxsession.ReceiveOwnedDatagram(ctx, s.DatagramSession)
	if err == nil {
		s.traffic.observe(packet, &s.traffic.received, &s.traffic.payload.received)
	}
	return packet, buf, err
}

// lose direct UDP in both directions only during the retained-connection probe.
// the Linux socket still exposes batched reads, packet info, ECN and GSO.
type referenceUDPSocket struct {
	*net.UDPConn
	readBatch   func([]ipv4.Message, int) (int, error)
	directBatch func([]ipv4.Message, int) (int, error)
	relayBatch  func([]ipv4.Message, int) (int, error)
	directPeers map[netip.Addr]bool
	measure     bool
	payload     udpPayload
	blocked     atomic.Bool
	droppedIn   atomic.Uint64
	droppedOut  atomic.Uint64
}

func newReferenceUDPSocket(conn *net.UDPConn, peers map[netip.Addr]bool) *referenceUDPSocket {
	single := ipv4.NewPacketConn(conn)
	read := muxsession.UDPBatchReader(conn)
	if read == nil {
		read = single.ReadBatch
	}
	return &referenceUDPSocket{UDPConn: conn, directPeers: peers,
		readBatch: read, directBatch: single.WriteBatch,
		relayBatch: muxsession.UDPBatchWriter(conn)}
}

func (s *referenceUDPSocket) ReadBatch(messages []ipv4.Message, flags int) (int, error) {
	for {
		n, err := s.readBatch(messages, flags)
		blocked := s.blocked.Load()
		if !blocked && !s.measure || err != nil {
			return n, err
		}
		kept := 0
		for i := range n {
			m := &messages[i]
			if addr, ok := m.Addr.(*net.UDPAddr); ok && s.directPeers[addr.AddrPort().Addr().Unmap()] {
				if blocked {
					s.droppedIn.Add(1)
					continue
				}
				observeDirectPayload(m.Buffers[0][:m.N], &s.payload.received)
			}
			if i != kept {
				// leave quic-go's pooled buffers in their original slots.
				out := &messages[kept]
				out.N = copy(out.Buffers[0], m.Buffers[0][:m.N])
				out.NN = copy(out.OOB, m.OOB[:m.NN])
				out.Flags, out.Addr = m.Flags, m.Addr
			}
			kept++
		}
		if kept > 0 {
			return kept, nil
		}
	}
}

func (s *referenceUDPSocket) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	direct := s.directPeers[addr.AddrPort().Addr().Unmap()]
	if direct {
		if s.blocked.Load() {
			s.droppedOut.Add(1)
			return len(b), len(oob), nil
		}
	}
	n, nn, err := s.UDPConn.WriteMsgUDP(b, oob, addr)
	if n == len(b) && s.measure && direct {
		observeDirectPayload(b, &s.payload.sent)
	}
	return n, nn, err
}

// direct batches contain only one nominated destination. apply the same
// interruption and count only the prefix accepted by the physical socket.
func (s *referenceUDPSocket) WriteBatch(messages []ipv4.Message, flags int) (int, error) {
	if len(messages) == 0 {
		return 0, nil
	}
	address := messages[0].Addr.(*net.UDPAddr).AddrPort()
	for _, m := range messages {
		if m.Addr.(*net.UDPAddr).AddrPort() != address {
			return 0, errors.New("direct UDP batch mixed destinations")
		}
	}
	direct := s.directPeers[address.Addr().Unmap()]
	if direct && s.blocked.Load() {
		s.droppedOut.Add(uint64(len(messages)))
		for i := range messages {
			messages[i].N = len(messages[i].Buffers[0])
		}
		return len(messages), nil
	}
	if !direct && s.relayBatch != nil {
		return s.relayBatch(messages, flags)
	}
	n, err := s.directBatch(messages, flags)
	if direct && s.measure {
		for i := range n {
			observeDirectPayload(messages[i].Buffers[0][:messages[i].N], &s.payload.sent)
		}
	}
	return n, err
}

func runReferenceConnector(t *testing.T, ctx context.Context, owner *runtimeTopology) {
	var services []connectLoadService
	if !separatedRead(t, ctx, "connect.services", &services) {
		return
	}
	service := services[0]
	state, client := connectLoadClient(t, ctx, owner)
	profile, err := state.Server(ctx, client.ServerEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	person, err := client.Authority.IdentityContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	control, err := connectorstream.NewControl(client.Control, profile, person.Identity.Id)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := net.ResolveTCPAddr("tcp4", service.Target)
	if err != nil {
		t.Fatal(err)
	}
	physical, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	wire := newReferenceUDPSocket(physical, map[netip.Addr]bool{publisher.AddrPort().Addr().Unmap(): true})
	wire.measure = referenceLocalPaths()
	socket, err := peer.ListenSocketPacket(context.WithoutCancel(ctx), wire)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := socket.Close(); err != nil {
			t.Error(err)
		}
	}()
	var relay udpRelayTraffic
	path := &referencePath
	selection := &rebindingControl{Control: control, t: t}
	roots := separatedRelayTLS(t)
	outer := muxsession.QUICConnector{TLSConfig: roots, Dialer: socket, Config: muxsession.QUICConfig{Config: &quic.Config{EnableDatagrams: true}}}
	started := time.Now()
	config := connectorstream.Config{
		Control: selection, IdentityID: person.Identity.Id, PeerSocket: socket,
		TransportTLS: roots, ServiceTLS: &tls.Config{RootCAs: separatedRoots(t, "route-roots.pem"), MinVersion: tls.VersionTLS13},
		PathSelection: referenceUDPPolicy(), RelayQUIC: relay.wrap(outer), RelayWebSocket: privateDisabledConnector(),
		Connectivity: referencePathOptions(t, path),
	}
	if referenceFirstWSS() {
		config.RelayQUIC = privateDisabledConnector()
		config.RelayWebSocket = muxsession.ConnectorFunc(func(ctx context.Context, ep muxsession.Endpoint) (muxsession.Session, error) {
			session, err := (muxsession.WebSocketConnector{TLSConfig: roots}).Connect(ctx, ep)
			if err == nil {
				relay.sessions.Add(1)
			}
			return session, err
		})
		config.Connectivity.ObservePacket = func(e peer.PacketEvent) {
			referencePackets.observe(e)
			if e.Carrier != peer.RelayWSS || (e.Stage != peer.Submitted && e.Stage != peer.Received) {
				return
			}
			switch {
			case e.Kind != tunnelv1.PeerData:
				relay.probes.Add(1)
			case e.Stage == peer.Submitted:
				relay.payload.sent.Add(uint64(e.Bytes))
			default:
				relay.payload.received.Add(uint64(e.Bytes))
			}
		}
	}
	listener, stop := serveRuntimeConnector(t, service.Service, serviceRuntimeListener(t, owner), config)
	defer stop()
	var startup benchworkload.Histogram
	startup.Observe(time.Since(started))
	waitDirect := func() {
		privateWait(t, 25*time.Second, func(context.Context) (bool, error) { return path.state() == peer.ConnectivityDirect, nil })
	}
	if referenceLocalPaths() {
		waitReferencePath(t, path)
		separatedWait(t, "udp.publisher-ready", 25*time.Second, nil)
	} else {
		waitDirect()
		separatedWait(t, "udp.publisher-direct", 25*time.Second, nil)
	}
	sent, received, probes := relay.sent.Load(), relay.received.Load(), relay.probes.Load()
	separatedWrite(t, "udp.listener", listener.Addr().String())
	separatedWrite(t, "udp.startup", startup)
	if referenceLocalPaths() {
		measureLocalDelivery(t, ctx, path, &relay, wire, selection)
		stop()
		separatedWrite(t, "connector.connect-stopped", !t.Failed())
		<-ctx.Done()
		return
	}
	if !separatedRead(t, ctx, "udp.prepare-loss", nil) {
		return
	}
	waitDirect()
	separatedWait(t, "udp.publisher-armed", 25*time.Second, nil)
	separatedWrite(t, "udp.armed", true)
	if !separatedRead(t, ctx, "udp.lose-direct", nil) {
		return
	}
	// only the dedicated recovery phase permits relayed application bytes.
	// retain its evidence and join the owners even if the direct window failed.
	tx, rx := relay.sent.Load()-sent, relay.received.Load()-received
	direct := path.state() == peer.ConnectivityDirect
	probeCount := relay.probes.Load() - probes
	separatedResult(t, "udp-path", map[string]any{
		"policy": referenceUDPPolicy(), "relay_sends": tx, "relay_receives": rx,
		"relay_probes": probeCount, "sessions": relay.sessions.Load(), "direct": direct,
	})
	if !direct || tx != 0 || rx != 0 || relay.sessions.Load() != 2 || probeCount == 0 {
		t.Errorf("expected direct delivery with two live relay legs; sent=%d received=%d sessions=%d", tx, rx, relay.sessions.Load())
	}
	checks := path.count(peer.ConnectivityChecking)
	sent, received = relay.sent.Load(), relay.received.Load()
	wire.blocked.Store(true)
	separatedWrite(t, "udp.lost", time.Now())
	if !separatedRead(t, ctx, "udp.restore", nil) {
		return
	}
	privateWait(t, 25*time.Second, func(context.Context) (bool, error) {
		return path.relaying() && path.count(peer.ConnectivityChecking) > checks, nil
	})
	path.mu.Lock()
	attempts := path.succeeded
	path.mu.Unlock()
	fallbackSent, fallbackReceived := relay.sent.Load()-sent, relay.received.Load()-received
	if fallbackSent == 0 || fallbackReceived == 0 || wire.droppedIn.Load() == 0 || wire.droppedOut.Load() == 0 {
		t.Error("expected direct loss and relayed exchanges in both directions")
	}
	wire.blocked.Store(false)
	restored := time.Now()
	privateWait(t, 25*time.Second, func(context.Context) (bool, error) {
		path.mu.Lock()
		defer path.mu.Unlock()
		return path.succeeded > attempts, nil
	})
	waitDirect()
	separatedWait(t, "udp.publisher-restored", 25*time.Second, nil)
	sent, received = relay.sent.Load(), relay.received.Load()
	separatedWrite(t, "udp.restored", restored)
	if !separatedRead(t, ctx, "udp.stop", nil) {
		return
	}
	recoverySent, recoveryReceived := relay.sent.Load()-sent, relay.received.Load()-received
	if recoverySent != 0 || recoveryReceived != 0 || selection.selections.Load() != 1 || relay.sessions.Load() != 2 {
		t.Error("recovery used relay data or replaced the connector owner or relay legs")
	}
	separatedResult(t, "udp-continuity", map[string]any{
		"dropped_in": wire.droppedIn.Load(), "dropped_out": wire.droppedOut.Load(),
		"fallback_sends": fallbackSent, "fallback_receives": fallbackReceived,
		"recovery_sends": recoverySent, "recovery_receives": recoveryReceived,
		"selections": selection.selections.Load(), "sessions": relay.sessions.Load(),
	})
	stop()
	separatedWrite(t, "connector.connect-stopped", !t.Failed())
	<-ctx.Done()
}
