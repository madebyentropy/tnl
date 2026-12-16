package daemon

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	publisherservice "github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/transport/httpstream"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	"github.com/miekg/dns"
	"github.com/pion/stun/v4"
	quic "github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
)

func newConnectorDirectFixture(t *testing.T) *privateSeparatedFixture {
	t.Helper()
	// install this fixture's DNS target before opening the database, and retain
	// it until the runtime joins. the process resolver itself never changes.
	dnsOwner := newRuntimeTopology(t)
	var mu sync.RWMutex
	hosts := make(map[string]bool)
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	startOwnedDNSServer(t, &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(r)
		response.Authoritative = true
		mu.RLock()
		defer mu.RUnlock()
		for _, question := range r.Question {
			if hosts[question.Name] && question.Qtype == dns.TypeA {
				response.Answer = append(response.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET},
					A:   net.IPv4(127, 0, 0, 1),
				})
			}
		}
		_ = w.WriteMsg(response)
	})}, dnsOwner)
	target := &fixtureDNSAddress{address: packet.LocalAddr().String()}
	if !directFixtureDNS.CompareAndSwap(nil, target) {
		t.Fatal("direct fixture DNS overlaps another fixture")
	}
	dnsOwner.cleanupResource(t, func() {
		if !directFixtureDNS.CompareAndSwap(target, nil) {
			t.Error("direct fixture lost its DNS target before runtime cleanup")
		}
	})
	plan := func(owner *runtimeTopology, config daemonconfig.Config, ca *testCertificateAuthority) []relayProcessSettings {
		var planned []relayProcessSettings
		mu.Lock()
		defer mu.Unlock()
		for _, id := range []string{"private-relay-0", "private-relay-1", "private-relay-spare"} {
			settings := planFixtureRelay(t, owner, config, ca, id)
			planned = append(planned, settings)
			for _, address := range []string{settings.relayAddress, settings.connectorAddress} {
				host, _, err := net.SplitHostPort(address)
				if err != nil {
					t.Fatal(err)
				}
				hosts[dns.Fqdn(host)] = true
			}
		}
		return planned
	}
	return newServiceRuntimeFixturePlan(t, false, nil, false, nil, plan)
}

type connectorDirectObservation struct {
	mu        sync.Mutex
	current   peer.ConnectivityState
	history   []peer.ConnectivityState
	succeeded int
}

func (o *connectorDirectObservation) observe(state peer.ConnectivityState) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.current = state
	o.history = append(o.history, state)
}

func (o *connectorDirectObservation) state() peer.ConnectivityState {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.current
}

func (o *connectorDirectObservation) count(state peer.ConnectivityState) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	var count int
	for _, observed := range o.history {
		if observed == state {
			count++
		}
	}
	return count
}

func (o *connectorDirectObservation) observeAttempt(attempt peer.ConnectivityAttempt) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if attempt.Outcome == "succeeded" {
		o.succeeded++
	}
}

func (o *connectorDirectObservation) directAvailable() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.succeeded > 0
}

func (o *connectorDirectObservation) relaying() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	// checks for the next attempt may already be running after fallback. they
	// do not replace the relay delivery proven by the last terminal state.
	for index := len(o.history) - 1; index >= 0; index-- {
		switch o.history[index] {
		case peer.ConnectivityDirect:
			return false
		case peer.ConnectivityRelay:
			return true
		}
	}
	return false
}

func connectorDirectObservations(t *testing.T) (observations [2]*connectorDirectObservation) {
	t.Helper()
	for side := range observations {
		observations[side] = new(connectorDirectObservation)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for side, observation := range observations {
			observation.mu.Lock()
			t.Logf("connectivity side=%d history=%v", side, observation.history)
			observation.mu.Unlock()
		}
	})
	return observations
}

func waitConnectorDirectState(t *testing.T, observations [2]*connectorDirectObservation, state peer.ConnectivityState) {
	t.Helper()
	privateWait(t, 25*time.Second, func(context.Context) (bool, error) {
		if state == peer.ConnectivityRelay {
			return observations[0].relaying() && observations[1].relaying(), nil
		}
		return observations[0].state() == state && observations[1].state() == state, nil
	})
}

// physical UDP remains real. faults neither supply source metadata nor replace
// production relay connectors, signaling, ICE agents or packet authentication.
type connectorDirectPacketConn struct {
	smallRelayPath bool
	net.PacketConn
	relays         map[netip.AddrPort]bool
	blockDirect    atomic.Bool
	blockChecks    atomic.Bool
	blockRelays    atomic.Bool
	rejectThrough  atomic.Uint64
	latestAttempt  atomic.Uint64
	directDropped  atomic.Uint64
	directDataSent atomic.Uint64
	directDataRead atomic.Uint64
	directBatched  atomic.Uint64
	relaySent      atomic.Uint64
	relayRead      atomic.Uint64
	protectedSent  atomic.Uint64
	protectedRead  atomic.Uint64
	protectedBatch atomic.Uint64
	oversizeDrops  atomic.Uint64
	stunSent       atomic.Uint64
	checksDropped  atomic.Uint64
}

func (p *connectorDirectPacketConn) inspect(packet []byte, address net.Addr) (drop, data, relay bool) {
	relay = p.relays[connectorUDPAddress(address)]
	if relay {
		if _, protected := tunnelv1.RelayUDPHandle(packet); protected && p.smallRelayPath && len(packet) > 1200 {
			p.oversizeDrops.Add(1)
			return true, false, true
		}
		return p.blockRelays.Load() && !stun.IsMessage(packet), false, true
	}
	drop = p.blockDirect.Load()
	if p.blockChecks.Load() && stun.IsMessage(packet) {
		drop = true
		p.checksDropped.Add(1)
	}
	// only inspect public framing for counters. production still authenticates
	// both envelopes; the fixture never reads or stores a packet key.
	const header, tag = tunnelv1.ConnectorPeerDirectHeaderBytes, tunnelv1.ConnectorPeerDirectTagBytes
	if len(packet) > header+tag+tunnelv1.PeerPacketOverhead && packet[0] == tunnelv1.Version {
		frame, err := tunnelv1.ParseDirectPeerPacket(packet[header : len(packet)-tag])
		if err == nil && frame.Path == peer.Direct {
			attempt := binary.BigEndian.Uint64(packet[9:17])
			for previous := p.latestAttempt.Load(); attempt > previous; previous = p.latestAttempt.Load() {
				if p.latestAttempt.CompareAndSwap(previous, attempt) {
					break
				}
			}
			drop = drop || attempt <= p.rejectThrough.Load()
			data = frame.Kind == tunnelv1.PeerData
		}
	}
	if drop {
		p.directDropped.Add(1)
	}
	return drop, data, false
}

func connectorUDPAddress(address net.Addr) netip.AddrPort {
	addr := address.(*net.UDPAddr).AddrPort()
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

func (p *connectorDirectPacketConn) WriteTo(packet []byte, address net.Addr) (int, error) {
	drop, data, relay := p.inspect(packet, address)
	if drop {
		return len(packet), nil
	}
	n, err := p.PacketConn.WriteTo(packet, address)
	if n == len(packet) {
		p.submitted(packet, data, relay)
	}
	return n, err
}

func (p *connectorDirectPacketConn) submitted(packet []byte, data, relay bool) {
	if data {
		p.directDataSent.Add(1)
	}
	if stun.IsMessage(packet) {
		p.stunSent.Add(1)
	} else if relay {
		p.relaySent.Add(1)
		if _, ok := tunnelv1.RelayUDPHandle(packet); ok {
			p.protectedSent.Add(uint64(len(packet)))
		}
	}
}

func (p *connectorDirectPacketConn) ReadFrom(packet []byte) (int, net.Addr, error) {
	for {
		n, address, err := p.PacketConn.ReadFrom(packet)
		if err != nil || p.received(packet[:n], address) {
			return n, address, err
		}
	}
}

func (p *connectorDirectPacketConn) received(packet []byte, address net.Addr) bool {
	drop, data, relay := p.inspect(packet, address)
	if drop {
		return false
	}
	if data {
		p.directDataRead.Add(1)
	}
	if relay && !stun.IsMessage(packet) {
		p.relayRead.Add(1)
		if _, ok := tunnelv1.RelayUDPHandle(packet); ok {
			p.protectedRead.Add(uint64(len(packet)))
		}
	}
	return true
}

// the native throughput fixture observes the same bursts as the physical
// socket. preserve fault policy and only count the submitted prefix.
type connectorRelayBatch struct {
	*net.UDPConn
	policy      *connectorDirectPacketConn
	read, write func([]ipv4.Message, int) (int, error)
}

func (p *connectorRelayBatch) ReadFrom(b []byte) (int, net.Addr, error) {
	return p.policy.ReadFrom(b)
}

func (p *connectorRelayBatch) WriteTo(b []byte, addr net.Addr) (int, error) {
	return p.policy.WriteTo(b, addr)
}

func (p *connectorRelayBatch) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	drop, data, relay := p.policy.inspect(b, addr)
	if drop {
		return len(b), len(oob), nil
	}
	n, nn, err := p.UDPConn.WriteMsgUDP(b, oob, addr)
	if n == len(b) {
		p.policy.submitted(b, data, relay)
	}
	return n, nn, err
}

func (p *connectorRelayBatch) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	for {
		n, nn, flags, addr, err := p.UDPConn.ReadMsgUDP(b, oob)
		if err != nil || p.policy.received(b[:n], addr) {
			return n, nn, flags, addr, err
		}
	}
}

func (p *connectorRelayBatch) ReadBatch(messages []ipv4.Message, flags int) (int, error) {
	if p.read == nil {
		return 0, errors.ErrUnsupported
	}
	for {
		n, err := p.read(messages, flags)
		kept := 0
		for i := range n {
			m := &messages[i]
			if !p.policy.received(m.Buffers[0][:m.N], m.Addr) {
				continue
			}
			if kept != i {
				out := &messages[kept]
				out.N = copy(out.Buffers[0], m.Buffers[0][:m.N])
				out.NN = copy(out.OOB, m.OOB[:m.NN])
				out.Flags, out.Addr = m.Flags, m.Addr
			}
			kept++
		}
		if kept > 0 || err != nil {
			return kept, err
		}
	}
}

func (p *connectorRelayBatch) WriteBatch(messages []ipv4.Message, flags int) (int, error) {
	if p.write == nil {
		return 0, errors.ErrUnsupported
	}
	if len(messages) != 0 && !p.policy.relays[connectorUDPAddress(messages[0].Addr)] {
		// let the single-write policy apply any per-packet fault.
		if p.policy.blockDirect.Load() || p.policy.blockChecks.Load() || p.policy.rejectThrough.Load() != 0 {
			return 0, errors.ErrUnsupported
		}
		var direct [muxsession.DatagramBurst]bool
		for i, m := range messages {
			drop, data, relay := p.policy.inspect(m.Buffers[0], m.Addr)
			if relay || drop {
				return 0, errors.New("unexpected direct batch destination or interruption")
			}
			direct[i] = data
		}
		n, err := p.write(messages, flags)
		var batched uint64
		for i := range n {
			m := messages[i]
			if m.N == len(m.Buffers[0]) {
				p.policy.submitted(m.Buffers[0], direct[i], false)
				if n > 1 && direct[i] {
					batched++
				}
			}
		}
		p.policy.directBatched.Add(batched)
		return n, err
	}
	for i, m := range messages {
		// hand the oversized probe back to the single-packet fault policy.
		// the preceding fragments can still use the physical batch writer.
		oversize := p.policy.smallRelayPath && len(m.Buffers[0]) > 1200
		if !p.policy.relays[connectorUDPAddress(m.Addr)] || p.policy.blockRelays.Load() || oversize || stun.IsMessage(m.Buffers[0]) {
			if i == 0 {
				return 0, errors.ErrUnsupported
			}
			messages = messages[:i]
			break
		}
	}
	n, err := p.write(messages, flags)
	if n > 0 {
		p.policy.relaySent.Add(uint64(n))
		var wire uint64
		for _, m := range messages[:n] {
			if _, ok := tunnelv1.RelayUDPHandle(m.Buffers[0]); ok && m.N == len(m.Buffers[0]) {
				wire += uint64(m.N)
			}
		}
		p.policy.protectedSent.Add(wire)
		if n > 1 {
			p.policy.protectedBatch.Add(wire)
		}
	}
	return n, err
}

func connectorDirectSockets(t *testing.T, f *privateSeparatedFixture, source *atomic.Uint32) (sockets [2]*peer.Socket, packets [2]*connectorDirectPacketConn) {
	return connectorSockets(t, f, source, false, false)
}

func connectorSockets(t *testing.T, f *privateSeparatedFixture, source *atomic.Uint32, batch, smallRelayPath bool) (sockets [2]*peer.Socket, packets [2]*connectorDirectPacketConn) {
	t.Helper()
	for side := range sockets {
		sockets[side], packets[side] = connectorSocket(t, f, source, batch, smallRelayPath)
		source = nil // only the connector can rebind
	}
	t.Cleanup(func() {
		for side, packet := range packets {
			t.Logf("UDP side=%d relay sent/read=%d/%d direct data sent/read=%d/%d dropped=%d attempt=%d STUN=%d relay_queue_drops=%d", side,
				packet.relaySent.Load(), packet.relayRead.Load(), packet.directDataSent.Load(), packet.directDataRead.Load(), packet.directDropped.Load(), packet.latestAttempt.Load(), packet.stunSent.Load(), sockets[side].Stats().RelayQueueDrops)
		}
	})
	return sockets, packets
}

func connectorSocket(t *testing.T, f *privateSeparatedFixture, source *atomic.Uint32, batch, smallRelayPath bool) (*peer.Socket, *connectorDirectPacketConn) {
	t.Helper()
	var physical net.PacketConn
	var err error
	if source != nil {
		physical, err = newRebindingPacketConn(source)
	} else {
		physical, err = net.ListenPacket("udp4", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	packet := &connectorDirectPacketConn{PacketConn: physical, relays: make(map[netip.AddrPort]bool), smallRelayPath: smallRelayPath}
	for advertised, address := range f.quicAddresses {
		resolved, err := net.ResolveUDPAddr("udp4", advertised)
		if err != nil || resolved.String() != address {
			t.Fatal("direct qualification requires real advertised relay UDP addresses")
		}
		packet.relays[connectorUDPAddress(resolved)] = true
	}
	// testing cancels t.Context before cleanup starts. this fixture owns the
	// sockets until both native owners have drained and joined their work.
	var observed net.PacketConn = packet
	if batch {
		udp := physical.(*net.UDPConn)
		observed = &connectorRelayBatch{udp, packet, muxsession.UDPBatchReader(udp), muxsession.UDPBatchWriter(udp)}
	}
	socket, err := peer.ListenSocketPacket(context.WithoutCancel(t.Context()), observed)
	if err != nil {
		_ = physical.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	return socket, packet
}

func startConnectorDirectPublisher(t *testing.T, f *privateSeparatedFixture, service controlv1.Service, target string, socket *peer.Socket, connectivity peer.ConnectivityOptions, mode pathselection.Mode) {
	t.Helper()
	enrollment, err := f.identity.routes.CreatePublisherEnrollment(t.Context(), controlv1.CreatePublisherEnrollmentRequest{TeamId: service.TeamId, ServiceId: &service.Id, Kind: controlv1.CreatePublisherEnrollmentRequestKindInstalled, Name: "connector-direct"})
	if err != nil {
		t.Fatal(err)
	}
	native, identity, err := publisheridentity.EnrollNative(t.Context(), f.identity.state, publisheridentity.NativeControl{Services: f.identity.routes}, f.identity.authority, enrollment.EnrollmentKey)
	if err != nil {
		t.Fatal(err)
	}
	publisherControl := f.publisherControlClient(t)
	ctx, cancel := context.WithCancel(t.Context())
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		config := publisherservice.RunConfig{Control: publisherControl, State: f.identity.state, Access: native.Access, PublisherIdentityID: identity.ClientId, PublisherGrantID: identity.GrantId, PublisherKeyID: identity.KeyId, ServiceID: service.Id, Target: target,
			Metadata:     controlv1.ServiceMetadata{Protocol: service.Protocol, TargetTls: service.TargetTls, TrustRevision: service.TrustRevision, PublisherPool: service.PublisherPool},
			TransportTLS: f.roots, HeartbeatInterval: 100 * time.Millisecond, PeerSocket: socket, Connectivity: connectivity,
			PathSelection:    mode,
			WebSocketOnly:    f.publisherTCPOnly,
			Resources:        publisherservice.ResourceLimits{IngressPeers: f.publisherIngressPeers},
			ObserveReadiness: f.publisherReadiness,
			Ready:            func() error { close(ready); return nil }}
		if service.Protocol == controlv1.ServiceProtocolHTTP {
			config.HTTPResponseHooks = func(publisherservice.HTTPRun) httpstream.ResponseHooks {
				return httpstream.ResponseHooks{ObserveStatus: func(r *http.Request, status int) {
					if status == 0 {
						t.Logf("disposable loopback HTTP target failed: %v", observability.PublisherHTTPFailure(r.Context()))
					}
				}}
			}
		}
		if f.publisherConnections != nil {
			config.Connect = func(ctx context.Context, bound *publisherservice.Bound, slot uint8, options publisherservice.ConnectOptions) (publisherservice.SlotSession, error) {
				claimed, err := bound.ConnectSlot(ctx, slot, options)
				if err == nil {
					select {
					case f.publisherConnections <- claimed:
					case <-ctx.Done():
						return nil, errors.Join(context.Cause(ctx), claimed.Close())
					}
				}
				return claimed, err
			}
		}
		if socket != nil && !config.WebSocketOnly {
			// the physical UDP fence must cover every relay carrier in direct-only
			// exchanges. default composition separately exercises both transports.
			config.RelayWebSocket = privateDisabledConnector()
		}
		done <- publisherservice.Publish(ctx, config)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if f.publisherExitCheck != nil {
				f.publisherExitCheck(err)
			} else if err != nil {
				t.Errorf("direct publisher shutdown: %v", err)
			}
		case <-time.After(12 * time.Second):
			t.Error("direct publisher did not join")
		}
	})
	select {
	case <-ready:
	case err := <-done:
		done <- err
		t.Fatal("direct publisher startup", err)
	case <-time.After(20 * time.Second):
		t.Fatal("direct publisher never became ready")
	}
}

type connectorDirectRuntime struct {
	service  controlv1.Service
	listener net.Listener
	control  *rebindingControl
	relay    *udpRelayTraffic
	stop     func()
}

func startConnectorDirectRuntime(t *testing.T, f *privateSeparatedFixture, target string, sockets [2]*peer.Socket, options [2]peer.ConnectivityOptions, mode pathselection.Mode) connectorDirectRuntime {
	t.Helper()
	key, err := opaqueid.New(opaqueid.IdempotencyPrefix)
	if err != nil {
		t.Fatal(err)
	}
	service, err := f.identity.routes.CreateService(t.Context(), f.identity.teamID, "connector-direct", key, controlv1.ServiceMetadata{Protocol: controlv1.Tcp}, nil)
	if err != nil {
		t.Fatal(err)
	}
	startConnectorDirectPublisher(t, f, service, target, sockets[1], options[1], mode)
	return startConnectorForPublisher(t, f, service, sockets[0], options[0], mode)
}

func startConnectorForPublisher(t *testing.T, f *privateSeparatedFixture, service controlv1.Service, socket *peer.Socket, options peer.ConnectivityOptions, mode pathselection.Mode) connectorDirectRuntime {
	t.Helper()
	person, err := f.identity.authority.IdentityContext(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	production, err := connectorstream.NewControl(f.identity.routes, f.identity.state, person.Identity.Id)
	if err != nil {
		t.Fatal(err)
	}
	control := &rebindingControl{Control: production, t: t}
	config := connectorstream.Config{Control: control, IdentityID: person.Identity.Id, PeerSocket: socket, Connectivity: options, PathSelection: mode}
	var relay *udpRelayTraffic
	if socket != nil {
		config.RelayWebSocket = privateDisabledConnector()
		if options.DisableDirect {
			relay = new(udpRelayTraffic)
			config.RelayQUIC = relay.wrap(muxsession.QUICConnector{TLSConfig: f.roots, Dialer: socket, Config: muxsession.QUICConfig{Config: &quic.Config{EnableDatagrams: true}}})
		}
	}
	listener, stop := startRuntimeConnector(t, f, service, config)
	return connectorDirectRuntime{service: service, listener: listener, control: control, relay: relay, stop: stop}
}

func connectorDirectOptions(observations [2]*connectorDirectObservation) (options [2]peer.ConnectivityOptions) {
	for side := range options {
		options[side] = peer.ConnectivityOptions{IncludeLoopback: true, Observe: observations[side].observe, ObserveAttempt: observations[side].observeAttempt}
	}
	return options
}

func connectorDirectExchange(t *testing.T, connection net.Conn, message string) {
	t.Helper()
	started := time.Now()
	_ = connection.SetDeadline(started.Add(15 * time.Second))
	if _, err := io.WriteString(connection, message); err != nil {
		t.Fatal("retained application write", err)
	}
	response := make([]byte, len(message))
	if _, err := io.ReadFull(connection, response); err != nil || string(response) != message {
		t.Fatalf("retained application response %q: %v", message, err)
	}
	t.Logf("application message=%q elapsed=%s", message, time.Since(started).Round(time.Millisecond))
}

func assertConnectorDirectTarget(t *testing.T, target *privateEchoTarget, messages []string) {
	t.Helper()
	target.mu.Lock()
	defer target.mu.Unlock()
	for _, message := range messages {
		if target.received[message] != 1 || target.receivedOn[message] != target.receivedOn[messages[0]] {
			t.Fatalf("path change replayed bytes or reopened target for %q", message)
		}
	}
}

func assertConnectorDirectOwner(t *testing.T, f *privateSeparatedFixture, runtime connectorDirectRuntime, before rebindingObservation, generationChanged bool) {
	t.Helper()
	after := readRebindingObservation(t, f, runtime.service.Id)
	if after.pairID != before.pairID || after.runID != before.runID || after.number != before.number || runtime.control.selections.Load() != 1 {
		t.Fatal("delivery change replaced the pair, service run or connector owner")
	}
	if !generationChanged && after.generation != before.generation {
		t.Fatal("direct delivery failure unnecessarily rebound relay authority")
	}
	var pairs, ingresses int
	if err := f.inspect.QueryRowContext(t.Context(), `SELECT count(*) FROM control.connector_peer_pairs WHERE service_id=$1`, runtime.service.Id).Scan(&pairs); err != nil {
		t.Fatal(err)
	}
	if err := f.inspect.QueryRowContext(t.Context(), `SELECT count(*) FROM control.ingress_leases`).Scan(&ingresses); err != nil {
		t.Fatal(err)
	}
	if pairs != 1 || ingresses != 0 {
		t.Fatal("connector delivery created a second pair or used ingress", pairs, ingresses)
	}
}

func connectorDirectOnly(t *testing.T, packets [2]*connectorDirectPacketConn, exchange func()) {
	t.Helper()
	var sent, read [2]uint64
	for side, packet := range packets {
		packet.blockRelays.Store(true)
		sent[side], read[side] = packet.directDataSent.Load(), packet.directDataRead.Load()
	}
	defer func() {
		for _, packet := range packets {
			packet.blockRelays.Store(false)
		}
	}()
	exchange()
	// the receiver can finish its application read before the sender returns
	// from the physical WriteTo and records its counter. join that observation.
	privateWait(t, time.Second, func(context.Context) (bool, error) {
		for side, packet := range packets {
			if packet.directDataSent.Load() <= sent[side] || packet.directDataRead.Load() <= read[side] {
				return false, nil
			}
		}
		return true, nil
	})
}
