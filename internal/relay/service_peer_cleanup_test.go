package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	serverhttp "github.com/madebyentropy/tnl/internal/serverhttp"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	relayv1 "github.com/madebyentropy/tnl/pkg/api/control/private/relay/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestPublicPeerCarrierRetainsCopyAndCleanupFailures(t *testing.T) {
	copyFailure := errors.New("carrier read failed")
	resetFailure := errors.New("ingress reset failed")
	incomingFailure := errors.New("ingress close failed")
	publisherFailure := errors.New("publisher close failed")
	for _, test := range []struct {
		name                       string
		cancel, graceful           bool
		read, reset, incomingClose error
		publisherClose             error
		want                       []error
	}{
		{name: "clean cancellation", cancel: true, read: context.Canceled},
		{name: "normal transport cancellation", cancel: true, read: net.ErrClosed},
		{name: "joined copy failure", cancel: true, read: errors.Join(context.Canceled, copyFailure), want: []error{context.Canceled, copyFailure}},
		{name: "joined reset failure", cancel: true, read: context.Canceled, reset: errors.Join(context.Canceled, resetFailure), want: []error{context.Canceled, resetFailure}},
		{name: "joined incoming close failure", cancel: true, read: context.Canceled, incomingClose: errors.Join(context.Canceled, incomingFailure), want: []error{context.Canceled, incomingFailure}},
		{name: "joined publisher close failure", cancel: true, read: context.Canceled, publisherClose: errors.Join(context.Canceled, publisherFailure), want: []error{context.Canceled, publisherFailure}},
		{name: "normal close without cancellation", read: net.ErrClosed, want: []error{net.ErrClosed}},
		{name: "cancellation error without cancellation", read: context.Canceled, want: []error{context.Canceled}},
		{name: "clean completion", graceful: true, read: io.EOF},
		{name: "deferred physical closes", graceful: true, read: io.EOF, incomingClose: incomingFailure, publisherClose: publisherFailure, want: []error{incomingFailure, publisherFailure}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newServicePeerCleanupFixture(t)
			f.incoming.readErr, f.publisher.readErr = test.read, test.read
			f.incoming.resetErr = test.reset
			f.incoming.closeErr, f.publisher.closeErr = test.incomingClose, test.publisherClose
			if test.graceful {
				var ended bytes.Buffer
				if err := tunnelv1.WriteReturnFrame(&ended, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnEnded}); err != nil {
					t.Fatal(err)
				}
				f.publisher.tail = bytes.NewReader(ended.Bytes())
			}
			done := f.start(t)
			relayAwait(t, f.incoming.readStarted)
			relayAwait(t, f.publisher.readStarted)
			if test.cancel {
				f.cancel()
			} else {
				f.incoming.finishRead()
				f.publisher.finishRead()
			}
			err := relayAwait(t, done)
			if len(test.want) == 0 && err != nil {
				t.Fatal("clean carrier returned failure", errors.Unwrap(err))
			}
			for _, want := range test.want {
				if !errors.Is(err, want) {
					t.Fatalf("carrier result %v lost %v", err, want)
				}
			}
			if err != nil {
				var diagnostic *ForwardingError
				if !errors.As(err, &diagnostic) {
					t.Fatal("peer failure has no structured forwarding diagnostic")
				}
				service, run, visitor, number := diagnostic.ForwardingScope()
				peer, revision, mode := diagnostic.PeerScope()
				h := f.request.Header
				if service != h.ServiceID || run != h.ServiceRunID || number != h.RunNumber || visitor != "" ||
					peer != h.Peer.PeerID || revision != h.Peer.Revision || mode != h.Peer.Mode ||
					diagnostic.ForwardingPhase() != "copy" || !diagnostic.ForwardingCopyMethodsObserved() {
					t.Fatal("peer failure lost its own scope or copy provenance")
				}
				for _, failure := range []error{resetFailure, incomingFailure, publisherFailure} {
					want := errors.Is(test.reset, failure) || errors.Is(test.incomingClose, failure) || errors.Is(test.publisherClose, failure)
					if errors.Is(diagnostic.ForwardingCleanup(), failure) != want {
						t.Fatal("physical cleanup cause lost its reporting group")
					}
				}
				if errors.Is(test.read, copyFailure) && !errors.Is(diagnostic.ForwardingCopyResult(), copyFailure) {
					t.Fatal("copy cause lost its reporting group")
				}
			}
			if f.incoming.closes.Load() == 0 || f.publisher.closes.Load() == 0 {
				t.Fatal("carrier returned before closing both streams")
			}
			if test.cancel && f.incoming.resets.Load() != 1 {
				t.Fatal("cancellation did not reset the incoming carrier")
			}
			if !test.cancel && f.incoming.resets.Load() != 0 {
				t.Fatal("completed copy triggered its own cancellation interrupt")
			}
			if _, streams := f.acceptor.registry.Load(); streams != 0 {
				t.Fatal("carrier cleanup retained a tracked stream", streams)
			}
			f.acceptor.peerMu.Lock()
			peers := len(f.acceptor.peers)
			f.acceptor.peerMu.Unlock()
			if peers != 0 {
				t.Fatal("carrier cleanup retained its reservation owner")
			}
		})
	}
}

func TestPublicPeerCarrierChargesOnlyDestinationSubmissions(t *testing.T) {
	var total atomic.Int64
	var live int64
	observe := peerTransfers(&total, func(n int64) { live += n })
	for _, carrier := range []peer.PacketCarrier{peer.RelayUDP, peer.RelayWSS} {
		for _, stage := range []peer.PacketStage{peer.Attempted, peer.Received, peer.SendDropped, peer.ReceiveDropped, peer.Submitted} {
			observe(peer.PacketEvent{Carrier: carrier, Kind: tunnelv1.PeerData, Stage: stage, Bytes: 900})
		}
	}
	if live != 2*(900+tunnelv1.PeerPacketOverhead) || total.Load() != live {
		t.Fatal("live/final forwarding bytes", live, total.Load())
	}
}

func TestPublicPeerPublisherEndBoundsMissingIngressFIN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newServicePeerCleanupFixture(t)
		var ended bytes.Buffer
		if err := tunnelv1.WriteReturnFrame(&ended, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnEnded}); err != nil {
			t.Fatal(err)
		}
		f.publisher.tail = bytes.NewReader(ended.Bytes())
		f.incoming.readErr = os.ErrDeadlineExceeded
		f.incoming.readDeadline = func(until time.Time) {
			time.AfterFunc(time.Until(until), f.incoming.finishRead)
		}
		done := f.start(t)
		<-f.incoming.readStarted
		<-f.publisher.readStarted
		start := time.Now()
		f.publisher.finishRead()
		if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) != time.Second {
			t.Fatal("publisher drain lost the lifetime timeout", time.Since(start), err)
		}
		if f.acceptor.PeerSnapshot().Connections != 0 {
			t.Fatal("missing ingress FIN retained the publisher carrier")
		}
	})
}

func TestPublicPeerCarrierWSSFrameEnd(t *testing.T) {
	for _, test := range []struct {
		name string
		tail []byte
		end  bool
		want error
	}{
		{name: "lifetime reply follows packet FIN", end: true},
		{name: "missing lifetime reply", want: io.EOF},
		{name: "partial length", tail: []byte{0}, want: io.ErrUnexpectedEOF},
		{name: "length only", tail: []byte{0, 120}, want: io.ErrUnexpectedEOF},
		{name: "partial body", tail: []byte{0, 120, 1}, want: io.ErrUnexpectedEOF},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newServicePeerCleanupFixture(t)
				if test.end {
					f.incoming.readErr, f.publisher.readErr = io.EOF, io.EOF
					var ended bytes.Buffer
					if err := tunnelv1.WriteReturnFrame(&ended, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnEnded}); err != nil {
						t.Fatal(err)
					}
					f.publisher.tail = bytes.NewReader(ended.Bytes())
				}
				done := f.start(t)
				<-f.incoming.readStarted
				<-f.publisher.readStarted
				// the publisher's packet stream is distinct from the lifetime stream.
				f.publisherTransport.outgoing = newServicePeerFaultStream(nil)
				h := f.request.Header
				binding, err := peer.ServiceDelivery(h, 0, nil)
				if err != nil {
					t.Fatal(err)
				}
				frame, err := tunnelv1.SignPeerPacketFrame(tunnelv1.PeerPacket{
					BindingGeneration: 1, Path: h.ConnectionSlot, Kind: tunnelv1.PeerProbe,
					Sequence: 1, Total: 16, Payload: make([]byte, 16),
				}, [32]byte{8})
				if err != nil {
					t.Fatal(err)
				}
				auth := tunnelv1.NewPeerDeliveryAuth(tunnelv1.PeerDeliveryStream, binding.Key).WithServiceBinding()
				wire, err := auth.Seal(binding.Delivery, frame)
				if err != nil {
					t.Fatal(err)
				}
				header, err := binding.Delivery.Header()
				if err != nil {
					t.Fatal(err)
				}
				intro := bytes.NewBuffer(header[:])
				if err := auth.WriteFrame(intro, wire); err != nil {
					t.Fatal(err)
				}
				stream := newServicePeerFaultStream(intro.Bytes())
				stream.readErr, stream.tail = io.EOF, bytes.NewReader(test.tail)
				f.packets.AcceptIntroduction(f.ctx, stream)
				<-stream.readStarted
				now := time.Now()
				stream.finishRead()
				synctest.Wait()
				if test.end {
					if len(done) != 0 || f.incoming.resets.Load() != 0 {
						t.Fatal("packet FIN interrupted the lifetime reply")
					}
					f.incoming.finishRead()
					f.publisher.finishRead()
				}
				err = <-done
				if !errors.Is(err, test.want) {
					t.Fatalf("packet stream ended with %v, want %v", err, test.want)
				}
				want := time.Duration(0)
				if test.want == io.EOF {
					want = time.Second
				}
				if time.Since(now) != want {
					t.Fatalf("waited %v, want %v", time.Since(now), want)
				}
			})
		})
	}
}

func TestPublicPeerCarrierTransferDoesNotCompleteVisitors(t *testing.T) {
	f := newServicePeerCleanupFixture(t)
	metrics := observability.New("relay")
	defer metrics.Shutdown(t.Context())
	f.acceptor.observer = metrics
	f.incoming.readErr, f.publisher.readErr = io.EOF, io.EOF
	f.incoming.tail = bytes.NewReader([]byte("peer-upload"))
	var returned bytes.Buffer
	for _, frame := range []tunnelv1.ReturnFrame{{Kind: tunnelv1.ReturnData, Data: []byte("peer-download")}, {Kind: tunnelv1.ReturnEnded}} {
		if err := tunnelv1.WriteReturnFrame(&returned, frame); err != nil {
			t.Fatal(err)
		}
	}
	f.publisher.tail = bytes.NewReader(returned.Bytes())
	done := f.start(t)
	relayAwait(t, f.incoming.readStarted)
	relayAwait(t, f.publisher.readStarted)
	f.incoming.finishRead()
	f.publisher.finishRead()
	if err := relayAwait(t, done); err != nil {
		t.Fatal(err)
	}
	families, err := metrics.Gather()
	if err != nil {
		t.Fatal(err)
	}
	counts := make(map[string]float64)
	for _, family := range families {
		for _, point := range family.Metric {
			key := family.GetName()
			if key == "tnl_relay_forwarded_bytes_total" {
				for _, label := range point.Label {
					if label.GetName() == "tnl_direction" {
						key += "/" + label.GetValue()
					}
				}
			}
			counts[key] += point.GetCounter().GetValue()
		}
	}
	for key, want := range map[string]float64{
		"tnl_relay_shared_peer_connection_completions_total":   1,
		"tnl_relay_visitor_stream_completions_total":           0,
		"tnl_publisher_visitor_stream_completions_total":       0,
		"tnl_publisher_forwarded_bytes_total":                  0,
		"tnl_relay_forwarded_bytes_total/visitor_to_publisher": float64(len("peer-upload")),
		"tnl_relay_forwarded_bytes_total/publisher_to_visitor": float64(len("peer-download")),
	} {
		if counts[key] != want {
			t.Fatalf("%s=%g want=%g", key, counts[key], want)
		}
	}
	assertRelayOperation(t, metrics, "RelayOpenPeerConnection", "success", 1)
	assertRelayOperation(t, metrics, "RelayOpenVisitorStream", "success", 0)
}
func TestPublicPeerCarrierJoinsCancellationReset(t *testing.T) {
	f := newServicePeerCleanupFixture(t)
	f.incoming.readErr, f.publisher.readErr = context.Canceled, context.Canceled
	resetFailure := errors.New("physical reset failed after copy ended")
	f.incoming.resetErr = errors.Join(context.Canceled, resetFailure)
	resetStarted, resetFinish := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resetFinish) })
	f.incoming.resetWait = func() { close(resetStarted); <-resetFinish }
	copied := make(chan struct{})
	f.acceptor.observer = &servicePeerCopyObserver{copied: copied}
	done := f.start(t)
	t.Cleanup(unblock)
	relayAwait(t, f.incoming.readStarted)
	relayAwait(t, f.publisher.readStarted)
	f.cancel()
	relayAwait(t, resetStarted)
	relayAwait(t, copied)
	select {
	case err := <-done:
		t.Fatal("carrier returned while physical reset was still running", err)
	default:
	}
	unblock()
	if err := relayAwait(t, done); !errors.Is(err, resetFailure) {
		t.Fatal("joined interrupt lost its reset failure", err)
	}
}

func TestPublicPeerCarrierCountsReservationsUntilPhysicalCloseJoins(t *testing.T) {
	f := newServicePeerCleanupFixture(t)
	started, finish := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(finish) })
	f.incoming.closeWait = sync.OnceFunc(func() { close(started); <-finish })
	done := f.start(t)
	t.Cleanup(unblock)
	relayAwait(t, f.incoming.readStarted)
	relayAwait(t, f.publisher.readStarted)
	f.acceptor.peerMu.Lock()
	var current *servicePeerCarrier
	for _, current = range f.acceptor.peers {
		break
	}
	f.acceptor.peerMu.Unlock()
	current.mu.Lock()
	if !current.reserveVisitorsLocked(f.acceptor, []string{"visitor"}) {
		current.mu.Unlock()
		t.Fatal("fixture reservation failed")
	}
	current.mu.Unlock()
	f.cancel()
	relayAwait(t, started)
	if snapshot := f.acceptor.PeerSnapshot(); snapshot.Connections != 1 || snapshot.Visitors != 1 {
		t.Fatal("physical retirement disappeared from peer accounting", snapshot)
	}
	if f.acceptor.acquireStream() {
		t.Fatal("physical retirement returned visitor capacity before joining")
	}
	unblock()
	if err := relayAwait(t, done); err != nil {
		t.Fatal(errors.Unwrap(err))
	}
	if snapshot := f.acceptor.PeerSnapshot(); snapshot.Connections != 0 || snapshot.Visitors != 0 {
		t.Fatal("joined retirement retained peer accounting", snapshot)
	}
	if !f.acceptor.acquireStream() {
		t.Fatal("joined retirement did not return capacity")
	}
	f.acceptor.releaseStream()
}

type servicePeerCopyObserver struct {
	*observability.Metrics
	copied chan struct{}
}

func (o *servicePeerCopyObserver) ObserveRelayPeerTransfer(int64, int64, error) { close(o.copied) }

type servicePeerCleanupFixture struct {
	packets                              *peer.SharedSession
	ctx                                  context.Context
	cancel                               context.CancelFunc
	acceptor                             *ForwardingAcceptor
	request                              *tunnel.IncomingServiceForwardingStream
	incoming, publisher                  *servicePeerFaultStream
	ingressTransport, publisherTransport *servicePeerFaultSession
}

func newServicePeerCleanupFixture(t *testing.T) *servicePeerCleanupFixture {
	t.Helper()
	return newServicePeerCleanupFixtureWithHeader(t, servicePeerTestHeader(time.Now()))
}

func newServicePeerCleanupFixtureWithHeader(t *testing.T, header tunnelv1.ServiceForwardingHeader) *servicePeerCleanupFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	var opening, accepted bytes.Buffer
	header.Peer.DeliveryKey = bytes.Repeat([]byte{9}, 32)
	if _, err := tunnelv1.WriteServiceOpening(&opening, header); err != nil {
		t.Fatal(err)
	}
	if err := tunnelv1.WriteReturnFrame(&accepted, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnPeerAccepted}); err != nil {
		t.Fatal(err)
	}
	// capability acknowledgment precedes carrier acceptance on the same stream.
	if err := tunnelv1.WriteReturnFrame(&accepted, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnPeerAccepted}); err != nil {
		t.Fatal(err)
	}
	incoming, publisher := newServicePeerFaultStream(opening.Bytes()), newServicePeerFaultStream(accepted.Bytes())
	ref := tunnel.ServiceForwardingRef(header)
	makeSession := func(stream *servicePeerFaultStream, publishing bool) (*tunnel.Session, *servicePeerFaultSession) {
		t.Helper()
		hello := tunnelv1.Message{Type: tunnelv1.Hello, ProtocolVersion: tunnelv1.Version, Role: tunnelv1.Ingress, Credential: strings.Repeat("s", 32)}
		if publishing {
			hello.Role, hello.ServiceConnection = tunnelv1.Publisher, &ref
		}
		var control bytes.Buffer
		if err := tunnelv1.WriteControl(&control, hello); err != nil {
			t.Fatal(err)
		}
		transport := &servicePeerFaultSession{forwardingTestSession: newForwardingTestSession(newServicePeerFaultStream(control.Bytes()), stream), outgoing: stream}
		session, _, err := tunnel.Accept(ctx, transport, func(context.Context, tunnelv1.Message) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = session.Close() })
		return session, transport
	}
	ingressSession, ingressTransport := makeSession(incoming, false)
	publisherSession, publisherTransport := makeSession(publisher, true)
	request, err := ingressSession.AcceptServiceForwardingStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lease := relayv1.RelayLease{RelayServiceId: header.RelayServiceID, RelayId: header.RelayID, RelayRunId: header.RelayRunID,
		RelayLeaseRevision: int64(header.RelayLeaseRevision), ServingUntil: header.ServingUntil}
	registry := NewServiceRegistry()
	packets, err := peer.NewDispatchedSharedSession(ctx, ingressTransport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = packets.Close() })
	publication, err := newConnectorPacketSession(ctx, publisherTransport, serviceStreamReader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := publication.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := registry.insert(&serviceConnection{ref: ref, lease: lease, paths: newStreamLifetime(publisherSession), packets: publication}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registry.Close() })
	secrets, err := serverhttp.NewBearerSecrets(strings.Repeat("s", 32), "")
	if err != nil {
		t.Fatal(err)
	}
	acceptor, err := NewForwardingAcceptor(ForwardingAcceptorConfig{ServiceRegistry: registry, CurrentLease: func() relayv1.RelayLease { return lease }, ClusterSecrets: secrets, StreamCapacity: 1})
	if err != nil {
		t.Fatal(err)
	}
	return &servicePeerCleanupFixture{ctx: ctx, cancel: cancel, acceptor: acceptor, request: request, incoming: incoming, publisher: publisher, packets: packets,
		ingressTransport: ingressTransport, publisherTransport: publisherTransport}
}

func (f *servicePeerCleanupFixture) start(t *testing.T) <-chan error {
	t.Helper()
	return relayWorker(t, f.cancel, func() error { return f.acceptor.forwardPeerCarrier(f.ctx, f.request, f.packets) })
}

type servicePeerFaultSession struct {
	*forwardingTestSession
	outgoing muxsession.Stream
}

func (s *servicePeerFaultSession) OpenStream(context.Context) (muxsession.Stream, error) {
	return s.outgoing, nil
}

// scripted openings use the real tunnel codecs. only the post-admission reads
// and physical cleanup are gated, so cancellation never depends on a sleep.
type servicePeerFaultStream struct {
	prefix, tail                *bytes.Reader
	readStarted, readDone       chan struct{}
	readOnce, finishOnce        sync.Once
	readErr, closeErr, resetErr error
	readDeadline                func(time.Time)
	resetWait                   func()
	closeWait                   func()
	closes, resets              atomic.Int64
}

func newServicePeerFaultStream(prefix []byte) *servicePeerFaultStream {
	return &servicePeerFaultStream{prefix: bytes.NewReader(prefix), readStarted: make(chan struct{}), readDone: make(chan struct{}), readErr: context.Canceled}
}

func (s *servicePeerFaultStream) Read(p []byte) (int, error) {
	if s.prefix.Len() != 0 {
		return s.prefix.Read(p)
	}
	s.readOnce.Do(func() { close(s.readStarted) })
	<-s.readDone
	if s.tail != nil && s.tail.Len() != 0 {
		return s.tail.Read(p)
	}
	return 0, s.readErr
}

func (s *servicePeerFaultStream) finishRead()                 { s.finishOnce.Do(func() { close(s.readDone) }) }
func (s *servicePeerFaultStream) Write(p []byte) (int, error) { return len(p), nil }
func (s *servicePeerFaultStream) Close() error {
	s.closes.Add(1)
	s.finishRead()
	if s.closeWait != nil {
		s.closeWait()
	}
	return s.closeErr
}
func (s *servicePeerFaultStream) Reset(uint32) error {
	s.resets.Add(1)
	s.finishRead()
	if s.resetWait != nil {
		s.resetWait()
	}
	return s.resetErr
}
func (*servicePeerFaultStream) CloseWrite() error           { return nil }
func (*servicePeerFaultStream) LocalAddr() net.Addr         { return &net.TCPAddr{} }
func (*servicePeerFaultStream) RemoteAddr() net.Addr        { return &net.TCPAddr{} }
func (*servicePeerFaultStream) SetDeadline(time.Time) error { return nil }
func (s *servicePeerFaultStream) SetReadDeadline(until time.Time) error {
	if s.readDeadline != nil && !until.IsZero() {
		s.readDeadline(until)
	}
	return nil
}
func (*servicePeerFaultStream) SetWriteDeadline(time.Time) error { return nil }
