package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestServiceDispatcherMalformedHeaderClosesWithoutRejection(t *testing.T) {
	for _, repeatedProbe := range []bool{false, true} {
		t.Run(map[bool]string{false: "malformed header", true: "second zero header"}[repeatedProbe], func(t *testing.T) {
			client, server := newMemoryPair(t)
			header := maximumServiceHeader("relay-one")
			ref := ServiceForwardingRef(header)
			owner := &Session{transport: server, role: tunnelv1.Publisher, serviceConnection: &ref}
			d, err := NewServiceStreamDispatcher(t.Context(), owner, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			stream, err := client.OpenStream(tunnelContext(t))
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			wire := append(binary.BigEndian.AppendUint32(nil, 2), []byte("{}")...)
			if repeatedProbe {
				wrote := tunnelWorker(t, func() { _ = stream.Close() }, func() error {
					return tunnelv1.WriteServicePeerProbe(stream)
				})
				frame, err := tunnelv1.ReadReturnFrame(stream)
				if err != nil || frame.Kind != tunnelv1.ReturnPeerAccepted {
					t.Fatal("first zero header was not acknowledged", frame, err)
				}
				if err := await(t, wrote); err != nil {
					t.Fatal(err)
				}
				wire = make([]byte, 4)
			}
			wrote := tunnelWorker(t, func() { _ = stream.Close() }, func() error {
				_, err := stream.Write(wire)
				return err
			})
			got, err := io.ReadAll(stream)
			if err != nil || len(got) != 0 {
				t.Fatal("dispatcher changed its silent malformed-header contract", got, err)
			}
			if err := await(t, wrote); err != nil {
				t.Fatal(err)
			}
			if len(d.queue) != 0 || owner.Err() != nil {
				t.Fatal("malformed header entered the forwarding queue or closed its session")
			}
		})
	}
}

func TestServiceDispatcherRetainsInitialByteAcceptanceBoundary(t *testing.T) {
	client, server := newMemoryPair(t)
	header := maximumServiceHeader("relay-one")
	ref := ServiceForwardingRef(header)
	owner := &Session{transport: server, role: tunnelv1.Publisher, serviceConnection: &ref}
	d, err := NewServiceStreamDispatcher(t.Context(), owner, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	stream, err := client.OpenStream(tunnelContext(t))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	var wire bytes.Buffer
	if err := tunnelv1.WriteServiceForwardingHeader(&wire, header); err != nil {
		t.Fatal(err)
	}
	wire.Write(binary.BigEndian.AppendUint32(nil, 1))
	wire.WriteByte('x')
	wrote := tunnelWorker(t, func() { _ = stream.Close() }, func() error {
		_, err := stream.Write(wire.Bytes())
		return err
	})
	accepted := tunnelWorker(t, func() { _ = stream.Close() }, func() error {
		_, err := owner.AcceptDispatchedServiceForwardingStream(tunnelContext(t), d)
		return err
	})
	frame, err := tunnelv1.ReadReturnFrame(stream)
	if err != nil || frame.Kind != tunnelv1.ReturnRejected || frame.Code != tunnelv1.InvalidMessage {
		t.Fatal("visitor bytes preceded acceptance", frame, err)
	}
	var invalid *StreamHeaderError
	if err := await(t, accepted); !errors.As(err, &invalid) {
		t.Fatal("initial bytes bypassed the session acceptance boundary", err)
	}
	if err := await(t, wrote); err != nil {
		t.Fatal(err)
	}
}

func TestServiceDispatcherBoundsDecodedQueueAndHeaderReaders(t *testing.T) {
	for _, queued := range []bool{false, true} {
		t.Run(map[bool]string{false: "header readers", true: "decoded queue"}[queued], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := newMemoryPair(t)
				header := maximumServiceHeader("relay-one")
				header.ExpiresAt, header.ServingUntil = header.ExpiresAt.UTC(), header.ServingUntil.UTC()
				ref := ServiceForwardingRef(header)
				owner := &Session{transport: server, role: tunnelv1.Publisher, serviceConnection: &ref}
				d, err := NewServiceStreamDispatcher(t.Context(), owner, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer d.Close()
				var wire bytes.Buffer
				if err := tunnelv1.WriteServiceForwardingHeader(&wire, header); err != nil {
					t.Fatal(err)
				}
				input := wire.Bytes()[:4]
				limit := serviceDispatchForwards
				if queued {
					input, limit = wire.Bytes(), serviceDispatchQueue
				}
				for range limit {
					stream, err := client.OpenStream(tunnelContext(t))
					if err != nil {
						t.Fatal(err)
					}
					defer stream.Close()
					if _, err := stream.Write(input); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				if queued && len(d.queue) != limit || !queued && len(d.forwards) != limit {
					t.Fatal("dispatcher did not retain its bounded admitted workload")
				}
				excess, err := client.OpenStream(tunnelContext(t))
				if err != nil {
					t.Fatal(err)
				}
				defer excess.Close()
				if _, err := excess.Write(input); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if body, err := io.ReadAll(excess); err != nil || len(body) != 0 {
					t.Fatal("over-capacity header was not closed locally", body, err)
				}
				if queued {
					q := <-d.queue
					if !q.stop() || !reflect.DeepEqual(q.header, header) {
						t.Fatal("queued decoded header changed or expired early")
					}
					_ = q.stream.Close()
				}
				if err := d.Close(); err != nil {
					t.Fatal(err)
				}
				if len(d.queue) != 0 || len(d.forwards) != 0 || len(d.reads) != 0 || client.Err() != nil {
					t.Fatal("dispatcher retirement lost its bounds, joins, or borrowed session")
				}
			})
		})
	}
}

func expiredForwardingFixture(t *testing.T) (*ServiceStreamDispatcher, *Session, *Session, tunnelv1.ServiceForwardingHeader) {
	t.Helper()
	header := maximumServiceHeader("relay-one")
	header.ExpiresAt = time.Now().UTC().Add(time.Minute)
	header.ServingUntil = header.ExpiresAt
	ref := ServiceForwardingRef(header)
	owner, sender := newHeaderBoundsPair(t, tunnelv1.Message{Type: tunnelv1.Hello, ProtocolVersion: tunnelv1.Version,
		Role: tunnelv1.Publisher, Credential: "test-credential", ServiceConnection: &ref})
	d, err := NewServiceStreamDispatcher(t.Context(), owner, blockedPeerIntroduction{started: make(chan struct{})})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	stream, err := sender.transport.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stream.Close() })
	wrote := make(chan error, 1)
	go func() { wrote <- tunnelv1.WriteServiceForwardingHeader(stream, header) }()
	queued := await(t, d.queue)
	if err := await(t, wrote); err != nil {
		t.Fatal(err)
	}
	// expire the actual queued opening without waiting for the production
	// ten-second timer. join its close callback before the consumer sees it.
	if queued.timer.Stop() {
		queued.timer.Reset(0)
	}
	await(t, queued.done)
	d.queue <- queued
	return d, owner, sender, header
}

func TestServiceDispatcherSkipsExpiredOpeningThroughClaimedConsumer(t *testing.T) {
	d, owner, sender, header := expiredForwardingFixture(t)
	stream, err := sender.transport.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	wrote := make(chan error, 1)
	go func() { _, err := tunnelv1.WriteServiceOpening(stream, header); wrote <- err }()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	incoming, err := owner.AcceptDispatchedServiceForwardingStream(ctx, d)
	if err != nil {
		t.Fatalf("expired opening hid a live forwarding stream: %v", err)
	}
	defer incoming.Stream().Close()
	if !reflect.DeepEqual(incoming.Header, header) {
		t.Fatal("claimed forwarding header or visitor bytes changed")
	}
	if err := await(t, wrote); err != nil {
		t.Fatal(err)
	}
	if owner.transport.Err() != nil || sender.transport.Err() != nil {
		t.Fatal("expired opening closed the borrowed session")
	}
}

func TestServiceDispatcherWaitsAfterExpiredOpeningUntilCallerEnds(t *testing.T) {
	d, _, sender, _ := expiredForwardingFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	if _, err := d.AcceptForwardingStream(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expired opening was reported as dispatcher shutdown", err)
	}
	if sender.transport.Err() != nil {
		t.Fatal("caller cancellation closed the borrowed session")
	}
}

func TestServiceDispatcherAcknowledgesProbeWithoutClosingBorrowedSession(t *testing.T) {
	header := maximumServiceHeader("relay-one")
	header.ExpiresAt, header.ServingUntil = header.ExpiresAt.UTC(), header.ServingUntil.UTC()
	ref := ServiceForwardingRef(header)
	owner, sender := newHeaderBoundsPair(t, tunnelv1.Message{Type: tunnelv1.Hello, ProtocolVersion: tunnelv1.Version,
		Role: tunnelv1.Publisher, Credential: "test-credential", ServiceConnection: &ref})
	dispatcher, err := NewServiceStreamDispatcher(t.Context(), owner, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := dispatcher.Close(); err != nil {
			t.Error("join dispatcher after malformed sibling", err)
		}
	}()
	invalid, err := sender.transport.OpenStream(tunnelContext(t))
	if err != nil {
		t.Fatal(err)
	}
	defer invalid.Close()
	if err := invalid.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	wrote := make(chan error, 1)
	go func() { _, err := invalid.Write([]byte{0, 0, 0, 0}); wrote <- err }()
	rejection, err := tunnelv1.ReadReturnFrame(invalid)
	if err != nil || rejection.Kind != tunnelv1.ReturnPeerAccepted {
		t.Fatal("capability probe was not acknowledged", rejection, err)
	}
	if err := await(t, wrote); err != nil {
		t.Fatal(err)
	}
	_ = invalid.Close()
	stream, err := sender.transport.OpenStream(tunnelContext(t))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	go func() { _, err := tunnelv1.WriteServiceOpening(stream, header); wrote <- err }()
	incoming, err := owner.AcceptDispatchedServiceForwardingStream(tunnelContext(t), dispatcher)
	if err != nil {
		t.Fatal("malformed sibling prevented a healthy forwarding stream", err)
	}
	defer incoming.Stream().Close()
	if !reflect.DeepEqual(incoming.Header, header) {
		t.Fatal("malformed sibling changed the next forwarding header")
	}
	if err := await(t, wrote); err != nil {
		t.Fatal(err)
	}
	if sender.transport.Err() != nil || owner.transport.Err() != nil {
		t.Fatal("malformed sibling closed the borrowed session")
	}
}

type blockedPeerIntroduction struct{ started chan struct{} }

func (p blockedPeerIntroduction) AcceptIntroduction(ctx context.Context, stream muxsession.Stream) {
	defer stream.Close()
	close(p.started)
	var b [1]byte
	_, _ = stream.Read(b[:])
}

func TestServiceDispatcherCloseJoinsPartialHeaders(t *testing.T) {
	client, server := newMemoryPair(t)
	ref := tunnelv1.ServicePublisherConnectionRef{}
	owner := &Session{transport: server, role: tunnelv1.Publisher, serviceConnection: &ref}
	peer := blockedPeerIntroduction{started: make(chan struct{})}
	d, err := NewServiceStreamDispatcher(t.Context(), owner, peer)
	if err != nil {
		t.Fatal(err)
	}
	peerStream, err := client.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer peerStream.Close()
	go func() { _, _ = peerStream.Write([]byte{tunnelv1.Version}) }()
	await(t, peer.started)
	partial, err := client.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer partial.Close()
	go func() { _, _ = partial.Write([]byte{0, 0, 0, 5}) }()
	result := make(chan error, 1)
	go func() { result <- d.Close() }()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("partial header workers survived dispatcher shutdown")
	}
	if len(d.reads) != 0 || len(d.peers) != 0 || len(d.forwards) != 0 {
		t.Fatal("dispatcher returned with live readers")
	}
	if client.Err() != nil || server.Err() != nil {
		t.Fatal("dispatcher closed borrowed session")
	}
	if _, err := d.AcceptForwardingStream(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatal("closed dispatcher accepted forwarding", err)
	}
}

func TestServiceDispatcherPreemptsUnclassifiedHeaders(t *testing.T) {
	client, server := newMemoryPair(t)
	ref := tunnelv1.ServicePublisherConnectionRef{}
	d, err := NewServiceStreamDispatcher(t.Context(), &Session{transport: server, role: tunnelv1.Publisher, serviceConnection: &ref}, blockedPeerIntroduction{started: make(chan struct{})})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for range serviceDispatchReaders {
		stream, err := client.OpenStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
	}
	until := time.Now().Add(time.Second)
	for len(d.reads) != serviceDispatchReaders && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if len(d.reads) != serviceDispatchReaders {
		t.Fatal("first-byte readers did not fill")
	}
	forward, err := client.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer forward.Close()
	wrote := make(chan error, 1)
	go func() { _, err := forward.Write([]byte{0, 0, 0, 5}); wrote <- err }()
	if err := await(t, wrote); err != nil {
		t.Fatal(err)
	}
	until = time.Now().Add(time.Second)
	for len(d.forwards) == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if len(d.forwards) == 0 {
		t.Fatal("stalled first-byte readers starved forwarding")
	}
}
