package ingress

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	"go.opentelemetry.io/otel/trace"
)

type peerSetupTestStream struct {
	net.Conn
	read     chan struct{}
	readOnce sync.Once
	resetErr error
	clear    func()
}

func (s *peerSetupTestStream) Read(b []byte) (int, error) {
	s.readOnce.Do(func() { close(s.read) })
	return s.Conn.Read(b)
}
func (s *peerSetupTestStream) CloseWrite() error { return nil }
func (s *peerSetupTestStream) Reset(uint32) error {
	return errors.Join(s.Conn.Close(), s.resetErr)
}
func (s *peerSetupTestStream) SetDeadline(until time.Time) error {
	if until.IsZero() && s.clear != nil {
		s.clear()
	}
	return s.Conn.SetDeadline(until)
}

type peerSetupTestSession struct {
	muxsession.Session
	streams []muxsession.Stream
	next    int
	closed  bool
}

func (s *peerSetupTestSession) OpenStream(ctx context.Context) (muxsession.Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stream := s.streams[s.next]
	s.next++
	return stream, nil
}
func (s *peerSetupTestSession) Close() error { s.closed = true; return nil }

func TestSharedPeerVisitorsCarryIndependentTraceParents(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	headers := make(chan tunnelv1.ServiceForwardingHeader, 1)
	session := newRepairTestSession(ctx, func(stream net.Conn, _ int) {
		header, finish, err := tunnelv1.ReadServicePeerIntroduction(stream)
		if err != nil {
			t.Error(err)
			return
		}
		if finish == nil {
			headers <- header
			_ = tunnelv1.WriteReturnFrame(stream, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnRejected, Code: tunnelv1.CapacityExceeded})
		} else {
			_, _ = io.Copy(io.Discard, stream)
		}
	})
	defer session.Close()
	_, header := restorationPoolTuple(t, "127.0.0.1:1234", "relay.example")
	header.Peer = &tunnelv1.ServicePeerOffer{ServerName: "app.example", PeerID: "ipp_" + strings.Repeat("a", 22), Mode: tunnelv1.ServicePeerVisitor}
	for _, id := range []byte{1, 2, 0} {
		visitor := ctx
		if id != 0 {
			visitor = trace.ContextWithSpanContext(ctx, trace.NewSpanContext(trace.SpanContextConfig{
				TraceID: trace.TraceID{id}, SpanID: trace.SpanID{id}, TraceFlags: trace.FlagsSampled,
			}))
		}
		header.VisitorConnectionID = publicServiceTestID(t, "vc_")
		header.TraceContext = tunnelv1.TraceContext{TraceParent: "00-" + strings.Repeat("a", 32) + "-" + strings.Repeat("b", 16) + "-01"}
		connection, err := openPeerVisitorDelivery(visitor, ctx, session, header, 0)
		var rejection *tunnel.ProtocolError
		if connection != nil || !errors.As(err, &rejection) || rejection.Code != tunnelv1.CapacityExceeded {
			t.Fatal("fixture did not reject its visitor", err)
		}
		got := <-headers
		if got.TraceContext != observability.WireTrace(visitor) || got.VisitorConnectionID != header.VisitorConnectionID {
			t.Fatal("visitor inherited another visitor's trace or identity", got.TraceContext, got.VisitorConnectionID)
		}
		if session.Err() != nil {
			t.Fatal("visitor rejection closed the shared peer")
		}
	}
}

func TestSharedPeerVisitorSetupCancellationJoinsOnlyItsStreams(t *testing.T) {
	for _, phase := range []string{"data", "finish", "late-accept"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				_, h := restorationPoolTuple(t, "127.0.0.1:1234", "relay.example")
				h.Peer = &tunnelv1.ServicePeerOffer{ServerName: "app.example", PeerID: "ipp_" + strings.Repeat("a", 22), Mode: tunnelv1.ServicePeerVisitor}
				var streams [2]*peerSetupTestStream
				var remote [2]net.Conn
				for i := range 2 {
					client, server := net.Pipe()
					streams[i] = &peerSetupTestStream{Conn: client, read: make(chan struct{})}
					remote[i] = server
					defer client.Close()
					defer server.Close()
				}
				cleanupFailure := errors.New("data reset failure")
				streams[0].resetErr = cleanupFailure
				if phase == "late-accept" {
					streams[1].clear = cancel
				}
				session := &peerSetupTestSession{streams: []muxsession.Stream{streams[0], streams[1]}}
				publisher := make(chan error, 1)
				go func() {
					_, err := tunnelv1.ReadServiceForwardingHeader(remote[0])
					if err == nil {
						_, err = tunnelv1.ReadServicePeerFinish(remote[1])
					}
					if err == nil && phase != "data" {
						err = tunnelv1.WriteReturnFrame(remote[0], tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnAccepted})
					}
					if err == nil && phase == "late-accept" {
						err = tunnelv1.WriteReturnFrame(remote[1], tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnAccepted})
					}
					publisher <- err
				}()
				done := make(chan error, 1)
				go func() {
					connection, err := openPeerVisitorDelivery(ctx, t.Context(), session, h, 0)
					if connection != nil {
						_ = connection.Close()
						err = errors.Join(err, errors.New("canceled setup returned a connection"))
					}
					done <- err
				}()
				if phase != "late-accept" {
					if phase == "data" {
						<-streams[0].read
					} else {
						<-streams[1].read
					}
					cancel()
				}
				started := time.Now()
				err := <-done
				if !errors.Is(err, context.Canceled) || !errors.Is(err, cleanupFailure) || time.Since(started) != 0 {
					t.Fatal("setup ignored cancellation or lost physical cleanup", err, time.Since(started))
				}
				if err := <-publisher; err != nil {
					t.Fatal("fixture introduction failed", err)
				}
				if session.closed || t.Context().Err() != nil {
					t.Fatal("visitor cancellation closed its shared session or owner")
				}
				sibling, other := net.Pipe()
				defer sibling.Close()
				defer other.Close()
				session.streams = append(session.streams, &peerSetupTestStream{Conn: sibling, read: make(chan struct{})})
				stream, err := session.OpenStream(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				written := make(chan error, 1)
				go func() { _, err := io.WriteString(stream, "live"); written <- err }()
				var b [4]byte
				if _, err := io.ReadFull(other, b[:]); err != nil || string(b[:]) != "live" {
					t.Fatal("setup damaged sibling stream", err)
				}
				if err := <-written; err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestSharedPeerVisitorRetirementJoinsCapacityCallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		life, cancel := context.WithCancel(t.Context())
		defer cancel()
		entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
		vctx, vcancel := context.WithCancel(life)
		v := &ingressPeerVisitor{ctx: vctx, cancel: vcancel, capacity: tunnel.NewRetainedCapacity(vctx, func(ctx context.Context) error {
			close(entered)
			<-ctx.Done()
			close(canceled)
			<-release
			return context.Cause(ctx)
		})}
		sctx, scancel := context.WithCancel(life)
		defer scancel()
		var siblingCalls atomic.Int32
		sibling := &ingressPeerVisitor{ctx: sctx, cancel: scancel, capacity: tunnel.NewRetainedCapacity(sctx, func(context.Context) error { siblingCalls.Add(1); return nil })}
		p := &ingressPeer{ctx: life, gate: make(chan struct{}, 1), visitors: map[string]*ingressPeerVisitor{"first": v, "sibling": sibling}}
		p.visitorWork.Add(1)
		request := func(id string) error {
			return p.controlRequest(life, tunnelv1.PeerControlMessage{Kind: tunnelv1.PeerControlCapacity, VisitorConnectionID: id})
		}
		callback := make(chan error, 1)
		go func() { callback <- request("first") }()
		<-entered
		retired := make(chan struct{})
		go func() { p.releaseVisitor("first", v); close(retired) }()
		<-canceled
		synctest.Wait()
		select {
		case <-retired:
			t.Fatal("retirement returned before capacity callback cleanup")
		default:
		}
		if err := request("first"); err == nil {
			t.Fatal("retiring visitor admitted another callback")
		}
		for range 2 {
			if err := request("sibling"); err != nil {
				t.Fatal("retiring visitor blocked sibling admission", err)
			}
		}
		if siblingCalls.Load() != 1 {
			t.Fatal("sibling capacity was charged more than once")
		}
		close(release)
		<-retired
		if err := <-callback; !errors.Is(err, context.Canceled) {
			t.Fatal("capacity callback lost cancellation", err)
		}
		p.visitorWork.Wait()
	})
}

func TestSharedPeerCleanupRetainsPhysicalCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p := &ingressPeer{ctx: ctx}
	p.cleanup.Record(p.ctx, context.Canceled)
	if err := p.cleanup.Err(); err != nil {
		t.Fatal("routine cancellation became physical cleanup", err)
	}
	physical := &muxsession.QUICTransportCloseError{Err: context.Canceled}
	p.recordRepairCleanup(&tunnel.SessionCleanupError{Err: errors.Join(context.Canceled, physical)})
	if err := p.cleanup.Err(); !errors.Is(err, physical) {
		t.Fatal("cancellation hid the physical close failure", err)
	}
}
