package service

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

type protectVisitor func(context.Context) (func(), error)

func (f protectVisitor) Acquire(ctx context.Context) (func(), error) { return f(ctx) }

func TestPublicVisitorDrainWhileProtectingTask(t *testing.T) {
	for _, protocol := range []config.ProtocolName{config.ProtocolTCP, config.ProtocolHTTP} {
		t.Run(string(protocol), func(t *testing.T) {
			_, bound, ref, _ := privateFixture(t, "127.0.0.1:1")
			header := privateHeader(t, ref)
			bound.prepared.managedProtocol = protocol
			if protocol == config.ProtocolHTTP {
				header.PublicService.DestinationPort = 443
			}
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			released, rejected := false, false
			bound.protection = protectVisitor(func(context.Context) (func(), error) {
				if err := bound.startDrain(time.Now().Add(time.Minute)); err != nil {
					t.Fatal(err)
				}
				return func() { released = true }, nil
			})
			serve, err := bound.admitPublicVisitor(t.Context(), ref, header, publicVisitorDelivery{
				connection: server,
				accept:     func() error { t.Fatal("accepted during drain"); return nil },
				reject:     func(tunnelv1.ErrorCode) error { rejected = true; return nil },
			})
			if err != nil || serve == nil || rejected {
				t.Fatal("relay reader did not delegate protection to a reserved worker", err)
			}
			if err := serve(); err != nil || !rejected || !released {
				t.Fatal("stale admission or leaked protection", err, rejected, released)
			}
			if err := bound.joinDrain(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPublicVisitorLocalResetKeepsPhysicalCleanupDistinct(t *testing.T) {
	for _, reset := range []error{&yamux.StreamError{ErrorCode: 17}, &quic.StreamError{ErrorCode: 17}} {
		if !publicVisitorRoutineError(reset) || httpAdmissionRoutineError(reset) {
			t.Fatal("public stream reset changed required-operation classification", reset)
		}
		physical := &muxsession.QUICTransportCloseError{Err: reset}
		if publicVisitorRoutineError(errors.Join(context.Canceled, physical)) {
			t.Fatal("local stream reset hid a physical cleanup marker")
		}
		independent := errors.New("independent public stream cleanup")
		if publicVisitorRoutineError(errors.Join(reset, independent)) {
			t.Fatal("local stream reset hid independent cleanup")
		}
	}
}

func TestPublicVisitorRetirementJoinsAndRetainsCleanup(t *testing.T) {
	for _, protocol := range []config.ProtocolName{config.ProtocolTCP, config.ProtocolHTTP} {
		for _, mode := range []string{"routine", "physical-failure", "physical-marker", "canceled", "capacity-denial", "capacity-cleanup"} {
			if protocol != config.ProtocolHTTP && (mode == "capacity-denial" || mode == "capacity-cleanup") {
				continue
			}
			t.Run(string(protocol)+"/"+mode, func(t *testing.T) {
				testPublicVisitorRetirement(t, protocol, mode, false)
			})
		}
	}
}

func testPublicVisitorRetirement(t *testing.T, protocol config.ProtocolName, mode string, sharedPeer bool) {
	t.Helper()
	var p *publicPeer
	var bound *Bound
	var header tunnelv1.ServiceForwardingHeader
	if sharedPeer {
		p, header = newPublicPeerCleanupOwner(t)
		bound = p.bound
	} else {
		var ref tunnelv1.ServicePublisherConnectionRef
		_, bound, ref, _ = privateFixture(t, "127.0.0.1:1")
		header = privateHeader(t, ref)
	}
	bound.prepared.managedProtocol = protocol
	if protocol == config.ProtocolHTTP {
		header.PublicService.DestinationPort = 443
	}
	dataClient, dataServer := net.Pipe()
	defer dataClient.Close()
	var physicalErr, capacityErr error
	if mode == "physical-failure" || mode == "canceled" {
		physicalErr = errors.New("visitor physical close failed")
	} else if mode == "physical-marker" {
		physicalErr = &muxsession.QUICTransportCloseError{Err: context.Canceled}
	}
	physical, unblock := blockedHTTPAdmissionTestConn(dataServer, nil)
	defer unblock()
	if physicalErr != nil {
		physical.closeErr = errors.Join(context.Canceled, physicalErr)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var v *publicPeerVisitor
	var finishClient net.Conn
	var join func() error
	if sharedPeer {
		var finishServer net.Conn
		finishClient, finishServer = net.Pipe()
		defer finishClient.Close()
		v = &publicPeerVisitor{data: &publicPeerCleanupStream{Conn: physical}, finish: &publicPeerCleanupStream{Conn: finishServer},
			header: header, ready: make(chan struct{}), until: time.Now().Add(time.Minute)}
		close(v.ready)
		p.visitors[header.VisitorConnectionID] = v
		startPublicPeerCleanupWorker(t, p, func() { p.serveVisitor(header.VisitorConnectionID, v) })
		for _, client := range []net.Conn{dataClient, finishClient} {
			_ = client.SetDeadline(time.Now().Add(3 * time.Second))
			if frame, err := tunnelv1.ReadReturnFrame(client); err != nil || frame.Kind != tunnelv1.ReturnAccepted {
				t.Fatal("visitor was not accepted before cleanup", frame, err)
			}
		}
		join = func() error { claimedAwait(t, p.done); return p.Close() }
	} else {
		serve, err := bound.admitPublicVisitor(ctx, tunnel.ServiceForwardingRef(header), header, publicVisitorDelivery{
			connection: &publicPeerCleanupStream{Conn: physical},
			accept:     func() error { return nil },
			reject:     func(code tunnelv1.ErrorCode) error { t.Error("unexpected rejection", code); return nil },
		})
		if err != nil || serve == nil {
			t.Fatal("visitor was not admitted before cleanup", err)
		}
		done := make(chan error, 1)
		go func() { done <- serve() }()
		join = func() error { return claimedAwait(t, done) }
	}
	var capacityDone chan error
	var finishCapacity func()
	if mode == "capacity-denial" || mode == "capacity-cleanup" {
		bound.mu.Lock()
		var admission *httpAdmission
		for _, owned := range bound.active {
			admission = owned.http
		}
		bound.mu.Unlock()
		if admission == nil {
			t.Fatal("missing owned HTTP admission")
		}
		if err := admission.verifySource(netip.MustParseAddr(header.SourceIP)); err != nil {
			t.Fatal(err)
		}
		entered, released := make(chan struct{}), make(chan struct{})
		finishCapacity = sync.OnceFunc(func() { close(released) })
		defer finishCapacity()
		decision := error(&tunnel.ProtocolError{Code: tunnelv1.CapacityExceeded})
		if mode == "capacity-cleanup" {
			capacityErr = errors.New("capacity exchange cleanup failed")
			decision = errors.Join(context.Canceled, decision, capacityErr)
		}
		capacityDone = make(chan error, 1)
		go func() {
			capacityDone <- admission.reserveCapacity(t.Context(), func(context.Context) error {
				close(entered)
				<-released
				return decision
			})
		}()
		claimedAwait(t, entered)
	}
	// EOF before metadata is an ordinary visitor failure, not cleanup.
	_ = dataClient.Close()
	if finishClient != nil {
		_ = finishClient.Close()
	}
	if mode == "canceled" {
		cancel()
		if p != nil {
			p.cancel()
		}
	}
	claimedAwait(t, physical.entered)
	bound.mu.Lock()
	charged := bound.reservedStreams + bound.httpPending
	bound.mu.Unlock()
	if charged != 1 {
		t.Error("visitor returned capacity before physical close joined", charged)
	}
	if p != nil {
		p.mu.Lock()
		retained := p.visitors[header.VisitorConnectionID] == v
		p.mu.Unlock()
		if !retained {
			t.Error("visitor returned peer capacity before physical close joined")
		}
	}
	unblock()
	if finishCapacity != nil {
		bound.mu.Lock()
		charged = bound.reservedStreams
		bound.mu.Unlock()
		if charged != 1 {
			t.Error("visitor returned capacity before its capacity exchange joined", charged)
		}
		finishCapacity()
		claimedAwait(t, capacityDone)
	}
	result := join()
	for _, want := range []error{physicalErr, capacityErr} {
		if want != nil && !errors.Is(result, want) {
			t.Error("retirement lost independent visitor cleanup", want, result)
		}
	}
	if physicalErr == nil && capacityErr == nil && !httpAdmissionRoutineError(result) {
		t.Error("routine visitor failure became cleanup", result)
	}
	if p != nil && physicalErr == nil && capacityErr == nil && result != nil {
		t.Error("routine visitor failure escaped peer cleanup", result)
	}
	if errors.Is(result, ErrPrivateStream) {
		t.Error("application failure was recorded as physical cleanup", result)
	}
	bound.mu.Lock()
	charged = bound.reservedStreams + bound.httpPending
	active := len(bound.active)
	bound.mu.Unlock()
	if charged != 0 || active != 0 || physical.closes.Load() != 1 {
		t.Fatal("joined visitor did not return its exact resources", charged, active, physical.closes.Load())
	}
	if p != nil && len(p.visitors) != 0 {
		t.Fatal("joined visitor retained its peer slot")
	}
}

func TestPublicVisitorFailedAcceptanceClosesBeforeReturningCredit(t *testing.T) {
	for _, protocol := range []config.ProtocolName{config.ProtocolTCP, config.ProtocolHTTP} {
		t.Run(string(protocol), func(t *testing.T) {
			_, bound, ref, _ := privateFixture(t, "127.0.0.1:1")
			bound.prepared.managedProtocol = protocol
			header := privateHeader(t, ref)
			if protocol == config.ProtocolHTTP {
				header.PublicService.DestinationPort = 443
			}
			client, server := net.Pipe()
			defer client.Close()
			acceptErr := errors.New("visitor acceptance failed")
			closeErr := &muxsession.QUICTransportCloseError{Err: net.ErrClosed}
			physical, unblock := blockedHTTPAdmissionTestConn(server, closeErr)
			defer unblock()
			done := make(chan error, 1)
			go func() {
				serve, err := bound.admitPublicVisitor(t.Context(), ref, header, publicVisitorDelivery{
					connection: physical, accept: func() error { return acceptErr },
				})
				if serve != nil {
					t.Error("failed acceptance returned a serving worker")
				}
				done <- err
			}()
			claimedAwait(t, physical.entered)
			bound.mu.Lock()
			charged := bound.httpPending + bound.reservedStreams
			bound.mu.Unlock()
			if charged != 1 {
				t.Error("failed acceptance returned unjoined credit", charged)
			}
			unblock()
			if err := claimedAwait(t, done); !errors.Is(err, acceptErr) || !errors.Is(err, closeErr) {
				t.Fatal("failed acceptance lost operation or physical cleanup", err)
			}
			if bound.httpPending+bound.reservedStreams != 0 || len(bound.active) != 0 || physical.closes.Load() != 1 {
				t.Fatal("failed acceptance did not retire its exact charge")
			}
		})
	}
}

func TestPublicVisitorHeaderRequiresExactAssignmentAndDeadline(t *testing.T) {
	_, _, ref, _ := privateFixture(t, "127.0.0.1:1")
	now := time.Now()
	for _, mutation := range []string{"current", "assignment", "expired", "expires-equal", "serving-equal"} {
		t.Run(mutation, func(t *testing.T) {
			h := privateHeader(t, ref)
			switch mutation {
			case "assignment":
				h.ConnectionAssignmentRevision++
			case "expired":
				h.ExpiresAt = now.Add(-time.Second)
			case "expires-equal":
				h.ExpiresAt = now
			case "serving-equal":
				h.ServingUntil = now
			}
			if headerMatches(ref, h, now) != (mutation == "current") {
				t.Fatal("opening lost exact assignment or deadline fence")
			}
		})
	}
}
