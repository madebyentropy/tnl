package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestForwardingOwnerJoinsPacketCloseAndLifetimeCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	diagnostic := &ForwardingError{cleanup: errors.Join(context.Canceled, io.ErrClosedPipe)}
	err := diagnostic.finish(net.ErrClosed)
	if forwardingOwnerError(ctx, err) != err {
		t.Fatal("live owner lost the forwarding failure")
	}
	cancel()
	if got := forwardingOwnerError(ctx, err); got != nil {
		t.Fatal("packet closure plus lifetime cancellation failed shutdown", got)
	}
	fault := errors.New("independent failure")
	for _, failure := range []error{
		(&ForwardingError{cleanup: context.Canceled}).finish(errors.Join(net.ErrClosed, fault)),
		(&ForwardingError{cleanup: errors.Join(context.Canceled, fault)}).finish(net.ErrClosed),
		(&ForwardingError{cleanup: context.Canceled}).finish(&muxsession.QUICTransportCloseError{Err: net.ErrClosed}),
	} {
		if forwardingOwnerError(ctx, failure) != failure {
			t.Fatal("shutdown discarded a forwarding diagnostic")
		}
	}
}

func TestForwardingAcceptSetupRetainsShutdownFailures(t *testing.T) {
	copyFailure := errors.New("copy failed during shutdown")
	resetFailure := errors.New("reset failed during shutdown")
	incomingFailure := errors.New("incoming close failed during shutdown")
	publisherFailure := errors.New("publisher close failed during shutdown")
	sessionFailure := errors.New("session close failed during shutdown")
	acceptFailure := errors.New("pending accept failed during shutdown")
	for _, test := range []struct {
		name                                      string
		copy, reset, incoming, publisher, session error
		accept                                    error
		want                                      []error
	}{
		{name: "clean cancellation"},
		{name: "session close", session: sessionFailure, want: []error{sessionFailure}},
		{name: "pending accept", accept: acceptFailure, want: []error{acceptFailure}},
		{name: "independent failures", copy: copyFailure, reset: resetFailure, incoming: incomingFailure, publisher: publisherFailure,
			session: sessionFailure, accept: acceptFailure, want: []error{copyFailure, resetFailure, incomingFailure, publisherFailure, sessionFailure, acceptFailure}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newServicePeerCleanupFixture(t)
			var opening, control bytes.Buffer
			if _, err := tunnelv1.WriteServiceOpening(&opening, f.request.Header); err != nil {
				t.Fatal(err)
			}
			if err := tunnelv1.WriteControl(&control, tunnelv1.Message{Type: tunnelv1.Hello, ProtocolVersion: tunnelv1.Version,
				Role: tunnelv1.Ingress, Credential: strings.Repeat("s", 32)}); err != nil {
				t.Fatal(err)
			}
			f.incoming.prefix = bytes.NewReader(opening.Bytes())
			f.incoming.readErr = errors.Join(context.Canceled, test.copy)
			f.incoming.resetErr = errors.Join(context.Canceled, test.reset)
			f.incoming.closeErr = errors.Join(context.Canceled, test.incoming)
			f.publisher.closeErr = errors.Join(context.Canceled, test.publisher)
			resetStarted, resetFinish := make(chan struct{}), make(chan struct{})
			unblockReset := sync.OnceFunc(func() { close(resetFinish) })
			f.incoming.resetWait = func() { close(resetStarted); <-resetFinish }
			copied := make(chan struct{})
			f.acceptor.observer = &servicePeerCopyObserver{copied: copied}
			reports := make(chan error, 8)
			f.acceptor.report = func(err error) { reports <- err }
			closeGate := make(chan struct{})
			unblockClose := sync.OnceFunc(func() { close(closeGate) })
			transport := &forwardingShutdownSession{
				forwardingTestSession: newForwardingTestSession(newServicePeerFaultStream(control.Bytes()), f.incoming),
				closeErr:              errors.Join(context.Canceled, test.session),
				acceptErr:             test.accept,
				beforeClose: func() {
					// let cancellation enter the forwarding interrupt before the
					// owner closes the transport and wakes its remaining readers.
					select {
					case <-resetStarted:
					case <-closeGate:
					}
				},
			}
			authenticated := make(chan struct{})
			done := relayWorker(t, f.cancel, func() error {
				return f.acceptor.AcceptSetup(f.ctx, t.Context(), transport, func() { close(authenticated) })
			})
			t.Cleanup(unblockClose)
			t.Cleanup(unblockReset)
			relayAwait(t, authenticated)
			relayAwait(t, f.incoming.readStarted)
			relayAwait(t, f.publisher.readStarted)
			f.cancel()
			relayAwait(t, resetStarted)
			relayAwait(t, copied)
			select {
			case err := <-done:
				t.Fatal("owner returned before joining the forwarding interrupt", err)
			default:
			}
			unblockReset()
			err := relayAwait(t, done)
			if len(test.want) == 0 && err != nil {
				t.Fatal("normal owner cancellation was not silent", err)
			}
			for _, want := range test.want {
				if !errors.Is(err, want) {
					t.Fatalf("owner result %v lost %v", err, want)
				}
			}
			if len(reports) != 0 {
				t.Fatal("shutdown result was also reported as a live forwarding failure")
			}
			if _, streams := f.acceptor.registry.Load(); streams != 0 {
				t.Fatal("owner returned with a publisher stream still tracked", streams)
			}
		})
	}
}

type forwardingShutdownSession struct {
	*forwardingTestSession
	beforeClose func()
	closeErr    error
	acceptErr   error
}

func (s *forwardingShutdownSession) AcceptStream(ctx context.Context) (muxsession.Stream, error) {
	stream, err := s.forwardingTestSession.AcceptStream(ctx)
	if err != nil && s.acceptErr != nil {
		err = errors.Join(err, s.acceptErr)
	}
	return stream, err
}

func (s *forwardingShutdownSession) Close() error {
	s.beforeClose()
	return errors.Join(s.forwardingTestSession.Close(), s.closeErr)
}
