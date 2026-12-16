package peer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
)

func deliveryTestStreams(t *testing.T, ctx context.Context, p *sessionTestPair) [2]muxsession.Stream {
	t.Helper()
	var streams [2]muxsession.Stream
	var err error
	streams[0], err = p.sessions[0].OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = streams[0].Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	streams[1], err = p.sessions[1].AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var intro [1]byte
	if _, err = io.ReadFull(streams[1], intro[:]); err != nil {
		t.Fatal(err)
	}
	return streams
}

func deliveryTestConns(t *testing.T, ctx context.Context, p *sessionTestPair) [2]*DeliveryConn {
	t.Helper()
	data, finish := deliveryTestStreams(t, ctx, p), deliveryTestStreams(t, ctx, p)
	var connections [2]*DeliveryConn
	for side := range connections {
		var err error
		connections[side], err = NewDeliveryConn(ctx, data[side], finish[side], side == 1, p.packets[side].DeliveryDrainTimeout())
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, c := range connections {
			_ = c.Close()
		}
	})
	return connections
}

func TestPeerDeliveryHalfCloseFinalBytesAndSiblingIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p := newSessionTestPair(t, ctx, 8)
	first := deliveryTestConns(t, ctx, p)
	sibling := deliveryTestConns(t, ctx, p)
	if err := first[0].CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(first[1]); err != nil || len(got) != 0 {
		t.Fatal("lost ingress half-close", len(got), err)
	}
	final := bytes.Repeat([]byte("final bytes\n"), 32768)
	published := make(chan error, 1)
	go func() {
		_, err := first[1].Write(final)
		if err == nil {
			err = first[1].Close()
		}
		published <- err
	}()
	got, err := io.ReadAll(first[0])
	if err != nil || !bytes.Equal(got, final) {
		t.Fatal("full close lost final bytes", len(got), err)
	}
	select {
	case err := <-published:
		if err != nil {
			t.Fatal("publisher completion failed", err)
		}
	case <-ctx.Done():
		t.Fatal("publisher did not receive consumption acknowledgment")
	}
	if err := first[0].Close(); err != nil {
		t.Fatal(err)
	}
	for side := range 2 {
		if _, err := io.WriteString(sibling[side], "sibling"); err != nil {
			t.Fatal(err)
		}
		var got [7]byte
		if _, err := io.ReadFull(sibling[1-side], got[:]); err != nil || string(got[:]) != "sibling" {
			t.Fatal("closing visitor damaged sibling", err)
		}
	}
	select {
	case <-p.sessions[0].Done():
		t.Fatal("visitor close retired shared peer")
	default:
	}
}

func TestPeerDeliveryCancellationUnblocksOnlyItsVisitor(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p := newSessionTestPair(t, ctx, 8)
	life, stop := context.WithCancel(ctx)
	first := deliveryTestConns(t, life, p)
	sibling := deliveryTestConns(t, ctx, p)
	result := make(chan error, 1)
	go func() { var b [1]byte; _, err := first[0].Read(b[:]); result <- err }()
	stop()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("cancellation did not interrupt read")
		}
	case <-ctx.Done():
		t.Fatal("cancelled visitor reader stayed blocked")
	}
	_ = first[0].Close()
	_ = first[1].Close()
	if _, err := io.WriteString(sibling[0], "ok"); err != nil {
		t.Fatal(err)
	}
	var b [2]byte
	if _, err := io.ReadFull(sibling[1], b[:]); err != nil || string(b[:]) != "ok" {
		t.Fatal("cancelled sibling damaged peer", err)
	}
}

type deliveryReadObserver struct {
	muxsession.Stream
	entered, returned chan struct{}
	once              sync.Once
}

func (s *deliveryReadObserver) Read(b []byte) (int, error) {
	first := false
	s.once.Do(func() { first = true; close(s.entered) })
	if first {
		defer close(s.returned)
	}
	return s.Stream.Read(b)
}

func TestPeerDeliveryCloseJoinsBlockedReaderWithLiveParent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p := newSessionTestPair(t, ctx, 8)
	data, finish := deliveryTestStreams(t, ctx, p), deliveryTestStreams(t, ctx, p)
	reader := &deliveryReadObserver{Stream: data[0], entered: make(chan struct{}), returned: make(chan struct{})}
	first, err := NewDeliveryConn(ctx, reader, finish[0], false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	sibling := deliveryTestConns(t, ctx, p)
	readDone := make(chan error, 1)
	go func() { var b [1]byte; _, err := first.Read(b[:]); readDone <- err }()
	<-reader.entered
	closed := make(chan error, 1)
	go func() { closed <- first.Close() }()
	select {
	case err := <-closed:
		if err == nil {
			t.Error("idle publisher completed delivery without its final bytes")
		}
	case <-time.After(3 * time.Second):
		t.Error("close waited for parent cancellation behind the reader")
		cancel()
		<-closed
	}
	if ctx.Err() != nil {
		t.Fatal("close required parent cancellation", ctx.Err())
	}
	select {
	case <-reader.returned:
	default:
		t.Error("close did not join the blocked stream read")
	}
	select {
	case <-first.ackDone:
	default:
		t.Error("close did not join the acknowledgment worker")
	}
	if err := <-readDone; err == nil || errors.Is(err, io.EOF) {
		t.Fatal("idle reader was not interrupted", err)
	}
	for side := range 2 {
		if _, err := io.WriteString(sibling[side], "still live"); err != nil {
			t.Fatal(err)
		}
		var got [10]byte
		if _, err := io.ReadFull(sibling[1-side], got[:]); err != nil || string(got[:]) != "still live" {
			t.Fatal("close interrupted sibling on the same QUIC session", err)
		}
		select {
		case <-p.sessions[side].Done():
			t.Fatal("visitor close retired shared peer")
		default:
		}
	}
}

type deliveryCleanupStream struct {
	net.Conn
	resetErr, closeErr, readErr error
	resetEntered, readEntered   chan struct{}
	resetRelease, readRelease   <-chan struct{}
	resetOnce                   sync.Once
	resets                      atomic.Int32
}

func (s *deliveryCleanupStream) CloseWrite() error { return nil }
func (s *deliveryCleanupStream) Close() error      { return errors.Join(s.Conn.Close(), s.closeErr) }

// let the owned interruption win the deadline race so its join is observable.
func (s *deliveryCleanupStream) SetReadDeadline(time.Time) error { return nil }

func (s *deliveryCleanupStream) Reset(uint32) error {
	s.resets.Add(1)
	err := s.Conn.Close()
	s.resetOnce.Do(func() {
		if s.resetEntered != nil {
			close(s.resetEntered)
			<-s.resetRelease
		}
	})
	return errors.Join(err, s.resetErr)
}
func (s *deliveryCleanupStream) Read(b []byte) (int, error) {
	n, err := s.Conn.Read(b)
	if s.readEntered != nil {
		close(s.readEntered)
		<-s.readRelease
	}
	if s.readErr == nil {
		return n, err
	}
	return n, errors.Join(err, s.readErr)
}

func testDeliveryCloseJoinsInterruption(t *testing.T, newConn func(context.Context, muxsession.Stream, muxsession.Stream) (io.Closer, error)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		data, otherData := net.Pipe()
		defer otherData.Close()
		finish, otherFinish := net.Pipe()
		defer otherFinish.Close()
		dataErr, finishErr, ackErr := errors.New("data reset failed"), errors.New("finish reset failed"), errors.New("acknowledgment read failed")
		resetEntered, resetRelease := make(chan struct{}), make(chan struct{})
		ackEntered, ackRelease := make(chan struct{}), make(chan struct{})
		connection, err := newConn(ctx,
			&deliveryCleanupStream{Conn: data, resetErr: errors.Join(context.Canceled, dataErr), resetEntered: resetEntered, resetRelease: resetRelease},
			&deliveryCleanupStream{Conn: finish, resetErr: errors.Join(context.Canceled, finishErr), readErr: errors.Join(context.Canceled, ackErr), readEntered: ackEntered, readRelease: ackRelease})
		if err != nil {
			t.Fatal(err)
		}
		closed := make(chan struct{})
		var closeErr error
		start := time.Now()
		go func() { closeErr = connection.Close(); close(closed) }()
		<-resetEntered
		synctest.Wait()
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Error("close did not interrupt at its drain deadline", elapsed)
		}
		select {
		case <-closed:
			t.Error("close returned before its interruption joined", closeErr)
		default:
		}
		close(resetRelease)
		<-ackEntered
		synctest.Wait()
		select {
		case <-closed:
			t.Error("close returned before its acknowledgment worker joined", closeErr)
		default:
		}
		close(ackRelease)
		<-closed
		for _, want := range []error{context.DeadlineExceeded, dataErr, finishErr, ackErr} {
			if !errors.Is(closeErr, want) {
				t.Errorf("close lost %v: %v", want, closeErr)
			}
		}
		if ctx.Err() != nil {
			t.Error("close canceled its parent", ctx.Err())
		}
		if repeated := connection.Close(); repeated != closeErr {
			t.Error("repeated close changed its result", repeated)
		}
	})
}

func TestPeerDeliveryCloseJoinsDeadlineInterruptionAndAcknowledgment(t *testing.T) {
	testDeliveryCloseJoinsInterruption(t, func(ctx context.Context, data, finish muxsession.Stream) (io.Closer, error) {
		return NewDeliveryConn(ctx, data, finish, false, 0)
	})
}

func TestPeerDeliveryGracefulCloseRetainsIndependentCleanupFailures(t *testing.T) {
	data, otherData := net.Pipe()
	defer otherData.Close()
	finish, otherFinish := net.Pipe()
	_ = otherFinish.Close()
	dataErr, finishErr := errors.New("data close failed"), errors.New("finish close failed")
	connection, err := NewDeliveryConn(t.Context(),
		&deliveryCleanupStream{Conn: data, closeErr: errors.Join(context.Canceled, dataErr)},
		&deliveryCleanupStream{Conn: finish, closeErr: errors.Join(context.Canceled, finishErr)}, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := connection.Close(); !errors.Is(err, dataErr) || !errors.Is(err, finishErr) {
		t.Fatal("graceful close lost independent cleanup failures", err)
	}
}

func TestPeerDeliveryPublisherHalfCloseKeepsVisitorWritesLive(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p := newSessionTestPair(t, ctx, 4)
	connections := deliveryTestConns(t, ctx, p)
	if _, err := io.WriteString(connections[1], "response"); err != nil {
		t.Fatal(err)
	}
	if err := connections[1].CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(connections[0]); err != nil || string(got) != "response" {
		t.Fatal("publisher half-close dropped its response", string(got), err)
	}
	if _, err := io.WriteString(connections[0], "after half-close"); err != nil {
		t.Fatal("publisher half-close stopped visitor writes", err)
	}
	if err := connections[0].CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(connections[1]); err != nil || string(got) != "after half-close" {
		t.Fatal("publisher half-close dropped visitor bytes", string(got), err)
	}
}

func TestPeerDeliveryFullCloseDoesNotWaitForVisitorTCPFIN(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p := newSessionTestPair(t, ctx, 4)
	connections := deliveryTestConns(t, ctx, p)
	result := make(chan error, 1)
	go func() {
		_, err := io.WriteString(connections[1], "complete response")
		result <- errors.Join(err, connections[1].Close())
	}()
	if got, err := io.ReadAll(connections[0]); err != nil || string(got) != "complete response" {
		t.Fatal("publisher full close dropped its response", string(got), err)
	}
	if err := <-result; err != nil {
		t.Fatal("publisher waited for visitor TCP FIN", err)
	}
	if err := connections[0].Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPeerDeliveryRecoveryDrainCannotExtendAuthority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		data, otherData := net.Pipe()
		defer otherData.Close()
		finish, otherFinish := net.Pipe()
		defer otherFinish.Close()
		failure := errors.New("delivery reset cleanup failed")
		payload := &deliveryCleanupStream{Conn: data, resetErr: failure}
		ack := &deliveryCleanupStream{Conn: finish}
		connection, err := NewDeliveryConn(ctx, payload, ack, true, 7*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		err = connection.Close()
		if time.Since(started) != 200*time.Millisecond || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, failure) {
			t.Fatal("recovery extended authority or discarded reset cleanup", time.Since(started), err)
		}
		if payload.resets.Load() != 1 || ack.resets.Load() != 1 {
			t.Fatal("authority and drain competed to reset the same streams", payload.resets.Load(), ack.resets.Load())
		}
	})
}

type deliveryDeadlineStream struct{ *deliveryCleanupStream }

func (s deliveryDeadlineStream) SetReadDeadline(until time.Time) error {
	return s.Conn.SetReadDeadline(until)
}

func TestPeerDeliveryCompletionKeepsCallerReadDeadline(t *testing.T) {
	for _, deadline := range []string{"read", "both"} {
		t.Run(deadline, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				data, otherData := net.Pipe()
				defer otherData.Close()
				finish, otherFinish := net.Pipe()
				defer otherFinish.Close()
				connection, err := NewDeliveryConn(t.Context(),
					deliveryDeadlineStream{&deliveryCleanupStream{Conn: data}},
					deliveryDeadlineStream{&deliveryCleanupStream{Conn: finish}}, true, 7*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				if deadline == "both" {
					err = connection.SetDeadline(time.Now())
				} else {
					err = connection.SetReadDeadline(time.Now())
				}
				if err != nil {
					t.Fatal(err)
				}
				// TLS close-notify may update the write deadline. it must not
				// revive completion reads fenced by a request-policy change.
				_ = connection.SetWriteDeadline(time.Now().Add(5 * time.Second))
				started := time.Now()
				err = connection.Close()
				if time.Since(started) != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal("completion extended the caller's expired read deadline", time.Since(started), err)
				}
			})
		})
	}
}
