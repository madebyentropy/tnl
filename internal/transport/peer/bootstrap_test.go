package peer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	quic "github.com/quic-go/quic-go"
)

func TestPeerBootstrapRejectsUntrustedPublisherBeforeExchange(t *testing.T) {
	for _, failure := range []string{"root", "hostname"} {
		t.Run(failure, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			serverTLS, trust := peerTLS(t)
			if failure == "root" {
				trust.RootCAs = x509.NewCertPool()
			} else {
				trust.ServerName = "another.publisher.test"
			}
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			done := make(chan error, 1)
			exchange := func(io.ReadWriter) error {
				t.Error("untrusted bootstrap reached the binding exchange")
				return nil
			}
			go func() {
				_, err := BootstrapCarrier(ctx, right, serverTLS, true, exchange)
				done <- err
			}()
			connection, err := BootstrapCarrier(ctx, left, trust, false, exchange)
			var verification *tls.CertificateVerificationError
			if connection != nil || !errors.As(err, &verification) {
				t.Fatal("untrusted publisher established a carrier", err)
			}
			_ = left.Close()
			if err := <-done; err == nil {
				t.Fatal("publisher accepted failed authentication")
			}
		})
	}
}

type bootstrapDeadlineGate struct {
	net.Conn
	writing, entered, released chan struct{}
	writeOnce, once            sync.Once
}

func (c *bootstrapDeadlineGate) Write(p []byte) (int, error) {
	c.writeOnce.Do(func() { close(c.writing) })
	return c.Conn.Write(p)
}

func (c *bootstrapDeadlineGate) SetDeadline(until time.Time) error {
	err := c.Conn.SetDeadline(until)
	if !until.After(time.Now()) {
		c.once.Do(func() { close(c.entered); <-c.released })
	}
	return err
}

func TestPeerBootstrapCancellationJoinsDeadlineInterruption(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, trust := peerTLS(t)
		left, right := net.Pipe()
		defer left.Close()
		defer right.Close()
		gate := &bootstrapDeadlineGate{Conn: left, writing: make(chan struct{}), entered: make(chan struct{}), released: make(chan struct{})}
		parent, finish := context.WithTimeout(t.Context(), time.Minute)
		defer finish()
		ctx, cancel := context.WithCancelCause(parent)
		defer cancel(context.Canceled)
		done := make(chan error, 1)
		go func() {
			_, err := BootstrapCarrier(ctx, gate, trust, false, func(io.ReadWriter) error {
				t.Error("blocked bootstrap reached exchange")
				return nil
			})
			done <- err
		}()
		// cancel after the interrupt is installed and before the socket's own
		// deadline can win. either timer winning is valid in production, but
		// this assertion specifically needs the interrupt callback to run.
		<-gate.writing
		cancel(context.DeadlineExceeded)
		<-gate.entered
		synctest.Wait()
		select {
		case err := <-done:
			t.Error("bootstrap returned before interruption joined", err)
		default:
		}
		close(gate.released)
		if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("blocked bootstrap lost its setup deadline", err)
		}
	})
}

func TestPeerBootstrapSetupCancellationRetainsCarrier(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	serverTLS, trust := peerTLS(t)
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	var connections [2]net.Conn
	var workers sync.WaitGroup
	for side := range 2 {
		workers.Go(func() {
			config, outer := trust, left
			if side == 1 {
				config, outer = serverTLS, right
			}
			connection, err := BootstrapCarrier(ctx, outer, config, side == 1, func(io.ReadWriter) error { return nil })
			if err != nil {
				t.Error(err)
			}
			connections[side] = connection
		})
	}
	workers.Wait()
	cancel()
	for side := range 2 {
		if connections[side] == nil {
			t.Fatal("missing bootstrapped carrier")
		}
		if err := connections[side].SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() { _, err := io.WriteString(connections[0], "after setup"); done <- err }()
	var got [11]byte
	if _, err := io.ReadFull(connections[1], got[:]); err != nil || string(got[:]) != "after setup" {
		t.Fatal("setup cancellation retired the carrier", string(got[:]), err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestPeerBootstrapCarrierCloseJoinsWithoutAnotherPacketRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		left, right := net.Pipe()
		defer right.Close()
		independent := errors.New("physical bootstrap carrier close")
		physical := &deliveryCleanupStream{Conn: left, closeErr: errors.Join(context.Canceled, independent)}
		carrier := &StreamCarrier{Conn: &bootstrapCarrierConn{Conn: left, outer: physical}}
		written := make(chan error, 1)
		go func() { _, err := io.WriteString(right, "queued carrier control bytes"); written <- err }()
		synctest.Wait()
		result := carrier.Close()
		if !errors.Is(result, independent) || carrier.Close() != result {
			t.Fatal("carrier close lost its cached physical failure", result)
		}
		if err := <-written; err == nil {
			t.Fatal("retired carrier accepted queued bytes")
		}
	})
}

type terminatingRelay struct {
	muxsession.Session
	recordingDatagrams
	done chan struct{}
	end  error
	send error
}

func (r *terminatingRelay) Done() <-chan struct{} { return r.done }
func (r *terminatingRelay) Err() error            { return r.end }
func (r *terminatingRelay) SendDatagrams(context.Context, [][]byte, muxsession.DatagramCheck) (int, error) {
	close(r.done)
	return 0, r.send
}

type failedLifetimeEnd struct {
	net.Conn
	end, cleanup error
}

func (c *failedLifetimeEnd) CloseWrite() error { return c.end }
func (c *failedLifetimeEnd) Close() error      { return errors.Join(c.Conn.Close(), c.cleanup) }

func TestPeerServiceLifetimeJoinsDatagramShutdown(t *testing.T) {
	idle := &quic.IdleTimeoutError{}
	fault := errors.New("independent failure")
	for _, test := range []struct {
		name               string
		send, end, cleanup error
		want               error
	}{
		{"session timeout", idle, errors.Join(idle), nil, nil},
		{"socket write", errors.Join(idle, fault), idle, nil, fault},
		{"end frame", idle, errors.Join(idle, fault), nil, fault},
		{"independent deadline", idle, context.DeadlineExceeded, nil, context.DeadlineExceeded},
		{"physical close", idle, idle, fault, fault},
	} {
		t.Run(test.name, func(t *testing.T) {
			relay := &terminatingRelay{done: make(chan struct{}), end: idle, send: test.send}
			owner, err := NewSharedSession(t.Context(), relay)
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close()
			binding, _ := sharedBinding(t, 1, RelayA)
			carrier, err := owner.Register(binding, false)
			if err != nil {
				t.Fatal(err)
			}
			left, right := net.Pipe()
			defer right.Close()
			stream := &failedLifetimeEnd{Conn: left, end: test.end, cleanup: test.cleanup}
			path := BindServiceLifetime(carrier, &bootstrapCarrierConn{Conn: left, outer: stream, publisher: true})
			if err := path.Send(t.Context(), signedFrame(t, binding)); err != nil {
				t.Fatal(err)
			}
			<-owner.Done()
			if err := path.Close(); !errors.Is(err, test.want) {
				t.Fatal("wrong lifetime cleanup", err)
			}
			if err := owner.Close(); errors.Is(err, fault) != errors.Is(test.send, fault) || relay.Err() != idle {
				t.Fatal("lost physical write or changed session termination", err, relay.Err())
			}
		})
	}
}
