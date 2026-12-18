package service

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestConnectorTerminalAbortActiveTLSWithoutPriorStreamClose(t *testing.T) {
	testConnectorTerminalAbortTLS(t, true)
}

func TestConnectorTerminalAbortImmediatelyAfterHandshake(t *testing.T) {
	testConnectorTerminalAbortTLS(t, false)
}

func TestConnectorTerminalAbortDuringTLSReadBeforeCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, p, _, opening, _ := connectorPeerFixture(t, "127.0.0.1:1")
		control := newModeledConnectorTerminal(t, p)
		visitor, publisher := net.Pipe()
		defer visitor.Close()
		a, err := p.reserve(ctx, publisher)
		if err != nil {
			t.Fatal(err)
		}
		// pause the terminal worker after it claims the stop. let TLS observe
		// retirement and finish its own cleanup before that worker can cancel.
		abort := a.abort
		var held atomic.Bool
		a.abort = func(cause error) {
			if !held.Swap(true) {
				select {
				case <-a.joined:
				case <-ctx.Done():
				}
			}
			abort(cause)
		}
		forwarded := make(chan error, 1)
		go func() { defer p.workers.Done(); forwarded <- a.forwardPeer() }()
		entry := opening("A")
		if _, err := tunnelv1.WriteConnectorPeerVisitorOpening(visitor, entry, nil); err != nil {
			t.Fatal(err)
		}
		if err := tunnelv1.ReadConnectorPeerVisitorAccepted(visitor, entry.VisitorConnectionID); err != nil {
			t.Fatal(err)
		}
		synctest.Wait() // the server is reading the first TLS record
		control.calls.Go(func() {
			exchange, err := control.writer.Abort(ctx, a.terminalKey)
			if err != nil || !exchange.Matched || !exchange.ObservedWritten || exchange.Result.Outcome != tunnelv1.ConnectorTerminalAccepted {
				t.Error("Abort failed after TLS cleanup", exchange, err)
			}
		})
		if dispatch := <-control.dispatched; dispatch.err != nil {
			t.Fatal(dispatch.err)
		}
		synctest.Wait()
		if _, err := visitor.Write([]byte{22}); err != nil {
			t.Fatal(err)
		}
		if err := <-forwarded; !connectorAbortOnly(err) {
			t.Errorf("TLS cleanup lost the claimed Abort: %v (cause: %v)", err, context.Cause(a.ctx))
		}
		control.calls.Wait()
	})
}

func testConnectorTerminalAbortTLS(t *testing.T, echo bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, p, verification, opening, _ := connectorPeerFixture(t, permissionEchoTarget(t))
	control := newModeledConnectorTerminal(t, p)
	client, server := connectorInnerPair(t, ctx, verification)
	raw, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	entry := opening("A")
	written := make(chan error, 1)
	go func() {
		_, err := tunnelv1.WriteConnectorPeerVisitorOpening(raw, entry, nil)
		written <- err
	}()
	remote, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.reserve(ctx, remote)
	if err != nil {
		t.Fatal(err)
	}
	forwarded := make(chan error, 1)
	go func() { defer p.workers.Done(); forwarded <- a.forwardPeer() }()
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	secured := connectorVisitorTLS(raw, verification, entry.VisitorConnectionID)
	if echo {
		if _, err := io.WriteString(secured, "active"); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, len("active"))
		if _, err := io.ReadFull(secured, reply); err != nil || string(reply) != "active" {
			t.Fatal("real publisher visitor TLS and target were not active", err)
		}
	} else if err := secured.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	// no connector reset, close-notify, or physical close precedes Abort.
	key := tunnelv1.ConnectorVisitorTerminalKey{VisitorConnectionID: entry.VisitorConnectionID, DeliveryGeneration: entry.DeliveryGeneration}
	exchange, err := control.writer.Abort(ctx, key)
	joined := <-forwarded
	if failure := serviceWorkerError(joined, errConnectorAdmissionAbort); failure != nil {
		t.Fatalf("actual publisher Abort retained an independent joined cause: %v (full result: %v)", failure, joined)
	}
	if err != nil || !exchange.Matched || !exchange.ObservedWritten || exchange.Result.Outcome != tunnelv1.ConnectorTerminalAccepted {
		t.Fatal("active publisher Abort did not match its actual joined result", exchange, err)
	}
}
