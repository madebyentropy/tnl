package service

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestConnectorTerminalAbortActiveTLSWithoutPriorStreamClose(t *testing.T) {
	testConnectorTerminalAbortTLS(t, true)
}

func TestConnectorTerminalAbortImmediatelyAfterHandshake(t *testing.T) {
	testConnectorTerminalAbortTLS(t, false)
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
