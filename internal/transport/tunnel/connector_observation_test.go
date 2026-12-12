package tunnel

import (
	"context"
	"encoding/binary"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func connectorObservationFixture() tunnelv1.NetworkPathObservation {
	scope := permissionControlScope()
	return tunnelv1.NetworkPathObservation{Version: 1, Number: 1, AccessPath: "connector", ServiceID: scope.ServiceID,
		ServiceRunID: scope.ServiceRunID, PeerID: scope.PairID, BindingGeneration: 1, Delivery: "direct", ObservedAt: time.Now()}
}

func TestConnectorObservationFallbackSendsNothing(t *testing.T) {
	// nil sessions prove the revision-2 branch performs no stream operation.
	if err := SendConnectorObservations(t.Context(), nil, muxsession.ALPN, nil); err != nil {
		t.Fatal(err)
	}
	if err := ReceiveConnectorObservations(t.Context(), nil, muxsession.ALPN, nil); err != nil {
		t.Fatal(err)
	}
}

func TestConnectorObservationFailureLeavesPermissionAndApplicationTraffic(t *testing.T) {
	for _, broken := range []string{"malformed", "oversized", "reset"} {
		t.Run(broken, func(t *testing.T) {
			client, server := realTunnelPair(t, "quic")
			writer, control := permissionControlPair(t, client.transport, server.transport)
			ctx, cancel := context.WithCancel(tunnelContext(t))
			defer cancel()
			var gate ControlDelivery
			controlDone := tunnelWorker(t, cancel, func() error {
				return servePermissionTestControl(ctx, control, func(u tunnelv1.ConnectorPermissionUpdate, r *ConnectorPermissionResponder) {
					_ = r.Respond(ctx, u, true)
				}, func(tunnelv1.ConnectorVisitorCompletion) {}, func() { t.Error("diagnostic failure reached permission owner") }, &gate)
			})
			observed := make(chan tunnelv1.NetworkPathObservation, 1)
			receiver := tunnelWorker(t, cancel, func() error {
				return ReceiveConnectorObservations(ctx, server.transport, tunnelv1.ConnectorObservationALPN, func(o tunnelv1.NetworkPathObservation) { observed <- o })
			})
			diagnostic, err := client.transport.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var marker [1]byte
			if _, err := io.ReadFull(diagnostic, marker[:]); err != nil || marker[0] != 1 {
				t.Fatal(marker, err)
			}
			switch broken {
			case "malformed":
				_, err = diagnostic.Write(append(binary.BigEndian.AppendUint32(nil, 2), '{', '}'))
				if err == nil {
					err = tunnelv1.WriteNetworkPathObservation(diagnostic, connectorObservationFixture())
				}
				if err != nil {
					t.Fatal(err)
				}
				if got := await(t, observed); got.Delivery != "direct" {
					t.Fatal("malformed frame lost following observation", got)
				}
			case "oversized":
				_, _ = diagnostic.Write(binary.BigEndian.AppendUint32(nil, tunnelv1.MaxNetworkPathObservationBytes+1))
				if err := await(t, receiver); err == nil {
					t.Fatal("accepted oversized observation")
				}
				receiver = nil
			case "reset":
				_ = diagnostic.Reset(0)
				_ = await(t, receiver)
				receiver = nil
			}
			for i := range 2 {
				u := connectorPermissionFixture()
				u.VisitorConnectionID = "vc_" + strings.Repeat(string(rune('A'+i)), 22)
				if err := writer.Renew(ctx, u); err != nil {
					t.Fatal("diagnostics damaged permission renewal", err)
				}
			}
			app, err := client.transport.OpenStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer app.Close()
			if _, err := app.Write([]byte("application")); err != nil {
				t.Fatal(err)
			}
			remote, err := server.transport.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer remote.Close()
			var got [11]byte
			if _, err := io.ReadFull(remote, got[:]); err != nil || string(got[:]) != "application" {
				t.Fatal("diagnostics damaged application stream", err)
			}
			cancel()
			if receiver != nil {
				_ = await(t, receiver)
			}
			_ = await(t, controlDone)
		})
	}
}

func TestConnectorObservationSenderAndReceiverJoinIndependently(t *testing.T) {
	client, server := newMemoryPair(t)
	ctx, cancel := context.WithCancel(tunnelContext(t))
	defer cancel()
	observed := make(chan tunnelv1.NetworkPathObservation, 1)
	receiver := tunnelWorker(t, cancel, func() error {
		return ReceiveConnectorObservations(ctx, server, tunnelv1.ConnectorObservationALPN, func(o tunnelv1.NetworkPathObservation) { observed <- o })
	})
	sender := tunnelWorker(t, cancel, func() error {
		return SendConnectorObservations(ctx, client, tunnelv1.ConnectorObservationALPN, connectorObservationFixture)
	})
	if got := await(t, observed); got.Number != 1 || got.AccessPath != "connector" {
		t.Fatal(got)
	}
	cancel()
	_ = await(t, sender)
	_ = await(t, receiver)
}
