package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestConnectorResourcesStalledApplicationsPreserveControl(t *testing.T) {
	for _, streams := range []int{1, 4, 72} {
		t.Run(fmt.Sprint(streams), func(t *testing.T) {
			config, err := (ConnectorResources{Streams: streams, ReceiveBytes: int64(streams+3) * (32 << 10)}).QUICConfig()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(tunnelContext(t))
			defer cancel()
			client, server := realTunnelTransportPair(t, ctx, "quic", config)
			writer, control := permissionControlPair(t, client, server, streams)
			var gate ControlDelivery
			served := tunnelWorker(t, cancel, func() error {
				return servePermissionTestControl(ctx, control, func(u tunnelv1.ConnectorPermissionUpdate, responder *ConnectorPermissionResponder) {
					if err := responder.Respond(ctx, u, true); err != nil {
						t.Error(err)
					}
				}, func(tunnelv1.ConnectorVisitorCompletion) {}, func() {}, &gate)
			})
			type writeResult struct {
				bytes int
				err   error
			}
			var raw []muxsession.Stream
			var writes []<-chan writeResult
			payload := bytes.Repeat([]byte{0x16}, 128<<10)
			for index := range streams + 1 {
				sender, receiver := client, server
				if index == streams {
					// the negotiated diagnostic stream opens in the opposite
					// direction and retains no application or permission slot.
					sender, receiver = server, client
				}
				left, err := sender.OpenStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := left.Write([]byte{0x16}); err != nil {
					t.Fatal(err)
				}
				right, err := receiver.AcceptStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, stream := range []muxsession.Stream{left, right} {
					raw = append(raw, stream)
					writes = append(writes, tunnelWorker(t, func() { _ = stream.Reset(0) }, func() writeResult {
						n, err := stream.Write(payload)
						return writeResult{n, err}
					}))
				}
			}
			// neither applications nor diagnostics read. each write must
			// exhaust flow control, leaving unread bytes after its deadline.
			for _, stream := range raw {
				_ = stream.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			}
			for _, write := range writes {
				result := await(t, write)
				var timeout net.Error
				if result.bytes == 0 || result.bytes >= len(payload) || !errors.As(result.err, &timeout) || !timeout.Timeout() {
					t.Fatal("application did not stall with unread data", result)
				}
			}
			if err := writer.Renew(tunnelContext(t), connectorPermissionFixture()); err != nil {
				t.Fatal("unread applications blocked permission renewal", err)
			}
			exchange, err := writer.Complete(tunnelContext(t), tunnelv1.ConnectorVisitorTerminalKey{
				VisitorConnectionID: connectorPermissionFixture().VisitorConnectionID, DeliveryGeneration: 7,
			})
			if err != nil || !exchange.Matched || !exchange.ObservedWritten {
				t.Fatal("unread applications blocked terminal accounting", exchange, err)
			}
			cancel()
			_ = await(t, served)
		})
	}
}

func TestConnectorResourcesBoundPendingRenewalsWithoutClosingControl(t *testing.T) {
	for _, streams := range []int{3, 300} {
		t.Run(fmt.Sprint(streams), func(t *testing.T) {
			client, server := newMemoryPair(t)
			writer, control := permissionControlPair(t, client, server, streams)
			var pending []<-chan error
			var updates []tunnelv1.ConnectorPermissionUpdate
			for index := range streams {
				update := connectorPermissionFixture()
				update.VisitorConnectionID = fmt.Sprintf("vc_%022d", index)
				pending = append(pending, tunnelWorker(t, func() { _ = writer.Close() }, func() error {
					return writer.Renew(tunnelContext(t), update)
				}))
				received, err := tunnelv1.ReadConnectorPermissionUpdate(control)
				if err != nil {
					t.Fatal(err)
				}
				updates = append(updates, received)
			}
			if err := writer.Renew(tunnelContext(t), connectorPermissionFixture()); !errors.Is(err, tunnelv1.ErrConnectorPermissionUpdate) {
				t.Fatal("pending renewals exceeded configured capacity", err)
			}
			for index, update := range updates {
				if err := tunnelv1.WriteConnectorPermissionResult(control, tunnelv1.ConnectorPermissionResult{
					Kind: tunnelv1.ConnectorPermissionAccepted, VisitorConnectionID: update.VisitorConnectionID,
					UpdateNumber: update.UpdateNumber, DeliveryGeneration: update.DeliveryGeneration,
				}); err != nil {
					t.Fatal(err)
				}
				if err := await(t, pending[index]); err != nil {
					t.Fatal("excess renewal interrupted admitted renewal", err)
				}
			}
			if writer.Err() != nil {
				t.Fatal("excess renewal closed control", writer.Err())
			}
		})
	}
}
