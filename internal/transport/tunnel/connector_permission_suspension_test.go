package tunnel

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func permissionAccepted(stream muxsession.Stream, update tunnelv1.ConnectorPermissionUpdate) error {
	return tunnelv1.WriteConnectorPermissionResult(stream, tunnelv1.ConnectorPermissionResult{VisitorConnectionID: update.VisitorConnectionID, UpdateNumber: update.UpdateNumber, DeliveryGeneration: update.DeliveryGeneration, Kind: tunnelv1.ConnectorPermissionAccepted})
}

// let the permission timers, rather than the fixture's five-second read
// deadline, end an interrupted exchange under virtual time.
func permissionRecoveryPair(t *testing.T) (context.Context, *memorySession, *memorySession) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	client, server := newMemoryPair(t)
	client.deadline, _ = ctx.Deadline()
	return ctx, client, server
}

func TestConnectorPermissionSuspensionGatesQueuedFramesAndAcceptedACK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := newMemoryPair(t)
		writer, control := permissionControlPair(t, client, server)
		if err := writer.Suspend(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		first := tunnelWorker(t, func() { _ = writer.Close() }, func() error { return writer.Renew(tunnelContext(t), connectorPermissionFixture()) })
		read := tunnelWorker(t, func() { _ = writer.Close() }, func() tunnelv1.ConnectorPermissionUpdate {
			update, err := tunnelv1.ReadConnectorPermissionUpdate(control)
			if err != nil {
				t.Error(err)
			}
			return update
		})
		synctest.Wait()
		select {
		case <-read:
			t.Fatal("suspended writer started a new inner exchange")
		default:
		}
		if err := writer.Resume(); err != nil {
			t.Fatal(err)
		}
		update := await(t, read)
		if err := writer.Suspend(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := permissionAccepted(control, update); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		select {
		case err := <-first:
			t.Fatal("accepted ACK escaped the staged binding fence", err)
		default:
		}
		if err := writer.Resume(); err != nil {
			t.Fatal(err)
		}
		if err := await(t, first); err != nil {
			t.Fatal("activation did not release the exact ACK", err)
		}
	})
}

func TestConnectorPermissionExpiredSuspensionRetiresControlDuringACKWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := newMemoryPair(t)
		writer, control := permissionControlPair(t, client, server)
		done := tunnelWorker(t, func() { _ = writer.Close() }, func() error { return writer.Renew(tunnelContext(t), connectorPermissionFixture()) })
		if _, err := tunnelv1.ReadConnectorPermissionUpdate(control); err != nil {
			t.Fatal(err)
		}
		if err := writer.Suspend(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := await(t, done); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("expired shared suspension lost its deadline", err)
		}
		if !errors.Is(writer.Err(), context.DeadlineExceeded) {
			t.Fatal("shared suspension expired but the control owner stayed live", writer.Err())
		}
	})
}

func TestConnectorPermissionSuspensionPreservesEnteredFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, client, server := permissionRecoveryPair(t)
		tracked := &permissionDeadlineSession{Session: client}
		writer, control := permissionControlPairContext(t, ctx, tracked, server)
		for len(tracked.stream.writes) > 0 {
			<-tracked.stream.writes
		}
		done := tunnelWorker(t, func() { _ = writer.Close() }, func() error { return writer.Renew(ctx, connectorPermissionFixture()) })
		before := await(t, tracked.stream.deadlines)
		await(t, tracked.stream.writes)
		if time.Until(before) != 10*time.Second {
			t.Fatal("unexpected active permission write budget", time.Until(before))
		}
		// the path can go silent before either relay reports a failure.
		time.Sleep(3 * time.Second)
		if err := writer.Suspend(time.Now().Add(15 * time.Second)); err != nil {
			t.Fatal(err)
		}
		after := await(t, tracked.stream.deadlines)
		if !after.After(before) {
			t.Fatal("suspension did not protect the entered frame's short write deadline")
		}
		time.Sleep(time.Until(before.Add(time.Millisecond)))
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatal("entered frame failed on its pre-suspension deadline", err)
		default:
		}
		update, err := tunnelv1.ReadConnectorPermissionUpdate(control)
		if err != nil {
			t.Fatal("entered frame was reset or replayed", err)
		}
		if err := permissionAccepted(control, update); err != nil {
			t.Fatal(err)
		}
		if err := writer.Resume(); err != nil {
			t.Fatal(err)
		}
		if err := await(t, done); err != nil {
			t.Fatal(err)
		}
		if len(tracked.stream.writes) != 1 {
			// the opening frame writes its header and body separately. exactly the
			// body's write remains after observing the entered header above.
			t.Fatal("suspension retried a partial permission frame")
		}
	})
}

func TestConnectorPermissionDelayedWriteAndStaleACKAfterActivation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, client, server := permissionRecoveryPair(t)
		writer, control := permissionControlPairContext(t, ctx, client, server)
		renew := func(update tunnelv1.ConnectorPermissionUpdate) <-chan error {
			return tunnelWorker(t, func() { _ = writer.Close() }, func() error { return writer.Renew(ctx, update) })
		}
		first := connectorPermissionFixture()
		stalled := renew(first)
		update, err := tunnelv1.ReadConnectorPermissionUpdate(control)
		if err != nil || update != first {
			t.Fatal("lost the entered renewal", update.UpdateNumber, err)
		}
		synctest.Wait()
		sibling := first
		sibling.VisitorConnectionID = "vc_bbbbbbbbbbbbbbbbbbbbbb"
		writing := renew(sibling)
		synctest.Wait()
		time.Sleep(3 * time.Second)
		if err := writer.Suspend(time.Now().Add(15 * time.Second)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(6 * time.Second)
		if err := writer.Resume(); err != nil {
			t.Fatal(err)
		}
		// binding activation can precede the next inner QUIC retransmission.
		time.Sleep(8 * time.Second)
		next, err := tunnelv1.ReadConnectorPermissionUpdate(control)
		if err != nil || next.VisitorConnectionID != sibling.VisitorConnectionID || next.UpdateNumber != 2 {
			t.Fatal("lost the sibling write or replayed a frame", next.UpdateNumber, err)
		}
		if err := permissionAccepted(control, next); err != nil {
			t.Fatal(err)
		}
		if err := await(t, writing); err != nil {
			t.Fatal("sibling waited for the earlier permission result", err)
		}
		if err := tunnelv1.WriteConnectorPermissionResult(control, tunnelv1.ConnectorPermissionResult{
			VisitorConnectionID: update.VisitorConnectionID, UpdateNumber: update.UpdateNumber,
			DeliveryGeneration: update.DeliveryGeneration, Kind: tunnelv1.ConnectorPermissionStale,
		}); err != nil {
			t.Fatal(err)
		}
		if err := await(t, stalled); !errors.Is(err, ErrConnectorPermissionStale) || writer.Err() != nil {
			t.Fatal("delayed stale result lost its scope", err, writer.Err())
		}
	})
}

func TestConnectorPermissionSuspensionDoesNotExtendAuthority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		writer, tracked := permissionDeadlinePair(t)
		if err := writer.Suspend(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		if err := writer.Renew(ctx, connectorPermissionFixture()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("suspended renewal escaped its original authority", err)
		}
		if len(tracked.writes) != 0 || len(tracked.deadlines) != 0 || len(writer.pending) != 0 {
			t.Fatal("expired suspended work changed framing or retained a pending request")
		}
	})
}

func TestConnectorPermissionSuspensionKeepsDenialAndSessionCloseTerminal(t *testing.T) {
	for _, reject := range []bool{false, true} {
		t.Run(map[bool]string{false: "session close", true: "denied"}[reject], func(t *testing.T) {
			client, server := newMemoryPair(t)
			writer, control := permissionControlPair(t, client, server)
			done := tunnelWorker(t, func() { _ = writer.Close() }, func() error { return writer.Renew(tunnelContext(t), connectorPermissionFixture()) })
			update, err := tunnelv1.ReadConnectorPermissionUpdate(control)
			if err != nil {
				t.Fatal(err)
			}
			if err := writer.Suspend(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if reject {
				err = tunnelv1.WriteConnectorPermissionResult(control, tunnelv1.ConnectorPermissionResult{VisitorConnectionID: update.VisitorConnectionID, UpdateNumber: update.UpdateNumber, DeliveryGeneration: update.DeliveryGeneration, Kind: tunnelv1.ConnectorPermissionRejected})
			} else {
				err = server.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := await(t, done); err == nil || reject && !errors.Is(err, ErrConnectorPermissionRejected) {
				t.Fatal("suspension hid a terminal decision", err)
			}
		})
	}
}

func TestConnectorPermissionResponderSuspensionProtectsEnteredACK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parent, client, server := permissionRecoveryPair(t)
		ctx, cancel := context.WithCancel(parent)
		defer cancel()
		control, err := server.OpenStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		remote, err := client.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		tracked := &permissionDeadlineStream{Stream: control, deadlines: make(chan time.Time, 8), writes: make(chan struct{}, 8)}
		gate := &ControlDelivery{}
		update := connectorPermissionFixture()
		var failures atomic.Int32
		done := make(chan error, 1)
		served := tunnelWorker(t, cancel, func() error {
			return servePermissionTestControl(ctx, tracked, func(u tunnelv1.ConnectorPermissionUpdate, responder *ConnectorPermissionResponder) {
				done <- responder.Respond(ctx, u, true)
			}, nil, func() { failures.Add(1) }, gate)
		})
		if err := tunnelv1.WriteConnectorPermissionUpdate(remote, update); err != nil {
			t.Fatal(err)
		}
		before := await(t, tracked.deadlines)
		await(t, tracked.writes)
		time.Sleep(3 * time.Second)
		if err := gate.Suspend(time.Now().Add(15 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if after := await(t, tracked.deadlines); !after.After(before) {
			t.Fatal("publisher suspension did not protect the entered ACK")
		}
		time.Sleep(time.Until(before.Add(time.Millisecond)))
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatal("entered ACK failed on its pre-suspension deadline", err)
		default:
		}
		result, err := tunnelv1.ReadConnectorPermissionResult(remote)
		if err != nil || result.VisitorConnectionID != update.VisitorConnectionID || result.UpdateNumber != update.UpdateNumber {
			t.Fatal("suspension reset or replayed the entered ACK", err)
		}
		if err := await(t, done); err != nil {
			t.Fatal(err)
		}
		cancel()
		_ = await(t, served)
		if failures.Load() != 0 {
			t.Fatal("publisher treated a staged ACK as a terminal framing failure")
		}
	})
}
