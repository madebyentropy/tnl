package peer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

func TestPeerCarrierReplacementCutsInputAndRetainsReplay(t *testing.T) {
	for _, dequeued := range []bool{false, true} {
		t.Run(map[bool]string{false: "queued", true: "dequeued"}[dequeued], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			slot := NewCarrierSlot()
			old, sender := memoryPair()
			defer sender.Close()
			if err := slot.Install(old); err != nil {
				t.Fatal(err)
			}
			sibling, unused := memoryPair()
			defer unused.Close()
			key := [32]byte{1}
			e, err := New(ctx, Config{Key: key, Role: 1, Paths: [pathCount]Carrier{slot, sibling}})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			binding := PairBinding{Key: key, Role: 0, Path: RelayA}
			frame := func(sequence uint64, data string) []byte {
				return signedPacket(t, binding, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: sequence, Total: uint16(len(data)), Payload: []byte(data)})
			}
			if err := sender.Send(ctx, frame(42, "old")); err != nil {
				t.Fatal(err)
			}
			for e.input.Depth() == 0 {
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(time.Millisecond):
				}
			}
			var candidate queuedPacket
			if dequeued {
				candidate = e.popInput()
			}
			next, successor := memoryPair()
			defer successor.Close()
			until := time.Now().Add(time.Second)
			_ = e.SetDeadline(until)
			sequence := e.seq.Load()
			if err := slot.Install(next); err != nil {
				t.Fatal(err)
			}
			if e.seq.Load() < sequence {
				t.Fatal("replacement reset output sequence")
			}
			if dequeued {
				buffer := bytes.Repeat([]byte{0x7f}, 32)
				if n, ok := e.copyInput(candidate, buffer); ok || n != 0 || !bytes.Equal(buffer, bytes.Repeat([]byte{0x7f}, 32)) {
					t.Fatal("stale copy committed")
				}
			}
			if err := successor.Send(ctx, frame(42, "old")); err != nil {
				t.Fatal(err)
			}
			if err := successor.Send(ctx, frame(43, "new")); err != nil {
				t.Fatal(err)
			}
			var buffer [32]byte
			if n, _, err := e.ReadFrom(buffer[:]); err != nil || string(buffer[:n]) != "new" {
				t.Fatal("stale packet or failed recovery", n, err)
			}
			e.read.mu.Lock()
			readUntil := e.read.at
			e.read.mu.Unlock()
			e.write.mu.Lock()
			writeUntil := e.write.at
			e.write.mu.Unlock()
			if readUntil != until || writeUntil != until {
				t.Fatal("replacement moved deadlines")
			}
			_ = e.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			if _, _, err := e.ReadFrom(buffer[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("replayed input", err)
			}
		})
	}
}

func TestPeerCarrierReplacementDoesNotRetagOutputOrMixFragments(t *testing.T) {
	slot := NewCarrierSlot()
	defer slot.Close()
	old, oldPeer := memoryPair()
	defer oldPeer.Close()
	if err := slot.Install(old); err != nil {
		t.Fatal(err)
	}
	e := &Endpoint{config: Config{Key: [32]byte{1}}, input: testInput(packetQueue)}
	p := &path{carrier: slot, queue: newFrameQueue(packetQueue)}
	e.paths[RelayA] = p
	prior := slot.Generation()
	next, nextPeer := memoryPair()
	defer nextPeer.Close()
	if err := slot.Install(next); err != nil {
		t.Fatal(err)
	}
	e.enqueue(RelayA, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: 42, Total: 1, Payload: []byte{1}}, prior)
	if p.queue.count != 0 {
		t.Fatal("stale output retagged")
	}
	if err := slot.sendRevision(t.Context(), []byte("old queue"), prior); err != nil || len(nextPeer.in) != 0 {
		t.Fatal("old output escaped", err)
	}
	data := bytes.Repeat([]byte{7}, tunnelv1.MaxPeerPacketBytes)
	first := tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: 43, Total: uint16(len(data)), Payload: data[:tunnelv1.PeerFragmentBytes]}
	second := first
	second.Fragment, second.Payload = 1, data[tunnelv1.PeerFragmentBytes:]
	e.assemble(p, first, prior)
	e.assemble(p, second, slot.Generation())
	if e.input.Depth() != 0 {
		t.Fatal("mixed registration fragments")
	}
	e.assemble(p, first, slot.Generation())
	if got := e.popInput(); !bytes.Equal(got.data, data) {
		t.Fatal("successor could not assemble")
	}
	e.assemble(p, first, slot.Generation())
	e.assemble(p, second, slot.Generation())
	if e.input.Depth() != 0 {
		t.Fatal("replacement reset replay window")
	}
}

func TestPeerCarrierCutCancelsAndJoinsEnteredWork(t *testing.T) {
	for _, read := range []bool{false, true} {
		t.Run(map[bool]string{false: "send", true: "receive"}[read], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			slot := NewCarrierSlot()
			defer slot.Close()
			old, remote := memoryPair()
			defer remote.Close()
			held := &heldEndpointCarrier{Carrier: old, read: read, entered: make(chan struct{}), canceled: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{})}
			release := sync.OnceFunc(func() { close(held.release) })
			defer release()
			if err := slot.Install(held); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				if read {
					_, err := slot.Receive(ctx)
					done <- err
				} else {
					done <- slot.Send(ctx, []byte("entered"))
				}
			}()
			awaitEndpointSignal(t, ctx, held.entered)
			next, successor := memoryPair()
			defer successor.Close()
			installed := make(chan error, 1)
			go func() { installed <- slot.Install(next) }()
			awaitEndpointSignal(t, ctx, held.canceled)
			awaitEndpointSignal(t, ctx, held.closed)
			select {
			case err := <-installed:
				t.Fatal("did not join", err)
			default:
			}
			if err := slot.Send(ctx, []byte("before join")); err != nil || len(successor.in) != 0 {
				t.Fatal("successor became writable before predecessor joined", err)
			}
			closed := make(chan error, 1)
			go func() { closed <- slot.Close() }()
			for {
				slot.mu.Lock()
				fenced := slot.closed
				slot.mu.Unlock()
				if fenced {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(time.Millisecond):
				}
			}
			if err := slot.Send(ctx, []byte("forbidden")); !errors.Is(err, net.ErrClosed) {
				t.Fatal("close did not fence", err)
			}
			release()
			if err := <-installed; !errors.Is(err, net.ErrClosed) {
				t.Fatal("installation escaped concurrent close", err)
			}
			if err := <-closed; err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("unjoined carrier call")
			}
			late, peer := memoryPair()
			defer peer.Close()
			if err := slot.Install(late); !errors.Is(err, net.ErrClosed) {
				t.Fatal("install after shutdown", err)
			}
			select {
			case <-late.stop:
			default:
				t.Fatal("late carrier leaked")
			}
		})
	}
}

func TestPeerCarrierRevisionBindsAdmissionAndInputCopy(t *testing.T) {
	left, right := NewCarrierSlot(), NewCarrierSlot()
	defer left.Close()
	defer right.Close()
	first, firstPeer := memoryPair()
	second, secondPeer := memoryPair()
	defer firstPeer.Close()
	defer secondPeer.Close()
	if err := left.Install(first); err != nil {
		t.Fatal(err)
	}
	if err := right.Install(second); err != nil {
		t.Fatal(err)
	}
	prior := left.Generation()
	if prior == right.Generation() {
		t.Fatal("different slots shared a revision token")
	}
	if err := right.sendRevision(t.Context(), []byte("wrong slot"), prior); !errors.Is(err, ErrConfiguration) || len(secondPeer.in) != 0 {
		t.Fatal("foreign revision admitted output", err)
	}
	if complete, err := right.trackForward(t.Context(), prior); complete != nil || !errors.Is(err, ErrConfiguration) {
		t.Fatal("foreign revision admitted forwarding work", err)
	}
	if complete, err := left.trackForward(t.Context(), carrierRevision{}); complete != nil || !errors.Is(err, ErrConfiguration) {
		t.Fatal("zero revision admitted slot work", err)
	}
	copyInput := func(revision carrierRevision, current bool) {
		t.Helper()
		buffer := []byte("untouched")
		e := &Endpoint{ctx: t.Context(), bindingActive: true}
		n, ok := e.copyInput(queuedPacket{revision: revision, data: []byte("new")}, buffer)
		if current {
			if !ok || n != 3 || string(buffer) != "newouched" {
				t.Fatal("current input copy failed", n, ok, string(buffer))
			}
		} else if ok || n != 0 || string(buffer) != "untouched" {
			t.Fatal("fenced input modified caller buffer", n, ok, string(buffer))
		}
	}
	copyInput(prior, true)
	copyInput(carrierRevision{}, true) // non-replaceable paths have no slot fence.
	if err := left.Install(nil); err != nil {
		t.Fatal(err)
	}
	copyInput(prior, false)
	absent := left.Generation()
	copyInput(absent, false)
	next, nextPeer := memoryPair()
	defer nextPeer.Close()
	if err := left.Install(next); err != nil {
		t.Fatal(err)
	}
	copyInput(prior, false)
	copyInput(absent, false)
	copyInput(left.Generation(), true)
	if complete, err := left.trackForward(t.Context(), prior); complete != nil || err != nil {
		t.Fatal("removed revision acquired forwarding work", err)
	}
	current := left.Generation()
	if err := left.Close(); err != nil {
		t.Fatal(err)
	}
	copyInput(current, false)
	if complete, err := left.trackForward(t.Context(), current); complete != nil || !errors.Is(err, net.ErrClosed) {
		t.Fatal("closed slot admitted forwarding work", err)
	}
}

// simulate an entered publisher write. tests also call the completion from
// deferred cleanup when a handoff assertion fails.
func (s *CarrierSlot) trackForward(ctx context.Context, revision carrierRevision) (func(), error) {
	c, err := s.enter(ctx, revision)
	if c == nil {
		return nil, err
	}
	return sync.OnceFunc(c.work.Done), nil
}

func TestPeerCarrierForwardCompletionJoinsOnlyItsPredecessor(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	slot := NewCarrierSlot()
	defer slot.Close()
	old, remote := memoryPair()
	defer remote.Close()
	if err := slot.Install(old); err != nil {
		t.Fatal(err)
	}
	complete, err := slot.trackForward(ctx, slot.Generation())
	if err != nil || complete == nil {
		t.Fatal("current forwarding work was not admitted", err)
	}
	defer complete()
	next, successor := memoryPair()
	defer successor.Close()
	installed := make(chan error, 1)
	go func() { installed <- slot.Install(next) }()
	awaitEndpointSignal(t, ctx, old.stop)
	if ctx.Err() != nil {
		t.Fatal("removal canceled retained publisher authority", ctx.Err())
	}
	select {
	case err := <-installed:
		t.Fatal("successor installed before forwarding completion", err)
	default:
	}
	complete()
	complete() // a completion cannot subtract another call's work.
	if err := <-installed; err != nil {
		t.Fatal(err)
	}
	nextComplete, err := slot.trackForward(ctx, slot.Generation())
	if err != nil || nextComplete == nil {
		t.Fatal("successor forwarding work was not admitted", err)
	}
	defer nextComplete()
	go func() { installed <- slot.Install(nil) }()
	awaitEndpointSignal(t, ctx, next.stop)
	complete()
	select {
	case err := <-installed:
		t.Fatal("predecessor completion released successor work", err)
	default:
	}
	nextComplete()
	if err := <-installed; err != nil {
		t.Fatal(err)
	}
}

type carrierCleanupFault struct {
	Carrier
	operation, cleanup error
	closed             chan struct{}
	once               sync.Once
}

func (c *carrierCleanupFault) Send(ctx context.Context, b []byte) error {
	if c.operation != nil {
		return c.operation
	}
	return c.Carrier.Send(ctx, b)
}
func (c *carrierCleanupFault) Receive(ctx context.Context) ([]byte, error) {
	if c.operation != nil {
		return nil, c.operation
	}
	return c.Carrier.Receive(ctx)
}
func (c *carrierCleanupFault) Close() error {
	err := c.Carrier.Close()
	c.once.Do(func() { close(c.closed) })
	return errors.Join(err, c.cleanup)
}

func TestPeerCarrierRetirementFencesNowAndJoinsBeforeReuse(t *testing.T) {
	for _, replace := range []bool{false, true} {
		t.Run(map[bool]string{false: "close", true: "replace"}[replace], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				slot := NewCarrierSlot()
				old, remote := memoryPair()
				defer remote.Close()
				fault := errors.New("retirement close")
				carrier := &carrierCleanupFault{Carrier: old, cleanup: fault, closed: make(chan struct{})}
				if err := slot.Install(carrier); err != nil {
					t.Fatal(err)
				}
				revision := slot.Generation()
				life, _ := slot.InstalledContext()
				complete, err := slot.trackForward(t.Context(), revision)
				if err != nil || complete == nil {
					t.Fatal("could not enter carrier", err)
				}
				defer complete()
				done, err := slot.Retire()
				if err != nil || done == nil || life.Err() == nil || revision.available() {
					t.Fatal("retirement did not immediately fence the carrier", err)
				}
				<-carrier.closed
				if again, err := slot.Retire(); err != nil || again != done {
					t.Fatal("lost outstanding retirement", err)
				}
				result := make(chan error, 1)
				if replace {
					next, other := memoryPair()
					defer other.Close()
					go func() { result <- slot.Install(next) }()
				} else {
					go func() { result <- slot.Close() }()
				}
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("retirement finished with entered work")
				case <-result:
					t.Fatal("slot reused or closed before retirement")
				default:
				}
				complete()
				<-done
				err = <-result
				if replace {
					if err != nil || !slot.Generation().available() {
						t.Fatal("successor was not installed", err)
					}
					err = slot.Close()
				}
				if !errors.Is(err, fault) {
					t.Fatal("shutdown lost retired carrier failure", err)
				}
			})
		})
	}
}

func TestPeerCarrierReplacementRetainsCleanupWithoutRejectingSuccessor(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	slot := NewCarrierSlot()
	faults := []error{errors.New("replaced carrier close"), errors.New("removed carrier close"), errors.New("current carrier close")}
	for index, fault := range faults {
		carrier, remote := memoryPair()
		defer remote.Close()
		next := &carrierCleanupFault{Carrier: carrier, cleanup: errors.Join(context.Canceled, fault), closed: make(chan struct{})}
		if err := slot.Install(next); err != nil {
			t.Fatal("successful replacement returned a predecessor cleanup failure", err)
		}
		if err := slot.Send(ctx, []byte("installed")); err != nil {
			t.Fatal(err)
		}
		if got, err := remote.Receive(ctx); err != nil || string(got) != "installed" {
			t.Fatal("successor was not owned and writable", err)
		}
		if index == 1 {
			if err := slot.Install(nil); err != nil {
				t.Fatal("successful removal returned a retired cleanup failure", err)
			}
		}
	}
	result := slot.Close()
	for _, fault := range faults {
		if !errors.Is(result, fault) {
			t.Error("slot close lost retired physical cleanup", fault, result)
		}
	}
	if repeated := slot.Close(); repeated != result {
		t.Fatal("slot close did not cache its complete result", repeated)
	}
}

func TestPeerCarrierRetirementRetainsCleanupNotTransportOperation(t *testing.T) {
	for _, read := range []bool{false, true} {
		t.Run(map[bool]string{false: "send", true: "receive"}[read], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			slot := NewCarrierSlot()
			defer slot.Close()
			old, remote := memoryPair()
			defer remote.Close()
			operation, cleanup := errors.New("carrier transport operation"), errors.New("retired carrier close")
			fault := &carrierCleanupFault{Carrier: old, operation: operation, cleanup: errors.Join(context.Canceled, cleanup), closed: make(chan struct{})}
			if err := slot.Install(fault); err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			if read {
				go func() {
					got, err := slot.Receive(ctx)
					if err == nil && string(got) != "successor" {
						err = ErrConfiguration
					}
					result <- err
				}()
			} else if err := slot.Send(ctx, []byte("lost")); err != nil {
				t.Fatal("recoverable send failure escaped the slot", err)
			}
			awaitEndpointSignal(t, ctx, fault.closed)
			next, sender := memoryPair()
			defer sender.Close()
			if err := slot.Install(next); err != nil {
				t.Fatal(err)
			}
			if read {
				if err := sender.Send(ctx, []byte("successor")); err != nil {
					t.Fatal(err)
				}
				if err := <-result; err != nil {
					t.Fatal("reader did not recover on the successor", err)
				}
			}
			if err := slot.Close(); !errors.Is(err, cleanup) || errors.Is(err, operation) {
				t.Fatal("retirement lost cleanup or cached its transport operation", err)
			}
		})
	}
}

func TestPeerCarrierClosingReplacementJoinsAndRetainsBothCleanupFailures(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	slot := NewCarrierSlot()
	old, remote := memoryPair()
	defer remote.Close()
	oldErr, nextErr := errors.New("predecessor close"), errors.New("rejected successor close")
	prior := &carrierCleanupFault{Carrier: old, cleanup: errors.Join(context.Canceled, oldErr), closed: make(chan struct{})}
	if err := slot.Install(prior); err != nil {
		t.Fatal(err)
	}
	complete, err := slot.trackForward(ctx, slot.Generation())
	if err != nil || complete == nil {
		t.Fatal("missing entered predecessor work", err)
	}
	defer complete()
	next, successor := memoryPair()
	defer successor.Close()
	rejected := &carrierCleanupFault{Carrier: next, cleanup: errors.Join(context.Canceled, nextErr), closed: make(chan struct{})}
	installed := make(chan error, 1)
	go func() { installed <- slot.Install(rejected) }()
	awaitEndpointSignal(t, ctx, prior.closed)
	slot.mu.Lock()
	fenced := slot.changed
	slot.mu.Unlock()
	closed := make(chan error, 1)
	go func() { closed <- slot.Close() }()
	awaitEndpointSignal(t, ctx, fenced)
	select {
	case err := <-closed:
		t.Fatal("slot close returned before predecessor work joined", err)
	default:
	}
	complete()
	if err := <-installed; !errors.Is(err, net.ErrClosed) || !errors.Is(err, nextErr) {
		t.Fatal("rejected installation lost its immediate cleanup result", err)
	}
	if err := <-closed; !errors.Is(err, oldErr) {
		t.Fatal("slot close lost its predecessor cleanup", err)
	}
	awaitEndpointSignal(t, ctx, rejected.closed)
	late, unused := memoryPair()
	defer unused.Close()
	lateErr := errors.New("late rejected close")
	if err := slot.Install(&carrierCleanupFault{Carrier: late, cleanup: lateErr, closed: make(chan struct{})}); !errors.Is(err, net.ErrClosed) || !errors.Is(err, lateErr) {
		t.Fatal("installation after close lost its cleanup", err)
	}
}

func TestPeerCarrierWSSRetirementSeparatesPropagationFromCleanup(t *testing.T) {
	for _, lost := range []string{"remote-reset", "connection-end"} {
		for _, failed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/cleanup=%t", lost, failed), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				serverTLS, clientTLS := peerTLS(t)
				left, right := sharedTLSPair(t, ctx, serverTLS, clientTLS)
				local, err := left.OpenStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := local.Write([]byte{0}); err != nil {
					t.Fatal(err)
				}
				remote, err := right.AcceptStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer remote.Close()
				var intro [1]byte
				if _, err := io.ReadFull(remote, intro[:]); err != nil {
					t.Fatal(err)
				}
				independent := errors.New("physical carrier close failed")
				cleanup := error(context.Canceled)
				if failed {
					cleanup = errors.Join(cleanup, independent)
				}
				slot := NewCarrierSlot()
				defer slot.Close()
				if err := slot.Install(&carrierCleanupFault{Carrier: &StreamCarrier{Conn: local}, cleanup: cleanup, closed: make(chan struct{})}); err != nil {
					t.Fatal(err)
				}
				if lost == "remote-reset" {
					if err := remote.Reset(1); err != nil {
						t.Fatal(err)
					}
				} else if err := right.Close(); err != nil {
					t.Fatal(err)
				}
				_ = local.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := local.Read(intro[:]); !errors.Is(err, yamux.ErrStreamReset) {
					t.Fatal("fixture did not observe the prior yamux termination", err)
				}
				if err := slot.Install(nil); err != nil {
					t.Fatal(err)
				}
				err = slot.Close()
				if failed && !errors.Is(err, independent) || !failed && err != nil {
					t.Fatal("retired carrier confused termination with physical cleanup", err)
				}
			})
		}
	}
}

func TestPeerCarrierCleanupRetainsIndependentJoinedCauses(t *testing.T) {
	reset := &yamux.StreamError{Remote: true, ErrorCode: 1}
	independent := errors.New("physical close failed")
	for _, fault := range []error{
		independent,
		&muxsession.QUICTransportCloseError{Err: net.ErrClosed},
		&quic.IdleTimeoutError{},
		&yamux.GoAwayError{ErrorCode: 1},
		errors.Join(&yamux.GoAwayError{}, independent),
		&yamux.StreamError{Remote: false, ErrorCode: 7},
		fmt.Errorf("unexpected physical EOF: %w", io.EOF),
		fmt.Errorf("%w: unrelated close: %w", yamux.ErrStreamReset, io.EOF),
	} {
		carrier, remote := memoryPair()
		defer remote.Close()
		slot := NewCarrierSlot()
		err := slot.Install(&carrierCleanupFault{Carrier: carrier, cleanup: errors.Join(reset, context.Canceled, fault), closed: make(chan struct{})})
		if err != nil {
			t.Fatal(err)
		}
		if err := slot.Close(); !errors.Is(err, fault) {
			t.Fatal("remote reset hid an independent close failure", fault, err)
		}
	}
}
