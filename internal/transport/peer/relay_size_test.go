package peer

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

// a small return path can silently lose a size echo even when every
// outgoing challenge fits. ordinary probes and fragments still pass.
type sizeDatagrams struct {
	admissionDatagrams
	mu        sync.Mutex
	loseLarge bool
	reject    error
}

func (d *sizeDatagrams) limit(loseLarge bool, reject error) {
	d.mu.Lock()
	d.loseLarge, d.reject = loseLarge, reject
	d.mu.Unlock()
}

func (d *sizeDatagrams) SendDatagrams(ctx context.Context, packets [][]byte, check muxsession.DatagramCheck) (int, error) {
	for i, b := range packets {
		if check != nil && !check(i, i+1) {
			return i, muxsession.ErrDatagramRefused
		}
		if len(b) > tunnelv1.MaxPeerDeliveryBytes {
			d.mu.Lock()
			lose, err := d.loseLarge, d.reject
			d.mu.Unlock()
			if err != nil {
				return i, err
			}
			if lose {
				continue
			}
		}
		if _, err := d.admissionDatagrams.SendDatagrams(ctx, packets[i:i+1], nil); err != nil {
			return i, err
		}
	}
	return len(packets), nil
}

func TestPeerRelaySizeRequiresRoundTripAndRecoversAfterRejection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		left, right := make(chan []byte, 16), make(chan []byte, 16)
		out := &sizeDatagrams{admissionDatagrams: admissionDatagrams{recordingDatagrams{right}, left}}
		back := &sizeDatagrams{admissionDatagrams: admissionDatagrams{recordingDatagrams{left}, right}, loseLarge: true}
		a, b := sharedBinding(t, 1, RelayA)
		register := func(d *sizeDatagrams, binding PairBinding) (*CarrierSlot, *SharedDatagrams) {
			t.Helper()
			owner, err := NewSharedDatagrams(t.Context(), d)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = owner.Close() })
			carrier, err := owner.Register(binding)
			if err != nil {
				t.Fatal(err)
			}
			slot := NewCarrierSlot()
			if err := slot.Install(carrier); err != nil {
				t.Fatal(err)
			}
			return slot, owner
		}
		connect := func(slot *CarrierSlot, role uint8) *Endpoint {
			t.Helper()
			e, err := New(t.Context(), Config{Key: [32]byte{8}, Role: role, Paths: [2]Carrier{slot, NewCarrierSlot()}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = e.Close() })
			return e
		}
		// both registrations must exist before the first ordinary probe.
		// only the full-size echo should be lost in this test.
		outgoing, owner := register(out, a)
		returning, _ := register(back, b)
		sender := connect(outgoing, a.Role)
		synctest.Wait()
		receiver := connect(returning, b.Role)
		tick := func(duration time.Duration) {
			time.Sleep(duration)
			synctest.Wait()
		}
		tick(time.Second)
		data := bytes.Repeat([]byte{42}, tunnelv1.MaxPeerPacketBytes)
		send := func(frames uint64, delivered bool) {
			t.Helper()
			before := sender.Stats(RelayA).SentFrames
			if n, err := sender.WriteTo(data, sender.RemoteAddr()); err != nil || n != len(data) {
				t.Fatal(n, err)
			}
			synctest.Wait()
			if got := sender.Stats(RelayA).SentFrames - before; got != frames {
				t.Fatalf("submitted %d frames, want %d", got, frames)
			}
			if !sender.PathHealthy(RelayA) || !receiver.PathHealthy(RelayA) || sender.Stats(RelayA).UnansweredProbes != 0 {
				t.Fatal("size discovery affected relay health", sender.Stats(RelayA), receiver.Stats(RelayA))
			}
			if !delivered {
				if receiver.input.Depth() != 0 {
					t.Fatal("rejected packet was replayed")
				}
				return
			}
			if receiver.input.Depth() != 1 {
				t.Fatal("expected exactly one assembled packet")
			}
			var got [tunnelv1.MaxPeerPacketBytes]byte
			if n, _, err := receiver.ReadFrom(got[:]); err != nil || n != len(data) || !bytes.Equal(got[:], data) {
				t.Fatal(n, err)
			}
		}
		send(3, true) // both fragments, then one full-size challenge
		tick(time.Second)
		send(2, true)
		back.limit(false, nil)
		tick(sender.PathTimeout())
		send(1, true)
		out.limit(false, &quic.DatagramTooLargeError{})
		send(1, false)
		send(2, true)
		if _, _, drops := owner.QueueStats(); drops != 1 {
			t.Fatal("missing asynchronous size rejection", drops)
		}
		out.limit(false, nil)
		tick(time.Second)
		send(1, true)
		back.limit(true, nil)
		tick(sender.PathTimeout())
		send(2, true)
		back.limit(false, nil)
		out.limit(false, errors.Join(&quic.DatagramTooLargeError{}, errors.New("session failed")))
		tick(sender.PathTimeout())
		if owner.ctx.Err() == nil {
			t.Fatal("size rejection hid an independent transport failure")
		}
	})
}

func TestPeerRelaySizeFencesPendingReplies(t *testing.T) {
	e := selectionEndpoint(t, pathselection.Auto, time.Now())
	e.paths[Direct].failed = true
	slot := NewCarrierSlot()
	defer slot.Close()
	p := e.paths[RelayA]
	p.carrier = slot
	install := func() {
		t.Helper()
		owner, err := NewSharedDatagrams(t.Context(), recordingDatagrams{sent: make(chan []byte, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = owner.Close() })
		a, _ := sharedBinding(t, 1, RelayA)
		c, err := owner.Register(a)
		if err != nil {
			t.Fatal(err)
		}
		if err := slot.Install(c); err != nil {
			t.Fatal(err)
		}
		p.refreshRevisionLocked()
		p.alive, p.ack = true, time.Now()
	}
	install()
	write := func(want int, discover bool) {
		t.Helper()
		if _, err := e.WriteTo(make([]byte, tunnelv1.MaxPeerPacketBytes), e.RemoteAddr()); err != nil {
			t.Fatal(err)
		}
		total := want
		if discover {
			total++
		}
		if p.queue.count != total {
			t.Fatalf("queued %d frames, want %d", p.queue.count, total)
		}
		for range want {
			f := p.queue.pop()
			f.buffer.release()
			if f.kind != tunnelv1.PeerData {
				t.Fatal("size challenge displaced data")
			}
		}
	}
	challenge := func() tunnelv1.PeerPacket {
		t.Helper()
		e.probeSizeLocked(RelayA, p, time.Now())
		if p.queue.count != 1 {
			t.Fatal("expected one size challenge")
		}
		frame := p.queue.pop()
		defer frame.buffer.release()
		packet, err := tunnelv1.NewPeerPacketAuth(e.config.Key).WithWholeRelay().Verify(frame.data)
		if err != nil || packet.Kind != tunnelv1.PeerProbe {
			t.Fatal("invalid challenge", err)
		}
		packet.Kind, packet.Payload = tunnelv1.PeerProbeReply, bytes.Clone(packet.Payload)
		return packet
	}
	write(2, true)
	reply := challenge()
	p.size.relay.tooLarge.Add(1)
	e.probeReplyLocked(RelayA, reply, p.revision, nil, time.Now())
	write(2, false)
	e.probeReplyLocked(RelayA, challenge(), p.revision, nil, time.Now())
	write(1, false)
	prior, late := p.revision, challenge()
	install()
	e.probeReplyLocked(RelayA, late, prior, nil, time.Now())
	write(2, true)
	_ = challenge()
	e.probeReplyLocked(RelayA, late, p.revision, nil, time.Now())
	write(2, false)
}

func TestPeerRelayReplayBindsBothShapesAndCarrierRevision(t *testing.T) {
	auth := tunnelv1.NewPeerPacketAuth([32]byte{1}).WithWholeRelay()
	var w replayWindow
	old, next := carrierRevision{revision: 1}, carrierRevision{revision: 2}
	for seq := uint64(1); seq <= 2; seq++ {
		data := make([]byte, tunnelv1.MaxPeerPacketBytes)
		sign := func(fragment uint8, payload []byte) []byte {
			t.Helper()
			frame, err := auth.Sign(tunnelv1.PeerPacket{BindingGeneration: 1, Kind: tunnelv1.PeerData,
				Sequence: seq, Fragment: fragment, Total: uint16(len(data)), Payload: payload})
			if err != nil {
				t.Fatal(err)
			}
			return frame
		}
		whole := sign(0, data)
		first, last := sign(0, data[:tunnelv1.PeerFragmentBytes]), sign(1, data[tunnelv1.PeerFragmentBytes:])
		if seq == 1 {
			if !w.acceptRevision(whole, old) || w.acceptRevision(first, old) || w.acceptRevision(last, old) {
				t.Fatal("whole data left a fragment position open")
			}
		} else if !w.acceptRevision(last, old) || w.acceptRevision(whole, old) || w.acceptRevision(first, next) || !w.acceptRevision(first, old) {
			t.Fatal("overlapping or cross-carrier fragments bypassed replay")
		}
		if w.acceptRevision(whole, next) {
			t.Fatal("carrier replacement reset replay")
		}
	}
}
