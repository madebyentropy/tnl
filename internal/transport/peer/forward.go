package peer

import (
	"context"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
)

// ForwardingRegistration owns both directions of one relay bridge. the publisher
// registration, destination admission fence, and replay windows survive connector
// replacement. each direction has one worker, joined by the role owner.
type ForwardingRegistration struct {
	toPublisher publisherDirection
	toConnector connectorDirection
	fixed       bool // ingress repairs replace the entire registration
}

// the publisher registration is stable. resolve its writer once. the
// connector side can be replaced, so bind its exact revision on each read.
type publisherDirection struct {
	source *CarrierSlot
	udp    *SharedDatagramCarrier
	stream *registeredStreamCarrier
	replay replayWindow
}

type connectorDirection struct {
	source       forwardingCarrier
	destination  *CarrierSlot
	streamReplay *replayWindow
}

func newForwardingRegistration(publisher forwardingCarrier, slot *CarrierSlot, fixed bool) *ForwardingRegistration {
	r := &ForwardingRegistration{fixed: fixed}
	r.toPublisher.source = slot
	r.toPublisher.udp, _ = publisher.(*SharedDatagramCarrier)
	r.toPublisher.stream, _ = publisher.(*registeredStreamCarrier)
	r.toConnector.source, r.toConnector.destination = publisher, slot
	if r.toPublisher.stream != nil {
		r.toConnector.streamReplay = new(replayWindow)
	}
	return r
}

// forwarding carriers stamp the destination revision at transport admission,
// before any shared input queue. a dequeue cannot give old work a new carrier.
type forwardingCarrier interface {
	Carrier
	ReceivePackets(context.Context, []ForwardDatagram) (int, error)
}

// ForwardToPublisher fences removed connectors up to physical submission, then
// joins entered stream writes within their original timeout and authority.
// interrupting a retained publisher stream could leave a partial frame; any send
// error ends this direction so that the role owner retires the registration.
func (r *ForwardingRegistration) ForwardToPublisher(ctx context.Context) error {
	var input [muxsession.DatagramBurst]ForwardDatagram
	d := &r.toPublisher
	limit := len(input)
	if d.udp == nil {
		if d.stream == nil {
			return ErrConfiguration
		}
		// enter at most one ready stream burst under this source revision.
		limit = directBurst
	}
	for {
		n, revision, err := d.source.receiveFrames(ctx, slotReader{fixed: r.fixed}, input[:limit])
		if err != nil {
			return err
		}
		ready := d.replay.filter(input[:n], revision)
		if len(ready) > 0 {
			var source *installedCarrier
			until := time.Now().Add(time.Second)
			source, err = d.source.enter(ctx, revision)
			if source != nil {
				if d.udp != nil {
					// the publisher registration survives source replacement.
					// queued UDP must not inherit the successor's authority.
					err = d.udp.SendPacketsBefore(ctx, ready, until, source.ctx)
				} else {
					call, cancel := context.WithDeadline(ctx, until)
					err = d.stream.forwardPackets(call, ready, revision)
					cancel()
				}
				source.work.Done()
			}
		}
		releaseDatagrams(input[:n])
		if err != nil && err != ErrFrameDropped {
			return err
		}
	}
}

// ForwardToConnector fences queued and entered sends into a removed connector
// carrier. unlike the retained publisher registration, that carrier is closed
// and never reused after replacement.
func (r *ForwardingRegistration) ForwardToConnector(ctx context.Context) error {
	var input [muxsession.DatagramBurst]ForwardDatagram
	d := &r.toConnector
	for {
		n, err := d.source.ReceivePackets(ctx, input[:])
		if err != nil {
			return err
		}
		// a replacement can split a physical burst. never let an adjacent
		// packet borrow the destination revision of the first packet.
		for i := 0; i < n && err == nil; {
			revision := input[i].revision
			start := i
			for i < n && input[i].revision == revision {
				i++
			}
			ready := input[start:i]
			// the stable UDP reader consumes replay positions under this
			// exact destination revision before queueing. a stream also
			// distinguishes a crossed handoff from a fatal wire replay.
			if d.streamReplay != nil {
				ready = d.streamReplay.filter(ready, revision)
			}
			if len(ready) > 0 {
				err = r.sendForward(ctx, revision, ready, time.Now().Add(time.Second))
			}
		}
		releaseDatagrams(input[:n])
		if err != nil {
			return err
		}
	}
}

// keep the accepted prefix in order. the caller still owns the entire
// slice, including the rejected suffix, until the destination takes a record.
func (w *replayWindow) filter(frames []ForwardDatagram, revision carrierRevision) []ForwardDatagram {
	n := 0
	for i := range frames {
		f := &frames[i]
		if packet, ok := f.parse(f.Data); ok && w.acceptPacket(packet, revision) {
			if i != n {
				frames[n], frames[i] = frames[i], frames[n]
			}
			n++
		}
	}
	return frames[:n]
}

func (r *ForwardingRegistration) sendForward(ctx context.Context, revision carrierRevision, frames []ForwardDatagram, until time.Time) error {
	s := r.toConnector.destination
	c, err := s.enter(ctx, revision)
	if c == nil {
		return err
	}
	err = c.send(ctx, frames, until)
	if !r.fixed {
		s.finishSend(revision, c, err)
		return nil
	}
	// a service bridge cannot replace just its ingress leg.
	c.work.Done()
	if err == ErrFrameDropped {
		return nil
	}
	return err
}

func sendStreamFrames(ctx context.Context, c Carrier, frames []ForwardDatagram) error {
	var result error
	for _, frame := range frames {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		if err := c.Send(ctx, frame.Data); err != nil {
			if err != ErrFrameDropped {
				return err
			}
			result = err
		}
	}
	return result
}

// Close retires the publisher registration, not the slot or borrowed transport.
func (r *ForwardingRegistration) Close() error { return r.toConnector.source.Close() }
