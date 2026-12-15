package peer

import (
	"context"
	"time"
)

// ForwardingRegistration owns both directions of one relay bridge. the publisher
// registration, destination admission fence, and replay windows survive connector
// replacement. each direction has one worker, joined by the role owner.
type ForwardingRegistration struct {
	publisher   forwardingCarrier
	connector   *CarrierSlot
	fixed       bool // ingress repairs replace the entire registration
	toPublisher replayWindow
	toConnector replayWindow
}

// forwarding carriers stamp the destination revision at transport admission,
// before any shared input queue. a dequeue cannot give old work a new carrier.
type forwardingCarrier interface {
	Carrier
	receiveForward(context.Context) (queuedFrame, error)
}

// ForwardToPublisher fences reads from removed connector carriers, but joins
// entered publisher sends within their original one-second timeout and authority.
// interrupting a retained publisher stream could leave a partial frame; any send
// error ends this direction so that the role owner retires the registration.
func (r *ForwardingRegistration) ForwardToPublisher(ctx context.Context) error {
	var previous DatagramEnvelope
	defer func() { previous.Release() }()
	for {
		previous.Release()
		input, revision, err := r.connector.receiveCarrier(ctx, nil, r.fixed)
		frame := input.raw
		previous = input.envelope
		if err != nil {
			return err
		}
		if !r.toPublisher.acceptRevision(frame, revision) {
			continue
		}
		until := time.Now().Add(time.Second)
		source, err := r.connector.enter(ctx, revision)
		if source == nil {
			if err != nil {
				return err
			}
			continue
		}
		if d, ok := r.publisher.(*SharedDatagramCarrier); ok {
			err = d.SendBefore(ctx, frame, input.envelope, until, nil)
		} else {
			call, cancel := context.WithDeadline(ctx, until)
			err = r.publisher.Send(call, frame)
			cancel()
		}
		source.work.Done()
		if err != nil && err != ErrFrameDropped {
			return err
		}
	}
}

// ForwardToConnector fences queued and entered sends into a removed connector
// carrier. unlike the retained publisher registration, that carrier is closed
// and never reused after replacement.
func (r *ForwardingRegistration) ForwardToConnector(ctx context.Context) error {
	for {
		frame, err := r.publisher.receiveForward(ctx)
		if err != nil {
			return err
		}
		if !r.toConnector.acceptRevision(frame.data, frame.revision) {
			frame.envelope.Release()
			continue
		}
		until := time.Now().Add(time.Second)
		err = r.sendForward(ctx, frame, until)
		frame.envelope.Release()
		if err != nil {
			return err
		}
	}
}

func (r *ForwardingRegistration) sendForward(ctx context.Context, frame queuedFrame, until time.Time) error {
	s := r.connector
	c, err := s.enter(ctx, frame.revision)
	if c == nil {
		return err
	}
	err = c.send(ctx, frame.data, frame.envelope, until)
	if !r.fixed {
		s.finishSend(frame.revision, c, err)
		return nil
	}
	// a service bridge cannot replace just its ingress leg.
	c.work.Done()
	if err == ErrFrameDropped {
		return nil
	}
	return err
}

// Close retires the publisher registration, not the slot or borrowed transport.
func (r *ForwardingRegistration) Close() error { return r.publisher.Close() }
