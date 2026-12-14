package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type peerControlPending struct {
	request tunnelv1.PeerControlMessage
	result  chan error
	decided bool
}

// PeerControl owns one inner stream's request/reply reader. the shared delivery
// gate protects framing; authorization stays in the supplied role handler.
type PeerControl struct {
	ctx      context.Context
	cancel   context.CancelCauseFunc
	stream   muxsession.Stream
	handler  func(context.Context, tunnelv1.PeerControlMessage) error
	delivery ControlDelivery
	gate     chan struct{}
	mu       sync.Mutex
	next     uint64
	received uint64
	outgoing int
	pending  map[uint64]*peerControlPending
	limit    int
	closed   bool
	uses     sync.WaitGroup
	handlers sync.WaitGroup
	slots    chan struct{}
	done     chan struct{}
	replies  chan tunnelv1.PeerControlMessage
	writes   sync.WaitGroup
	resetErr error
}

func NewPeerControl(parent context.Context, stream muxsession.Stream, limit int, handler func(context.Context, tunnelv1.PeerControlMessage) error) (*PeerControl, error) {
	if parent == nil || stream == nil || limit <= 0 || handler == nil {
		return nil, errors.New("peer control requires lifetime, stream, capacity, and handler")
	}
	ctx, cancel := context.WithCancelCause(parent)
	c := &PeerControl{ctx: ctx, cancel: cancel, stream: stream, handler: handler, gate: make(chan struct{}, 1), pending: make(map[uint64]*peerControlPending), limit: limit, slots: make(chan struct{}, limit), done: make(chan struct{}), replies: make(chan tunnelv1.PeerControlMessage, limit)}
	c.delivery.failed = cancel
	c.writes.Go(c.sendReplies)
	go c.receive()
	return c, nil
}

func (c *PeerControl) Done() <-chan struct{} { return c.ctx.Done() }
func (c *PeerControl) Err() error            { return context.Cause(c.ctx) }

func (c *PeerControl) Request(ctx context.Context, request tunnelv1.PeerControlMessage) (result error) {
	until, ok := ctx.Deadline()
	if !ok || !until.After(time.Now()) {
		return context.DeadlineExceeded
	}
	request.Number, request.Reply, request.Deadline = 1, false, until.UTC()
	if err := request.Validate(); err != nil {
		return err
	}
	c.mu.Lock()
	if c.closed || c.ctx.Err() != nil || c.outgoing >= c.limit || c.next == math.MaxUint64 {
		c.mu.Unlock()
		return errors.Join(&ProtocolError{Code: tunnelv1.CapacityExceeded}, c.Err())
	}
	p := &peerControlPending{request: request, result: make(chan error, 1)}
	request.Number = 0
	c.outgoing++
	c.uses.Add(1)
	c.mu.Unlock()
	defer c.uses.Done()
	defer func() { c.mu.Lock(); delete(c.pending, request.Number); c.outgoing--; c.mu.Unlock() }()
	call, finish := connectorControlCall(ctx, c.ctx)
	defer finish()
	shared, err := c.delivery.write(call, c.stream, c.gate, func(out io.Writer) error {
		// allocate under the framing gate so receive order is monotonic even
		// when callers race or abandon the queue before writing.
		c.mu.Lock()
		if c.next == math.MaxUint64 {
			c.mu.Unlock()
			return &ProtocolError{Code: tunnelv1.CapacityExceeded}
		}
		c.next++
		request.Number = c.next
		p.request = request
		c.pending[request.Number] = p
		c.mu.Unlock()
		return tunnelv1.WritePeerControl(out, request)
	})
	if shared {
		c.cancel(err)
	}
	if err != nil {
		return err
	}
	select {
	case result = <-p.result:
	case <-call.Done():
		result = context.Cause(call)
	}
	if !until.After(time.Now()) {
		result = errors.Join(result, context.DeadlineExceeded)
	}
	return errors.Join(result, context.Cause(call))
}

func (c *PeerControl) receive() {
	interrupted := make(chan struct{})
	stop := context.AfterFunc(c.ctx, func() { defer close(interrupted); c.resetErr = c.stream.Reset(0) })
	defer func() {
		c.cancel(context.Canceled)
		if !stop() {
			<-interrupted
		} else {
			c.resetErr = c.stream.Reset(0)
		}
		c.handlers.Wait()
		c.writes.Wait()
		close(c.done)
	}()
	for {
		message, err := tunnelv1.ReadPeerControl(c.stream)
		if err != nil {
			if c.ctx.Err() == nil {
				c.cancel(err)
			}
			return
		}
		if message.Reply {
			c.mu.Lock()
			p := c.pending[message.Number]
			invalid := message.Number > c.next || p != nil && (p.decided || p.request.Kind != message.Kind || !p.request.Deadline.Equal(message.Deadline))
			if p != nil && !invalid {
				var result error
				if message.Code != "" {
					result = &ProtocolError{Code: message.Code}
				}
				select {
				case p.result <- result:
					p.decided = true
				default:
					invalid = true
				}
			}
			c.mu.Unlock()
			if invalid {
				c.cancel(errors.New("peer control result binding mismatch"))
				return
			}
			continue
		}
		if message.Number <= c.received {
			c.cancel(errors.New("peer control request replay"))
			return
		}
		c.received = message.Number
		select {
		case c.slots <- struct{}{}:
			c.handlers.Go(func() {
				defer func() { <-c.slots }()
				until := minTime(message.Deadline, time.Now().Add(handshakeTimeout))
				call, finish := context.WithDeadline(c.ctx, until)
				err := context.Cause(call)
				if err == nil {
					err = c.handler(call, message)
				}
				reply := tunnelv1.PeerControlMessage{Number: message.Number, Kind: message.Kind, Reply: true, Deadline: message.Deadline}
				if err != nil || call.Err() != nil {
					reply.Code = tunnelv1.Unavailable
					var protocol *ProtocolError
					if errors.As(err, &protocol) {
						reply.Code = protocol.Code
					}
				}
				finish()
				c.queueReply(reply)
			})
		default:
			c.queueReply(tunnelv1.PeerControlMessage{Number: message.Number, Kind: message.Kind, Reply: true, Deadline: message.Deadline, Code: tunnelv1.CapacityExceeded})
		}
	}
}

func (c *PeerControl) queueReply(reply tunnelv1.PeerControlMessage) {
	select {
	case c.replies <- reply:
	default:
		// response backlog exhaustion drops only this new exchange. its
		// original request deadline remains fixed; live streams stay intact.
	}
}

func (c *PeerControl) sendReplies() {
	for {
		select {
		case <-c.ctx.Done():
			return
		case reply := <-c.replies:
			if !reply.Deadline.After(time.Now()) {
				continue
			}
			call, finish := context.WithDeadline(c.ctx, reply.Deadline)
			shared, err := c.delivery.write(call, c.stream, c.gate, func(out io.Writer) error {
				return writePeerReply(out, reply)
			})
			finish()
			if shared {
				c.cancel(err)
				return
			}
		}
	}
}

func writePeerReply(out io.Writer, reply tunnelv1.PeerControlMessage) error {
	// submit the length and payload together. only an expired reply with no
	// accepted bytes can be discarded like an expired entry in the reply queue.
	var frame bytes.Buffer
	if err := tunnelv1.WritePeerControl(&frame, reply); err != nil {
		return err
	}
	n, err := frame.WriteTo(out)
	if n == 0 && !reply.Deadline.After(time.Now()) && controlSocketDeadlineOnly(err) {
		return nil
	}
	return err
}

func (c *PeerControl) Close() error {
	cleanup := c.CloseCleanup()
	err := c.Err()
	if err == context.Canceled || muxsession.NormalSessionCloseOnly(err) {
		err = nil
	}
	return errors.Join(err, cleanup)
}

// CloseCleanup joins owned work and reports physical cleanup separately from
// the control operation's terminal cause, which remains available through Err.
func (c *PeerControl) CloseCleanup() error {
	c.mu.Lock()
	c.closed = true
	c.cancel(context.Canceled)
	c.mu.Unlock()
	<-c.done
	c.uses.Wait()
	return c.resetErr
}
