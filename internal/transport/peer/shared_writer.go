package peer

import (
	"context"
	"io"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	quic "github.com/quic-go/quic-go"
)

// one writer owns these arrays for the session. members are distinct even
// when a small number of busy peers fill several rounds of the same turn.
type deliveryTurn struct {
	frames  [muxsession.DatagramBurst]*deliveryDatagram
	packets [muxsession.DatagramBurst][]byte
	members [muxsession.DatagramBurst]*sharedPeer
	n, size int
	refused *sharedPeer
}

func (s *SharedDatagrams) writeLoop() {
	var turn deliveryTurn
	check := turn.check
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.wake:
		}
		for {
			s.mu.Lock()
			turn.finishLocked()
			if turn.n == 0 && s.ctx.Err() == nil {
				s.takeLocked(&turn)
			}
			s.sending = turn.n != 0
			if !s.sending {
				s.mu.Unlock()
				break
			}
			ctx := turn.members[0].ctx
			if turn.size > 1 {
				// retirement interrupts a blocked mixed call. reuse the context
				// until then, without one cancellation hook per queued packet.
				if s.mixed == nil {
					s.mixed, s.interrupt = context.WithCancel(s.ctx)
				}
				ctx = s.mixed
			}
			s.mu.Unlock()
			s.submit(&turn, ctx, check)
		}
	}
}

// take one packet per ready registration in strict rotation. when only one
// is left it owns the remainder. never wait for a peer to fill a burst.
func (s *SharedDatagrams) takeLocked(t *deliveryTurn) {
	for s.queued > 0 && t.n < len(t.frames) {
		p := s.order[s.next]
		s.next = (s.next + 1) % len(s.order)
		if len(p.out) == 0 {
			continue
		}
		if !p.sending {
			p.sending = true
			p.submitting.Add(1)
			t.members[t.size] = p
			t.size++
		}
		count := 1
		if s.queued == len(p.out) {
			count = min(len(p.out), len(t.frames)-t.n)
		}
		copy(t.frames[t.n:], p.out[:count])
		t.n += count
		s.queued -= count
		for i := range count {
			p.pacer.dequeueLocked(len(p.out) - i - 1)
		}
		n := copy(p.out, p.out[count:])
		clear(p.out[n:])
		p.out = p.out[:n]
	}
}

// a refused or interrupted mixed call can leave a live sibling's untouched
// suffix. finish everyone else before that sibling can block again.
func (t *deliveryTurn) finishLocked() {
	keep := 0
	for _, p := range t.members[:t.size] {
		if t.contains(p) {
			t.members[keep] = p
			keep++
			continue
		}
		p.sending = false
		if p.drained != nil && len(p.out) == 0 {
			close(p.drained)
			p.drained = nil
		}
		p.submitting.Done()
	}
	clear(t.members[keep:t.size])
	t.size = keep
}

func (t *deliveryTurn) contains(p *sharedPeer) bool {
	for _, d := range t.frames[:t.n] {
		if d.peer == p {
			return true
		}
	}
	return false
}

func (d *deliveryDatagram) current() bool {
	return d.peer.ctx.Err() == nil && d.peer.binding.admit(d.header) &&
		(d.stream == nil || d.stream.admitsSource(d.header)) &&
		(d.retired == nil || d.retired.Err() == nil) && (d.until.IsZero() || time.Now().Before(d.until))
}

// the socket can ask about a different range after a partial write. no
// admission from preparation or a previous call survives a socket wait.
func (t *deliveryTurn) check(first, end int) bool {
	for _, d := range t.frames[first:end] {
		if !d.current() {
			t.refused = d.peer
			return false
		}
	}
	for i := first; i < end; {
		d := t.frames[i]
		j := i + 1
		for j < end && t.frames[j].fence == d.fence && t.frames[j].peer == d.peer {
			j++
		}
		if e := d.fence.endpoint; e != nil && !e.relayWriteCurrent(d.fence, t.frames[i:j]) {
			t.refused = d.peer
			return false
		}
		i = j
	}
	return true
}

func (s *SharedDatagrams) drop(d *deliveryDatagram) {
	p := d.peer
	d.observe(p, SendDropped)
	d.release()
	if p.ctx.Err() == nil {
		s.mu.Lock()
		p.drops++
		s.drops++
		s.mu.Unlock()
	}
}

func (s *SharedDatagrams) submit(t *deliveryTurn, ctx context.Context, check muxsession.DatagramCheck) {
	ready := 0
	for _, d := range t.frames[:t.n] {
		if !d.current() {
			s.drop(d)
			continue
		}
		t.frames[ready], t.packets[ready] = d, d.wire()
		ready++
	}
	var err error
	sent := 0
	if ready != 0 {
		sent, err = s.conn.SendDatagrams(ctx, t.packets[:ready], check)
		if err == nil && sent != ready {
			err = io.ErrShortWrite
		}
	}
	// a registration can lose its size proof without invalidating a
	// sibling's smaller packets. exclude that peer from the untouched
	// suffix just as for a refused admission. congestion remains final.
	interrupted := err != nil && ctx.Err() != nil && failure.Only(err, context.Cause(ctx))
	resume := interrupted || err == muxsession.ErrDatagramRefused && t.refused != nil
	if err != nil && !interrupted && err != muxsession.ErrDatagramCongestion && err != muxsession.ErrDatagramRefused {
		// an error after a full prefix belongs to its last record; otherwise
		// it belongs to the first failed record, never an unrelated sibling.
		p := t.frames[min(sent, ready-1)].peer
		if _, tooLarge := err.(*quic.DatagramTooLargeError); tooLarge {
			p.tooLarge.Add(1)
			t.refused = p
			resume = true
		} else {
			s.writeFailure(p, err)
		}
	}
	keep := 0
	for i, d := range t.frames[:ready] {
		switch {
		case i < sent:
			d.observe(d.peer, Submitted)
			d.release()
		case resume && t.size > 1 && d.peer != t.refused && d.peer.ctx.Err() == nil:
			t.frames[keep] = d
			keep++
		default:
			s.drop(d)
		}
	}
	clear(t.frames[keep:t.n])
	clear(t.packets[:ready])
	t.n, t.refused = keep, nil
}

func (s *SharedDatagrams) writeFailure(p *sharedPeer, err error) {
	terminated := s.outer != nil && muxsession.SessionCloseCauseOnly(s.outer, err)
	if !terminated && !muxsession.NormalSessionCloseOnly(err) {
		p.writeErr = err
		if s.writeErr == nil {
			s.writeErr = err
		}
	}
	if p.ctx.Err() == nil {
		s.cancel()
	}
}
