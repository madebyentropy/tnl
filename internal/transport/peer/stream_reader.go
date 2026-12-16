package peer

import (
	"context"
	"io"
	"net"
	"runtime"
	"sync"

	yamux "github.com/libp2p/go-yamux/v5"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// a read can finish an old frame and start several new ones. only the
// first frame can span reads. keep its revision while fetching the rest.
type streamReader struct {
	buf        streamBurst
	start, end int
	revision   carrierRevision
	readErr    error
	terminal   error
}

// the receiver may keep a frame across the next read, including while a
// writer is blocked. never pin the whole read buffer for a small packet.
type streamRecord struct {
	source *SharedStreamCarrier
	bytes  [2 + tunnelv1.MaxPeerDeliveryBytes]byte
}

var streamRecords = sync.Pool{New: func() any { return new(streamRecord) }}

func (r *streamRecord) Release() {
	r.source = nil
	streamRecords.Put(r)
}

// only fetch more bytes for the first frame. never issue a speculative
// blocking read after a complete frame is available to the caller.
func (c *SharedStreamCarrier) readFrame(wait bool) (ForwardDatagram, error) {
	r := &c.reader
	revision := r.revision
	for {
		ready := r.buf[r.start:r.end]
		if len(ready) >= 2 {
			size, err := tunnelv1.PeerDeliveryFrameSize(ready)
			if err != nil {
				return ForwardDatagram{}, err
			}
			if len(ready) >= size {
				r.start += size
				record := streamRecords.Get().(*streamRecord)
				wire := record.bytes[:size:size]
				copy(wire, ready)
				p := c.pair
				d, data, packet, err := p.auth.OpenPacket(wire[2:])
				if err != nil || d != p.binding.Delivery || !p.binding.matches(packet, 1-p.binding.Role) {
					record.Release()
					return ForwardDatagram{}, tunnelv1.ErrPeerPacket
				}
				record.source = c
				return ForwardDatagram{Data: data, packet: packet, revision: revision, stream: record, wire: wire}, nil
			}
		}
		if !wait {
			return ForwardDatagram{}, nil
		}
		if r.readErr != nil {
			if len(ready) != 0 && r.readErr == io.EOF {
				return ForwardDatagram{}, io.ErrUnexpectedEOF
			}
			return ForwardDatagram{}, r.readErr
		}
		if r.start != 0 {
			r.end = copy(r.buf[:], ready)
			r.start = 0
		}
		r.revision = c.pair.forwardRevision()
		if r.end == 0 {
			revision = r.revision
		}
		n, err := c.Conn.Read(r.buf[r.end:])
		if n == 0 && err == nil {
			return ForwardDatagram{}, io.ErrNoProgress
		}
		r.end += n
		r.readErr = err
	}
}

func (c *SharedStreamCarrier) receivePackets(ctx context.Context, dst []ForwardDatagram) (int, error) {
	return c.readPackets(ctx, dst, nil)
}

func (c *SharedStreamCarrier) readPackets(ctx context.Context, dst []ForwardDatagram, installation *installedCarrier) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if err := c.reader.terminal; err != nil {
		return 0, err
	}
	p := c.pair
	p.owner.mu.Lock()
	if !c.currentLocked() {
		p.owner.mu.Unlock()
		return 0, net.ErrClosed
	}
	first := c.first
	c.first = ForwardDatagram{}
	p.owner.mu.Unlock()
	defer first.Release()
	if installation == nil {
		// independent callers own one read, not the installed stream.
		stop := interruptOnCancel(ctx, c.Close)
		defer stop()
	} else {
		installation.watchStream(ctx, c)
	}
	n := 0
	for inspected := 0; n < len(dst); inspected++ {
		if inspected == directBurst {
			if n != 0 {
				break
			}
			// a run of denied records spends the same budget as data. give
			// the other direction a turn before waiting for a valid frame.
			runtime.Gosched()
			inspected = 0
		}
		if err := context.Cause(ctx); err != nil {
			releaseDatagrams(dst[:n])
			return 0, err
		}
		frame := first
		if frame.Data != nil {
			// the introduction already consumed its replay position.
			first = ForwardDatagram{}
			if !p.binding.admit(frame.packet) {
				frame.Release()
				continue
			}
		} else {
			var err error
			frame, err = c.readFrame(n == 0)
			if err == nil && frame.Data == nil {
				break
			}
			if err == nil {
				p.owner.mu.Lock()
				if !c.currentLocked() {
					err = net.ErrClosed
				} else if !p.replay.acceptPacket(frame.packet, carrierRevision{}) {
					err = tunnelv1.ErrPeerPacket
				}
				p.owner.mu.Unlock()
			}
			if err != nil {
				frame.Release()
				if err == yamux.ErrStreamReset && (ctx.Err() != nil || p.ctx.Err() != nil) {
					err = net.ErrClosed
				}
				// deliver a valid prefix before reporting a malformed suffix.
				c.reader.terminal = err
				if n != 0 {
					break
				}
				return 0, err
			}
			if p.binding.admit(frame.packet) {
				p.binding.ObservePacket.packet(RelayWSS, Received, frame.packet)
			} else {
				frame.Release()
				continue
			}
		}
		dst[n] = frame
		n++
	}
	if err := context.Cause(ctx); err != nil {
		releaseDatagrams(dst[:n])
		return 0, err
	}
	if !c.current() {
		releaseDatagrams(dst[:n])
		return 0, net.ErrClosed
	}
	return n, nil
}
