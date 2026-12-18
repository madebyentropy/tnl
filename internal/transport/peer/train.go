package peer

import (
	"context"
	"net"
	"os"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

const trainFrames = 2 * directBurst

// the path's one sender borrows its ready prefix in place. the extra turn
// keeps that storage out of reach of producers until the sender returns.
// Endpoint.mu protects the indices; only the sender touches a borrowed slice.
type frameQueue struct {
	frames []queuedFrame
	head   int
	count  int
	ready  chan struct{}
	space  chan struct{}
}

func newFrameQueue(capacity int) frameQueue {
	return frameQueue{frames: make([]queuedFrame, capacity+directTurn), ready: make(chan struct{}, 1)}
}

func (q *frameQueue) capacity() int { return max(0, len(q.frames)-directTurn) }

func (q *frameQueue) publish(frames []queuedFrame) int {
	n := min(len(frames), q.capacity()-q.count)
	if n == 0 {
		return 0
	}
	tail := (q.head + q.count) % len(q.frames)
	first := copy(q.frames[tail:], frames[:n])
	copy(q.frames, frames[first:n])
	q.count += n
	if q.count == n {
		q.ready <- struct{}{}
	}
	return n
}

// never cross a probe, a flush, or a change in admission or size proof.
func (q *frameQueue) take(limit int) []queuedFrame {
	frames := q.frames[q.head:min(len(q.frames), q.head+min(limit, q.count))]
	first := &frames[0]
	n := 1
	if first.kind == tunnelv1.PeerData {
		whole := len(first.data) > tunnelv1.MaxPeerFrameBytes
		for n < len(frames) {
			next := &frames[n]
			if next.kind != first.kind || next.epoch != first.epoch || next.revision != first.revision ||
				(len(next.data) > tunnelv1.MaxPeerFrameBytes) != whole {
				break
			}
			n++
		}
	}
	q.head = (q.head + n) % len(q.frames)
	q.count -= n
	if q.count > 0 {
		q.ready <- struct{}{}
	}
	q.notifySpace()
	return frames[:n:n]
}

func (q *frameQueue) waitSpace() <-chan struct{} {
	if q.space == nil {
		q.space = make(chan struct{})
	}
	return q.space
}

func (q *frameQueue) notifySpace() {
	if q.space != nil {
		close(q.space)
		q.space = nil
	}
}

func releaseFrames(frames []queuedFrame) {
	for i := range frames {
		frames[i].buffer.release()
	}
	clear(frames)
}

// reserve sequence numbers and capture the exact binding. the session key
// never changes. signing outside the lock lets receipt and revocation proceed;
// the reservation itself confers no authority to enqueue or submit.
type packetPlan struct {
	index      int
	revision   carrierRevision
	epoch      uint64
	generation uint64
	first      uint64
	stride     int
	count      int
	discover   bool
	sign       tunnelv1.PeerPacketAuth
}

func (e *Endpoint) planLocked(size, count int) packetPlan {
	e.chooseLocked()
	index := e.active
	p := e.paths[index]
	plan := packetPlan{index: index, revision: p.revision, epoch: e.bindingEpoch,
		generation: uint64(e.binding.Generation), stride: tunnelv1.PeerFragmentBytes, sign: e.signerLocked()}
	if size > plan.stride || size == plan.stride && e.sizing.reduced() {
		if index < relayPathCount && p.pacer == nil && p.revision.available() {
			p.pacer = newPacketPacer()
			if d := p.revision.datagrams(); d != nil {
				p.size = &packetSize{relay: d.peer}
				plan.discover = true
			}
		}
		// a packet built to the smaller budget still drives discovery.
		// only a live proof can change how a larger packet is submitted.
		proved := false
		if p.size != nil {
			p.size.needed = true
			proved = p.size.proved(time.Now())
		}
		e.sizing.preferSmall(index < relayPathCount && !proved)
		if size > plan.stride && proved {
			plan.stride = tunnelv1.MaxPeerPacketBytes
		}
	}
	limit := directBurst
	if plan.stride == tunnelv1.MaxPeerPacketBytes {
		limit = trainFrames
	}
	if plan.discover || !e.drainUntil.IsZero() {
		// start size discovery immediately after the first data packet.
		count = 1
	}
	plan.count = min(count, limit/((size+plan.stride-1)/plan.stride))
	plan.first = e.seq.Add(uint64(plan.count)) - uint64(plan.count) + 1
	return plan
}

func (e *Endpoint) signerLocked() tunnelv1.PeerPacketAuth {
	if e.signer == nil {
		signer := tunnelv1.NewPeerPacketAuth(e.config.Key).WithWholeDirect().WithWholeRelay()
		e.signer = &signer
	}
	return *e.signer
}

func signFrame(auth tunnelv1.PeerPacketAuth, packet tunnelv1.PeerPacket, revision carrierRevision, epoch uint64) (queuedFrame, error) {
	buf := deliveryDatagrams.Get().(*deliveryDatagram)
	frame, err := auth.SignTo(buf.data[tunnelv1.PeerDeliveryHeaderBytes:], packet)
	if err != nil {
		buf.release()
		return queuedFrame{}, err
	}
	return queuedFrame{epoch: epoch, revision: revision, kind: packet.Kind, data: frame, buffer: buf}, nil
}

func (p packetPlan) prepare(dst []queuedFrame, role uint8, data []byte, size int) (int, error) {
	packet := tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sender: role, Path: uint8(p.index),
		BindingGeneration: p.generation, Total: uint16(size), Sequence: p.first}
	n := 0
	for i := range p.count {
		for offset := 0; offset < size; offset += p.stride {
			packet.Fragment = uint8(offset / p.stride)
			packet.Payload = data[i*size+offset : i*size+min(offset+p.stride, size)]
			frame, err := signFrame(p.sign, packet, p.revision, p.epoch)
			if err != nil {
				releaseFrames(dst[:n])
				return 0, err
			}
			dst[n] = frame
			n++
		}
		packet.Sequence++
	}
	return n, nil
}

// writePackets is the sole data producer. a short tail has its own total
// and sequence. accepted prefixes include local drops (QUIC owns recovery).
func (e *Endpoint) writePackets(data []byte, size int) (int, error) {
	return e.writeBatch(data, size, packetWrite{})
}

func (e *Endpoint) writeBatch(data []byte, size int, write packetWrite) (int, error) {
	var storage [trainFrames]queuedFrame
	sent := 0
	for sent < len(data) {
		size = min(size, len(data)-sent)
		deadline, changed := e.write.snapshot()
		e.mu.Lock()
		if err := e.writeErrorLocked(); err != nil {
			e.mu.Unlock()
			return sent, err
		}
		if !e.bindingActive {
			e.mu.Unlock()
			return len(data), nil
		}
		plan := e.planLocked(size, (len(data)-sent)/size)
		e.mu.Unlock()
		n, err := plan.prepare(storage[:], e.config.Role, data[sent:], size)
		if err != nil {
			return sent, err
		}
		frames := storage[:n]
		write.track(plan, frames)
		e.mu.Lock()
		p := e.paths[plan.index]
		p.refreshRevisionLocked()
		write.waitLocked(e, p, plan, n)
		if err := e.writeErrorLocked(); err != nil {
			e.mu.Unlock()
			releaseFrames(frames)
			return sent, err
		}
		sent += plan.count * size
		whole := plan.stride == tunnelv1.MaxPeerPacketBytes
		if !e.bindingActive || plan.epoch != e.bindingEpoch || p.failed || plan.revision != p.revision ||
			plan.index == Direct && !e.directHealthyLocked(time.Now()) || whole && !p.size.proved(time.Now()) {
			p.stats.DroppedFrames += uint64(n)
			e.mu.Unlock()
			releaseFrames(frames)
			continue
		}
		drain := e.drainUntil
		accepted := e.publishLocked(plan.index, frames)
		if plan.discover && accepted == n && drain.IsZero() {
			e.probeSizeLocked(plan.index, p, time.Now())
		}
		depth := p.queue.count
		turn := directBurst
		if whole {
			turn = directTurn
		}
		var pace *packetPacer
		if accepted > 0 && depth >= turn && drain.IsZero() && deadline.IsZero() {
			pace = p.pacer.startLocked()
		}
		e.mu.Unlock()
		if pace != nil {
			pace.wait(&e.mu, e.ctx.Done(), changed, time.Millisecond)
		} else if accepted > 0 {
			yieldPacketBurst(depth, packetQueue)
		}
		if !drain.IsZero() {
			if err := e.drainPath(p, plan.revision, drain); err != nil {
				return sent, err
			}
		}
	}
	return sent, nil
}

func (e *Endpoint) writeErrorLocked() error {
	if e.write.expired() {
		return os.ErrDeadlineExceeded
	}
	if e.ctx.Err() != nil {
		return net.ErrClosed
	}
	return nil
}

func (e *Endpoint) drainPath(p *path, revision carrierRevision, until time.Time) error {
	ctx, cancel := context.WithDeadline(e.ctx, until)
	defer cancel()
	if err := e.flush(ctx, p); err != nil {
		return err
	}
	if d := revision.datagrams(); d != nil {
		return d.flush(ctx)
	}
	return nil
}

func (e *Endpoint) publishLocked(index int, frames []queuedFrame) int {
	p := e.paths[index]
	n := p.queue.publish(frames)
	p.stats.PeakQueuedFrames = max(p.stats.PeakQueuedFrames, p.queue.count)
	if dropped := len(frames) - n; dropped != 0 {
		p.stats.DroppedFrames += uint64(dropped)
		p.stats.QueueDrops += uint64(dropped)
		p.quality.pressure.drop(time.Now(), p.queue.capacity())
		if observe := e.config.ObservePacket; observe != nil {
			for _, frame := range frames[n:] {
				if carrier, ok := frame.revision.packetCarrier(index); ok {
					event := PacketEvent{carrier, uint8(index), Attempted, frame.kind, len(frame.data) - tunnelv1.PeerPacketOverhead}
					observe(event)
					event.Stage = SendDropped
					observe(event)
				}
			}
		}
		releaseFrames(frames[n:])
	}
	return n
}
