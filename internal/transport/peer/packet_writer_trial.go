//go:build tnlquicfeedback && tnlquicbatch

package peer

import (
	"flag"
	"net"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

var writerReadyTrial = flag.Bool("tnl-quic-writer-ready", false, "check endpoint queue space before packing ordinary QUIC batches in test binaries")

func (t *SessionTransport) configurePacketWriter() {
	if t.transport.WritePacketBatch == nil || !*writerReadyTrial && !muxsession.SubmissionTrial() {
		return
	}
	e := t.packets
	w := new(quic.PacketWriter)
	if *writerReadyTrial {
		w.Blocked = e.writerBlocked
		t.transport.WritePacketBatch = func(data []byte, addr net.Addr, stride uint16) (int, error) {
			return e.submitBatch(data, addr, stride, nil)
		}
	}
	if muxsession.SubmissionTrial() {
		w.Submit = e.submitBatch
	}
	t.transport.PacketWriter = w
}

// the hint is advisory. never wait for endpoint locks in the QUIC loop.
// a missed or stale hint is handled at publication by the sole writer.
func (e *Endpoint) writerBlocked(addr net.Addr) <-chan struct{} {
	if addr != e.RemoteAddr() || !e.mu.TryLock() {
		return nil
	}
	defer e.mu.Unlock()
	p := e.paths[e.active]
	if p.failed || !e.bindingActive || !e.drainUntil.IsZero() || e.ctx.Err() != nil ||
		p.queue.capacity()-p.queue.count >= directBurst {
		return nil
	}
	if until, _ := e.write.snapshot(); !until.IsZero() {
		return nil
	}
	return p.queue.waitSpace()
}

func (e *Endpoint) wakePacketWriter() {
	e.mu.Lock()
	if p := e.paths[e.active]; p != nil {
		p.queue.notifySpace()
	}
	e.mu.Unlock()
}

type packetWrite struct {
	ready    bool
	receipts []quic.PacketSubmission
}

func (e *Endpoint) submitBatch(data []byte, addr net.Addr, stride uint16, receipts []quic.PacketSubmission) (int, error) {
	if addr != e.RemoteAddr() || len(data) == 0 || stride == 0 || stride > tunnelv1.MaxPeerPacketBytes ||
		len(data) > 64*int(stride) || receipts != nil && len(receipts) != (len(data)+int(stride)-1)/int(stride) {
		return 0, tunnelv1.ErrPeerPacket
	}
	return e.writeBatch(data, int(stride), packetWrite{ready: *writerReadyTrial, receipts: receipts})
}

// a packet already in QUIC's send queue can outlive the readiness hint.
// wait for space when the signed turn doesn't fit, never for a new packet.
// bound this extra wait by one existing pacing interval per batch. on
// timeout retain the normal bounded-queue drop and accounting behavior.
func (w *packetWrite) waitLocked(e *Endpoint, p *path, plan packetPlan, n int) {
	if !w.ready || p.queue.count+n <= p.queue.capacity() || p.failed || !e.bindingActive ||
		e.active != plan.index || e.bindingEpoch != plan.epoch || p.revision != plan.revision || !e.drainUntil.IsZero() {
		return
	}
	until, changed := e.write.snapshot()
	if !until.IsZero() {
		return
	}
	w.ready = false
	space := p.queue.waitSpace()
	e.mu.Unlock()
	timer := time.NewTimer(time.Millisecond)
	select {
	case <-space:
	case <-changed:
	case <-p.failedDone:
	case <-e.ctx.Done():
	case <-timer.C:
	}
	timer.Stop()
	e.mu.Lock()
	p.refreshRevisionLocked()
}

type frameSubmission struct {
	receipt *quic.PacketSubmission
	bytes   uint16
}

// move each admitted record to the network writer before the first
// stream byte can be queued. unadmitted buffers still settle on release.
func writeRecords(conn net.Conn, data []byte, frames []queuedFrame, original, ends []int) (int, error) {
	var records []muxsession.RecordSubmission
	for i, index := range original {
		d := frames[index].buffer
		if d != nil && d.submission.receipt != nil {
			// passing records to the stream makes the backing array escape.
			// leave untracked writes, including relay forwarding, allocation-free.
			if records == nil {
				records = make([]muxsession.RecordSubmission, 0, directBurst)
			}
			records = append(records, muxsession.RecordSubmission{End: uint64(ends[i]), Bytes: d.submission.bytes, Receipt: d.submission.receipt})
			d.submission = frameSubmission{}
		}
	}
	if records == nil {
		return conn.Write(data)
	}
	return muxsession.WriteRecords(conn, data, records)
}

func (w *packetWrite) track(plan packetPlan, frames []queuedFrame) {
	if w.receipts == nil {
		return
	}
	path := quic.PacketPath{Slot: uint64(plan.index), Revision: plan.revision.revision, Epoch: plan.epoch}
	parts := len(frames) / plan.count
	for i := range plan.count {
		r := &w.receipts[i]
		r.Start(path, parts)
		for _, frame := range frames[i*parts : (i+1)*parts] {
			frame.buffer.submission = frameSubmission{r, uint16(len(frame.data) - tunnelv1.PeerPacketOverhead)}
		}
	}
	w.receipts = w.receipts[plan.count:]
}

// ownership follows the buffer all the way through a delayed UDP turn,
// direct socket fallback, or a compacted stream write. release settles
// every other case as a drop, including retirement and shutdown.
func (d *deliveryDatagram) submitted() {
	if d != nil && d.submission.receipt != nil {
		d.submission.receipt.Finish(d.submission.bytes)
		d.submission = frameSubmission{}
	}
}

func (s *frameSubmission) discarded() {
	if s.receipt != nil {
		s.receipt.Finish(0)
		*s = frameSubmission{}
	}
}
