//go:build tnlquicfeedback && tnlquicbatch

package muxsession

import (
	"encoding/binary"
	"errors"
	"flag"
	"net"
	"sync"
	"testing"

	yamux "github.com/libp2p/go-yamux/v5"
	quic "github.com/quic-go/quic-go"
)

var submissionTrial = flag.Bool("tnl-quic-submission", false, "report physical packet submission to QUIC in test binaries")

func SubmissionTrial() bool { return testing.Testing() && *submissionTrial }

// RecordSubmission ends at a byte offset in a single stream write.
// only the receipt survives that call, never the caller's packet buffer.
type RecordSubmission struct {
	End     uint64
	Bytes   uint16
	Receipt *quic.PacketSubmission
}

type recordWriter interface {
	WriteRecords([]byte, []RecordSubmission) (int, error)
}

// WriteRecords transfers the receipts even on error. an unknown wrapper
// must never turn acceptance by an asynchronous queue into a completion.
func WriteRecords(c net.Conn, p []byte, records []RecordSubmission) (int, error) {
	if w, ok := c.(recordWriter); ok {
		return w.WriteRecords(p, records)
	}
	for _, r := range records {
		r.Receipt.Finish(0)
	}
	return 0, errors.ErrUnsupported
}

type networkSubmissions struct {
	mu     sync.Mutex
	closed bool
	active map[uint32]*streamSubmissions
}

type streamSubmissions struct {
	writer sync.Mutex
	// protected by networkSubmissions.mu, including untracked introduction
	// bytes, probes, and a write still blocked on stream credit.
	off, end uint64
	pending  []RecordSubmission
}

func (s *streamSubmissions) writeStream(owner *yamuxSession, stream *yamux.Stream, p []byte) (int, error) {
	if !SubmissionTrial() || len(p) == 0 {
		return stream.Write(p)
	}
	return s.write(&owner.owned.submissions, stream.StreamID(), p, nil, stream.Write)
}

func (s *yamuxStream) WriteRecords(p []byte, records []RecordSubmission) (int, error) {
	n, err := s.writes.write(&s.owner.owned.submissions, s.StreamID(), p, records, s.Stream.Write)
	return n, s.operationError(err)
}

// yamux copies data to an asynchronous queue. register boundaries before
// queueing: the network writer can finish before Stream.Write returns.
func (s *streamSubmissions) write(q *networkSubmissions, id uint32, p []byte, records []RecordSubmission, write func([]byte) (int, error)) (int, error) {
	s.writer.Lock()
	defer s.writer.Unlock()
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		for _, r := range records {
			r.Receipt.Finish(0)
		}
		// the writer has joined. let yamux return its exact terminal cause.
		return write(p)
	}
	if q.active == nil {
		q.active = make(map[uint32]*streamSubmissions)
	}
	q.active[id] = s
	for _, r := range records {
		r.End += s.end
		s.pending = append(s.pending, r)
	}
	s.end += uint64(len(p))
	q.mu.Unlock()
	n, err := write(p)
	if n != len(p) {
		q.mu.Lock()
		if q.active[id] == s {
			s.end -= uint64(len(p) - n)
			for i := len(s.pending) - 1; i >= 0 && s.pending[i].End > s.end; i-- {
				s.pending[i].Receipt.Finish(0)
				s.pending[i] = RecordSubmission{}
				s.pending = s.pending[:i]
			}
			q.retire(id, s)
		}
		q.mu.Unlock()
	}
	return n, err
}

func (q *networkSubmissions) retire(id uint32, s *streamSubmissions) {
	if s.off == s.end {
		delete(q.active, id)
		s.off, s.end = 0, 0
	}
}

// yamux v5.1.0 writes one frame per network call. a record can span
// several frames. count its last byte only after the WebSocket accepted it.
func (q *networkSubmissions) complete(p []byte, n int) {
	if !SubmissionTrial() || len(p) <= yamuxHeaderBytes || p[1] != yamuxReceiptData {
		return
	}
	if n < 0 || n > len(p) || int(binary.BigEndian.Uint32(p[8:])) != len(p)-yamuxHeaderBytes {
		panic("invalid yamux submission")
	}
	id := binary.BigEndian.Uint32(p[4:])
	q.mu.Lock()
	defer q.mu.Unlock()
	s := q.active[id]
	if s == nil {
		return
	}
	s.off += uint64(max(n-yamuxHeaderBytes, 0))
	k := 0
	for _, r := range s.pending {
		if r.End > s.off {
			break
		}
		r.Receipt.Finish(r.Bytes)
		k++
	}
	if k > 0 {
		left := copy(s.pending, s.pending[k:])
		clear(s.pending[left:])
		s.pending = s.pending[:left]
	}
	q.retire(id, s)
}

// Session.Close joins the physical writer. only then can we reject
// accepted stream bytes that never reached a WebSocket write.
func (q *networkSubmissions) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	for _, s := range q.active {
		for _, r := range s.pending {
			r.Receipt.Finish(0)
		}
		s.pending = nil
	}
	q.active = nil
}
