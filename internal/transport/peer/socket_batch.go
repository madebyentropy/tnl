//go:build !js || !wasm

package peer

import (
	"io"
	"net"
	"runtime"

	"golang.org/x/net/ipv4"
)

type socketBatchWriter struct {
	send     func([]ipv4.Message, int) (int, error)
	messages [directBurst]ipv4.Message
	buffers  [directBurst][]byte
}

// use sendmmsg only on the original UDP socket or a wrapper that explicitly
// handles batch writes. unwrapping a packet connection could skip its policy.
func newSocketBatchWriter(packet net.PacketConn) *socketBatchWriter {
	if runtime.GOOS != "linux" {
		return nil
	}
	switch c := packet.(type) {
	case *net.UDPConn:
		return &socketBatchWriter{send: ipv4.NewPacketConn(c).WriteBatch}
	case interface {
		WriteBatch([]ipv4.Message, int) (int, error)
	}:
		return &socketBatchWriter{send: c.WriteBatch}
	}
	return nil
}

// the socket writer owns the message descriptors. all entries in one burst
// belong to one nominated remote, candidate lifetime and deadline.
func (w *socketBatchWriter) write(m *socketICEMux, first *iceSocketWrite) {
	var requests [directBurst]*iceSocketWrite
	count := first.burst
	requests[0] = first
	for i := 1; i < count; i++ {
		requests[i] = <-m.writes
	}
	for i, request := range requests[:count] {
		w.buffers[i] = request.data[:request.size:request.size]
		w.messages[i] = ipv4.Message{Buffers: w.buffers[i : i+1 : i+1], Addr: request.addr}
	}
	n, err := 0, first.check()
	if err == nil {
		n, err = w.send(w.messages[:count], 0)
		if n < 0 || n > count {
			n = 0
			if err == nil {
				err = io.ErrShortWrite
			}
		}
		if n == 0 && err == nil {
			err = io.ErrShortWrite
		}
	}
	for i, request := range requests[:count] {
		size := w.messages[i].N
		w.buffers[i], w.messages[i] = nil, ipv4.Message{}
		switch {
		case i == count-1 && n == count && err != nil:
			// a wrapper may report a terminal error alongside the entire
			// accepted prefix. preserve the error even without a suffix.
			request.result <- iceSocketWriteResult{n: size, err: err}
		case i < n:
			request.result <- iceSocketWriteResult{n: size}
		case err != nil:
			request.result <- iceSocketWriteResult{err: err}
		default:
			// sendmmsg can stop at the first unsent datagram without an
			// error. only that untouched suffix still needs submission.
			m.writeOne(request)
		}
	}
}
