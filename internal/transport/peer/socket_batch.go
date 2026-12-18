//go:build !js || !wasm

package peer

import (
	"errors"
	"io"

	"golang.org/x/net/ipv4"
)

type socketBatchWriter struct {
	send     func([]ipv4.Message, int) (int, error)
	messages [directBurst]ipv4.Message
	buffers  [directBurst][]byte
}

// the socket writer owns the message descriptors. all entries in one burst
// belong to one nominated remote, candidate lifetime and deadline.
func (w *socketBatchWriter) write(m *socketICEMux, burst *iceWriteBurst) {
	count := len(burst.requests)
	for i := range burst.requests {
		request := &burst.requests[i]
		w.buffers[i] = request.data
		// one address also lets Linux segment equal-size records in one write.
		w.messages[i] = ipv4.Message{Buffers: w.buffers[i : i+1 : i+1], Addr: burst.addr}
	}
	n, err := 0, burst.check(burst.requests)
	if err == nil {
		n, err = w.send(w.messages[:count], 0)
		switch {
		case n == 0 && err == errors.ErrUnsupported:
			// the policy declined the whole burst. use its single-write path.
			err = nil
		case n < 0 || n > count:
			n = 0
			if err == nil {
				err = io.ErrShortWrite
			}
		case n == 0 && err == nil:
			err = io.ErrShortWrite
		}
	}
	for i := range burst.requests {
		size := w.messages[i].N
		w.buffers[i], w.messages[i] = nil, ipv4.Message{}
		switch {
		case i == count-1 && n == count && err != nil:
			// a wrapper may report a terminal error alongside the entire
			// accepted prefix. preserve the error even without a suffix.
			burst.finish(i, iceSocketWriteResult{n: size, err: err})
		case i < n:
			burst.finish(i, iceSocketWriteResult{n: size})
		case err != nil:
			burst.finish(i, iceSocketWriteResult{err: err})
		default:
			// sendmmsg can stop at the first unsent datagram without an
			// error. only that untouched suffix still needs submission.
			m.writeOne(burst, i)
		}
	}
}
