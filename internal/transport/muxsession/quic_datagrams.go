package muxsession

import (
	"context"
	"sync/atomic"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// a burst is a prefix of already queued records from one registration.
// no coalescing timer delays an interactive packet.
const DatagramBurst = 16

// the scheduler borrows the buffers through physical completion, including
// after cancellation. only the returned prefix has been submitted.
type DatagramBatchSender interface {
	SendDatagrams(context.Context, [][]byte) (int, error)
}

// individual callers can cancel without changing a shared socket's deadline.
// unlike the scheduler they cannot lend storage through physical completion.
type quicDatagramSender struct {
	ctx      context.Context
	requests chan *quicDatagramRequest
	done     chan struct{}
	spare    atomic.Pointer[quicDatagramRequest]
}

type quicDatagramRequest struct {
	ctx    context.Context
	packet []byte
	result chan error
}

func (s *quicDatagramSender) release(r *quicDatagramRequest) {
	r.ctx = nil
	s.spare.Store(r)
}

func newQUICDatagramSender(ctx context.Context, send func(context.Context, []byte) error) *quicDatagramSender {
	s := &quicDatagramSender{ctx: ctx, requests: make(chan *quicDatagramRequest), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		for {
			select {
			case <-ctx.Done():
				return
			case request := <-s.requests:
				if err := context.Cause(ctx); err != nil {
					request.result <- err
					return
				}
				if err := context.Cause(request.ctx); err != nil {
					request.result <- err
					continue
				}
				// a concurrent batch may still own the writer. keep the
				// borrower's cancellation fence through that wait.
				request.result <- send(request.ctx, request.packet)
			}
		}
	}()
	return s
}

func (s *quicDatagramSender) send(ctx context.Context, packet []byte) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if err := context.Cause(s.ctx); err != nil {
		return normalizeQUICError(err)
	}
	if len(packet) > tunnelv1.MaxWholeRelayBytes {
		return tunnelv1.ErrRelayRecord
	}
	// the caller can reuse its bytes after cancellation even during a write.
	request := s.spare.Swap(nil)
	if request == nil {
		request = &quicDatagramRequest{result: make(chan error, 1)}
	}
	request.ctx = ctx
	request.packet = append(request.packet[:0], packet...)
	select {
	case <-ctx.Done():
		s.release(request)
		return context.Cause(ctx)
	case <-s.ctx.Done():
		s.release(request)
		return normalizeQUICError(context.Cause(s.ctx))
	case s.requests <- request:
	}
	// after handoff, only consuming the result proves the worker has
	// finished. abandon the storage if either cancellation wins instead.
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-s.ctx.Done():
		return normalizeQUICError(context.Cause(s.ctx))
	case err := <-request.result:
		s.release(request)
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		if cause := context.Cause(s.ctx); cause != nil {
			return normalizeQUICError(cause)
		}
		return normalizeQUICError(err)
	}
}
