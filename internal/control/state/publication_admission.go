package state

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
)

var ErrPublicationAdmissionFull = errors.New("controlstate: publication admission queue is full")

// PublicationAdmissionConfig bounds selected calls per Database, independently
// of connection capacity. zero values retain the pool-derived defaults.
// Outstanding includes active calls. an explicit Active must leave the existing
// two-connection headroom (or one active call for pools smaller than three).
// this does not reserve connections or separate reporting from serving work.
type PublicationAdmissionConfig struct {
	Active, Outstanding int
}

func (c PublicationAdmissionConfig) admission(connections int32) (*publicationAdmission, error) {
	a := newPublicationAdmission(connections)
	if c == (PublicationAdmissionConfig{}) {
		return a, nil
	}
	if c.Active < 1 || c.Active > a.concurrency || c.Outstanding < c.Active {
		return nil, fmt.Errorf("controlstate: publication admission requires 1..%d active calls and at least as many outstanding calls", a.concurrency)
	}
	a.concurrency, a.capacity = c.Active, c.Outstanding
	return a, nil
}

// publication admission owns only process-local scheduling, never authority.
// defaults keep at most pool_max_conns-2 selected transactions active (at least
// one), with at most 64*pool_max_conns outstanding calls including active work.
// excess calls fail before acquiring a connection; queued calls retain their
// original context and authorization clock. run renewals, new publishers,
// and publisher revocation share this budget with lifecycle work and audit.
// watches and process leases bypass it. other operations still share the pool;
// this is headroom for that lock queue, not a dedicated connection reserve.
// PostgreSQL still serializes every durable invariant.
type publicationAdmission struct {
	mu          sync.Mutex
	concurrency int
	capacity    int
	active      map[[32]byte]bool
	pending     []*publicationAdmissionCall
}

type publicationAdmissionCall struct {
	key      [32]byte
	ready    chan struct{}
	admitted bool
	finished bool
}

func newPublicationAdmission(connections int32) *publicationAdmission {
	return &publicationAdmission{
		concurrency: max(1, int(connections)-2), capacity: max(64, int(connections)*64),
		active: make(map[[32]byte]bool),
	}
}

func (a *publicationAdmission) acquire(ctx context.Context, key [32]byte) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, context.Cause(ctx)
	}
	call := &publicationAdmissionCall{key: key, ready: make(chan struct{})}
	a.mu.Lock()
	if len(a.active)+len(a.pending) >= a.capacity {
		a.mu.Unlock()
		return nil, ErrPublicationAdmissionFull
	}
	a.pending = append(a.pending, call)
	a.schedule()
	a.mu.Unlock()
	select {
	case <-call.ready:
		if ctx.Err() == nil {
			return func() { a.release(call) }, nil
		}
	case <-ctx.Done():
	}
	a.release(call)
	return nil, context.Cause(ctx)
}

// callers hold mu. a busy key does not occupy a concurrency slot or prevent an
// independent key from starting. calls for the same key retain arrival order.
func (a *publicationAdmission) schedule() {
	for index := 0; index < len(a.pending) && len(a.active) < a.concurrency; {
		call := a.pending[index]
		if a.active[call.key] {
			index++
			continue
		}
		a.pending = slices.Delete(a.pending, index, index+1)
		a.active[call.key], call.admitted = true, true
		close(call.ready)
	}
}

func (a *publicationAdmission) release(call *publicationAdmissionCall) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if call.finished {
		return
	}
	call.finished = true
	if call.admitted {
		delete(a.active, call.key)
	} else {
		index := slices.Index(a.pending, call)
		a.pending = slices.Delete(a.pending, index, index+1)
	}
	a.schedule()
}

func (d *Database) admitPublication(ctx context.Context, kind observability.ControlAdmissionKind, scope, id string) (release func(), err error) {
	started := time.Now()
	defer func() {
		if d.activity != nil {
			outcome := observability.ControlAdmissionAdmitted
			if err == ErrPublicationAdmissionFull {
				outcome = observability.ControlAdmissionFull
			} else if errors.Is(err, context.DeadlineExceeded) {
				outcome = observability.ControlAdmissionTimeout
			} else if err != nil {
				outcome = observability.ControlAdmissionCanceled
			}
			d.activity.metrics.Load().ObserveControlAdmissionContext(ctx, kind, outcome, time.Since(started))
		}
	}()
	// fixed-size keys bound retained memory even for an invalid caller-supplied
	// identifier. neither the key nor request values enter metrics or logs.
	return d.publicationAdmission.acquire(ctx, sha256.Sum256([]byte(scope+"\x00"+id)))
}
