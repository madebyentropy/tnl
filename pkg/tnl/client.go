package tnl

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ClientOptions adapts an application driver to one environment service.
// Create shares the factory's lifetime and must honor cancellation. Drain
// replaces Close on withdrawal; it should reject new work and let checked-out
// connections finish. without Drain, retired clients stay open until Close.
type ClientOptions[T any] struct {
	Publisher string
	Create    func(context.Context, Connection) (T, error)
	Close     func(T) error
	Drain     func(T, time.Time) error
}

// ClientFactory checks the current selection on each Get. only a withdrawal
// retires a client: switching from one workload to another never does.
type ClientFactory[T any] struct {
	env       *Environment
	service   string
	options   ClientOptions[T]
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	clients   map[clientBinding]*clientEntry[T]
	sequences map[string]int64
	workers   sync.WaitGroup
	closeMu   sync.Mutex
}

type clientBinding struct {
	transport string
	sequence  int64
}

type clientEntry[T any] struct {
	ready    chan struct{}
	value    T
	err      error
	drainErr error
}

// NewClient creates a lazy factory. the environment closes it at shutdown.
func NewClient[T any](env *Environment, service string, options ClientOptions[T]) (*ClientFactory[T], error) {
	if env == nil || options.Create == nil || options.Close == nil {
		return nil, errors.New("supply an environment and create and close callbacks")
	}
	if err := env.owner.ValidateSelection(service, options.Publisher); err != nil {
		return nil, err
	}
	env.mu.Lock()
	defer env.mu.Unlock()
	if err := context.Cause(env.ctx); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(env.ctx)
	f := &ClientFactory[T]{
		env: env, service: service, options: options, ctx: ctx, cancel: cancel,
		clients: make(map[clientBinding]*clientEntry[T]), sequences: make(map[string]int64),
	}
	env.clients[f] = struct{}{}
	return f, nil
}

var errWithdrawn = errors.New("the selected publisher has withdrawn")

// Get returns a client for new work. canceling one wait never cancels another
// caller's shared driver setup. finish a transaction on its original connection.
func (f *ClientFactory[T]) Get(ctx context.Context) (T, error) {
	var zero T
	f.mu.Lock()
	if err := context.Cause(f.ctx); err != nil {
		f.mu.Unlock()
		return zero, err
	}
	f.workers.Add(1)
	f.mu.Unlock()
	defer f.workers.Done()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(f.ctx, cancel)
	defer stop()
	settings, err := f.env.Connect(ctx, f.service, ConnectOptions{Publisher: f.options.Publisher})
	if err != nil {
		return zero, err
	}
	return f.acquire(ctx, settings)
}

func (f *ClientFactory[T]) acquire(ctx context.Context, settings Connection) (T, error) {
	var zero T
	key := clientBinding{transport: settings.TransportID}
	if settings.Handoff != nil {
		key.sequence = settings.Handoff.Sequence
	}
	f.mu.Lock()
	if err := context.Cause(f.ctx); err != nil {
		f.mu.Unlock()
		return zero, err
	}
	previous := f.sequences[key.transport]
	if key.sequence < previous {
		f.mu.Unlock()
		return zero, errWithdrawn
	}
	if key.sequence > previous {
		f.sequences[key.transport] = key.sequence
		old := clientBinding{transport: key.transport, sequence: previous}
		if entry := f.clients[old]; entry != nil && f.options.Drain != nil {
			until := settings.Handoff.DrainUntil
			f.workers.Go(func() {
				<-entry.ready
				if entry.err == nil {
					entry.drainErr = f.options.Drain(entry.value, until)
					if entry.drainErr == nil {
						f.mu.Lock()
						delete(f.clients, old)
						f.mu.Unlock()
					}
				}
			})
		}
	}
	entry := f.clients[key]
	if entry == nil {
		entry = &clientEntry[T]{ready: make(chan struct{})}
		f.clients[key] = entry
		f.workers.Go(func() {
			entry.value, entry.err = f.options.Create(f.ctx, settings)
			if entry.err != nil {
				f.mu.Lock()
				delete(f.clients, key)
				f.mu.Unlock()
			}
			close(entry.ready)
		})
	}
	f.mu.Unlock()
	select {
	case <-ctx.Done():
		return zero, context.Cause(ctx)
	case <-entry.ready:
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := errors.Join(entry.err, context.Cause(ctx), context.Cause(f.ctx)); err != nil {
		return zero, err
	}
	if key.sequence < f.sequences[key.transport] {
		return zero, errWithdrawn
	}
	return entry.value, nil
}

// Close joins pending setup and drains. a failed drain is reported here;
// a later Close retries cleanup with the ordinary close callback.
func (f *ClientFactory[T]) Close() error {
	f.closeMu.Lock()
	defer f.closeMu.Unlock()
	f.mu.Lock()
	f.cancel()
	f.mu.Unlock()
	f.workers.Wait()
	var result error
	for key, entry := range f.clients {
		if entry.drainErr != nil {
			result = errors.Join(result, entry.drainErr)
			entry.drainErr = nil
		} else if err := f.options.Close(entry.value); err != nil {
			result = errors.Join(result, err)
		} else {
			delete(f.clients, key)
		}
	}
	if result == nil {
		f.env.mu.Lock()
		delete(f.env.clients, f)
		f.env.mu.Unlock()
	}
	return result
}
