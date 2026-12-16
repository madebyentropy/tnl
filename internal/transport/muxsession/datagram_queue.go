package muxsession

import "sync"

// DatagramQueue transfers a ready prefix in one turn. capacity is in packets,
// never batches. the first arrival wakes one reader; that reader passes the
// wakeup on if it leaves a suffix. no producer waits for a reader or a timer.
type DatagramQueue[T any] struct {
	mu    sync.Mutex
	ready chan struct{}
	items []T
	head  int
	count int
}

func NewDatagramQueue[T any](capacity int) *DatagramQueue[T] {
	return &DatagramQueue[T]{ready: make(chan struct{}, 1), items: make([]T, capacity)}
}

func (q *DatagramQueue[T]) Ready() <-chan struct{} { return q.ready }

func (q *DatagramQueue[T]) Depth() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.count
}

func (q *DatagramQueue[T]) Push(items []T) (accepted, depth int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := min(len(items), len(q.items)-q.count)
	if n == 0 {
		return 0, q.count
	}
	tail := (q.head + q.count) % len(q.items)
	first := copy(q.items[tail:], items[:n])
	copy(q.items, items[first:n])
	q.count += n
	if q.count == n {
		q.ready <- struct{}{}
	}
	return n, q.count
}

// Take follows one receive from Ready. retirement can discard the queue
// between the wakeup and the lock, but never takes a reader's borrowed prefix.
func (q *DatagramQueue[T]) Take(dst []T) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := min(len(dst), q.count)
	if n == 0 {
		return 0
	}
	first := copy(dst[:n], q.items[q.head:])
	clear(q.items[q.head : q.head+first])
	copy(dst[first:n], q.items[:n-first])
	clear(q.items[:n-first])
	q.head = (q.head + n) % len(q.items)
	q.count -= n
	if q.count > 0 {
		q.ready <- struct{}{}
	}
	return n
}

// Discard retires this queue after the owner stops new admissions.
func (q *DatagramQueue[T]) Discard(release func(T)) {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.count > 0 {
		release(q.items[q.head])
		q.head = (q.head + 1) % len(q.items)
		q.count--
	}
	q.items = nil
}
