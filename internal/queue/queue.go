// Package queue is the bounded queue between the ring buffer reader and the
// output writer. When it is full it drops, by policy, and counts what it drops.
package queue

import (
	"fmt"
	"sync"
	"sync/atomic"
)

// Policy says which event to drop when the queue is full.
type Policy int

const (
	// DropOldest overwrites the oldest queued event so the newest is kept.
	DropOldest Policy = iota
	// DropNewest discards the incoming event so the queue keeps what it has.
	DropNewest
)

func (p Policy) String() string {
	switch p {
	case DropOldest:
		return "drop-oldest"
	case DropNewest:
		return "drop-newest"
	}
	return fmt.Sprintf("policy%d", int(p))
}

// ParsePolicy accepts "drop-oldest" or "drop-newest".
func ParsePolicy(s string) (Policy, error) {
	switch s {
	case "drop-oldest", "oldest":
		return DropOldest, nil
	case "drop-newest", "newest":
		return DropNewest, nil
	}
	return 0, fmt.Errorf("unknown policy %q (want drop-oldest or drop-newest)", s)
}

// Queue is a fixed-capacity FIFO safe for one or more producers and consumers.
type Queue[T any] struct {
	mu       sync.Mutex
	nonEmpty *sync.Cond
	buf      []T
	head     int
	n        int
	max      int
	policy   Policy
	closed   bool
	dropped  atomic.Uint64
	pushed   atomic.Uint64
}

// New makes a queue holding at most capacity items.
func New[T any](capacity int, policy Policy) *Queue[T] {
	if capacity < 1 {
		capacity = 1
	}
	q := &Queue[T]{buf: make([]T, capacity), policy: policy}
	q.nonEmpty = sync.NewCond(&q.mu)
	return q
}

// Push adds v. It never blocks. It returns true when an item was dropped to
// make room (DropOldest) or when v itself was dropped (DropNewest).
func (q *Queue[T]) Push(v T) (dropped bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pushed.Add(1)
	if q.closed {
		q.dropped.Add(1)
		return true
	}
	if q.n == len(q.buf) {
		q.dropped.Add(1)
		if q.policy == DropNewest {
			return true
		}
		// Overwrite the oldest slot and move head forward.
		q.buf[q.head] = v
		q.head = (q.head + 1) % len(q.buf)
		return true
	}
	q.buf[(q.head+q.n)%len(q.buf)] = v
	q.n++
	q.max = max(q.max, q.n)
	q.nonEmpty.Signal()
	return false
}

// Pop blocks until an item is available or the queue is closed and drained.
// ok is false only when the queue is closed and empty.
func (q *Queue[T]) Pop() (v T, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.n == 0 && !q.closed {
		q.nonEmpty.Wait()
	}
	if q.n == 0 {
		return v, false
	}
	v = q.buf[q.head]
	var zero T
	q.buf[q.head] = zero
	q.head = (q.head + 1) % len(q.buf)
	q.n--
	return v, true
}

// TryPop returns immediately.
func (q *Queue[T]) TryPop() (v T, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.n == 0 {
		return v, false
	}
	v = q.buf[q.head]
	var zero T
	q.buf[q.head] = zero
	q.head = (q.head + 1) % len(q.buf)
	q.n--
	return v, true
}

// Close stops accepting items. Items already queued can still be popped.
func (q *Queue[T]) Close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.nonEmpty.Broadcast()
}

// Len is the current depth.
func (q *Queue[T]) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.n
}

// MaxLen is the greatest depth reached.
func (q *Queue[T]) MaxLen() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.max
}

// Cap is the capacity.
func (q *Queue[T]) Cap() int { return len(q.buf) }

// Dropped is the number of items dropped so far.
func (q *Queue[T]) Dropped() uint64 { return q.dropped.Load() }

// Pushed is the number of Push calls so far, dropped or not.
func (q *Queue[T]) Pushed() uint64 { return q.pushed.Load() }

// Policy is the drop policy.
func (q *Queue[T]) Policy() Policy { return q.policy }
