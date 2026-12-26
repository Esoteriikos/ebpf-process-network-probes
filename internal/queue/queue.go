// Package queue is the bounded queue between the ring buffer readers and the
// output writer. When it is full it drops, by policy, and hands back what it
// dropped so the caller can count it.
package queue

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// Policy says which item to drop when the queue is full.
type Policy int

const (
	// ShedLow drops the oldest item of the lowest class in the queue. An
	// incoming item is dropped only when everything queued outranks it.
	ShedLow Policy = iota
	// DropOldest drops the oldest item so the newest is kept.
	DropOldest
	// DropNewest drops the incoming item so the queue keeps what it has.
	DropNewest
)

var policyNames = []string{"shed-low", "drop-oldest", "drop-newest"}

func (p Policy) String() string {
	if p >= 0 && int(p) < len(policyNames) {
		return policyNames[p]
	}
	return fmt.Sprintf("policy%d", int(p))
}

// ParsePolicy is the inverse of String.
func ParsePolicy(s string) (Policy, error) {
	if i := slices.Index(policyNames, s); i >= 0 {
		return Policy(i), nil
	}
	return 0, fmt.Errorf("unknown policy %q (want one of %s)", s, strings.Join(policyNames, ", "))
}

const none = -1

type slot[T any] struct {
	v    T
	seq  uint64
	next int32
}

type list struct{ head, tail int32 }

// Queue is a fixed-capacity FIFO, safe for concurrent use. All its memory is
// allocated by New.
type Queue[T any] struct {
	mu       sync.Mutex
	nonEmpty *sync.Cond
	policy   Policy
	class    func(T) int
	slots    []slot[T]
	free     int32
	lists    []list // one FIFO per class, all sharing slots
	seq      uint64
	n        int
	max      int
	closed   bool
	dropped  atomic.Uint64
}

// New makes a queue holding at most capacity items. class ranks an item from
// 0, the most valuable, to classes-1. It is used by ShedLow only.
func New[T any](capacity int, policy Policy, classes int, class func(T) int) *Queue[T] {
	capacity = max(capacity, 1)
	if policy != ShedLow {
		classes, class = 1, func(T) int { return 0 }
	}
	q := &Queue[T]{policy: policy, class: class, slots: make([]slot[T], capacity), lists: make([]list, classes)}
	for i := range q.slots {
		q.slots[i].next = int32(i) + 1
	}
	q.slots[capacity-1].next = none
	for i := range q.lists {
		q.lists[i] = list{none, none}
	}
	q.nonEmpty = sync.NewCond(&q.mu)
	return q
}

// Push adds v without blocking. When something had to be dropped it returns
// that item, which may be v itself, and true.
func (q *Queue[T]) Push(v T) (victim T, dropped bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		q.dropped.Add(1)
		return v, true
	}
	c := q.class(v)
	if q.n == len(q.slots) {
		q.dropped.Add(1)
		dropped = true
		lowest := len(q.lists) - 1
		for q.lists[lowest].head == none {
			lowest--
		}
		if q.policy == DropNewest || lowest < c {
			return v, true
		}
		victim = q.take(lowest)
	}
	i := q.free
	q.free = q.slots[i].next
	q.slots[i] = slot[T]{v: v, seq: q.seq, next: none}
	q.seq++
	l := &q.lists[c]
	if l.head == none {
		l.head = i
	} else {
		q.slots[l.tail].next = i
	}
	l.tail = i
	q.n++
	q.max = max(q.max, q.n)
	q.nonEmpty.Signal()
	return victim, dropped
}

// take removes the oldest item of a class that has one.
func (q *Queue[T]) take(class int) T {
	l := &q.lists[class]
	i := l.head
	v := q.slots[i].v
	l.head = q.slots[i].next
	if l.head == none {
		l.tail = none
	}
	q.slots[i] = slot[T]{next: q.free}
	q.free = i
	q.n--
	return v
}

// Pop returns the oldest item of any class. It blocks until there is one, or
// until the queue is closed and empty, when ok is false.
func (q *Queue[T]) Pop() (v T, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.n == 0 {
		if q.closed {
			return v, false
		}
		q.nonEmpty.Wait()
	}
	oldest := none
	for c, l := range q.lists {
		if l.head != none && (oldest == none || q.slots[l.head].seq < q.slots[q.lists[oldest].head].seq) {
			oldest = c
		}
	}
	return q.take(oldest), true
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
func (q *Queue[T]) Cap() int { return len(q.slots) }

// Dropped is the number of items dropped so far.
func (q *Queue[T]) Dropped() uint64 { return q.dropped.Load() }

// Policy is the drop policy.
func (q *Queue[T]) Policy() Policy { return q.policy }
