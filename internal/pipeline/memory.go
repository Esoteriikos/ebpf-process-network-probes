package pipeline

import (
	"os"
	"runtime/debug"
)

const (
	// maxQueuedEvent is the most memory one queued event can take: its slot,
	// a full argv block and its other strings.
	maxQueuedEvent = 1536
	// baseMemory covers the program itself, its buffers and garbage that has
	// not been collected yet.
	baseMemory = 64 << 20
)

// MemoryBound is the most memory a process should need for a queue of this
// many events and this much ring buffer space, however fast events arrive.
// The ring buffer counts twice because the reader maps its pages twice, which
// is also how the kernel reports them.
func MemoryBound(queueSize int, ringBytes uint32) uint64 {
	return heapBound(queueSize) + 2*uint64(ringBytes)
}

func heapBound(queueSize int) uint64 {
	return uint64(queueSize)*maxQueuedEvent + baseMemory
}

// LimitMemory makes the garbage collector keep the heap under what a queue of
// this size can need. Without it the heap may grow to twice what is in use. A
// limit the user set with GOMEMLIMIT stays.
func LimitMemory(queueSize int) {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(int64(heapBound(queueSize)))
	}
}
