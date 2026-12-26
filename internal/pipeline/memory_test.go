package pipeline

import (
	"encoding/binary"
	"runtime"
	"testing"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/queue"
)

// Fills a queue with the largest events there are and measures the heap.
func TestQueuedEventsStayUnderTheirMemoryBound(t *testing.T) {
	const n = 20000
	exec := make([]byte, event.HeaderSize+event.ArgvFull)
	binary.LittleEndian.PutUint32(exec[8:], uint32(event.TypeExec))
	binary.LittleEndian.PutUint32(exec[32:], 1<<20) // argv_len
	copy(exec[80:], "fifteen-letters")
	for i := event.HeaderSize; i < len(exec); i += 2 {
		exec[i] = 'a' // 512 one-letter arguments, the worst case once split
	}
	conn := make([]byte, event.HeaderSize)
	binary.LittleEndian.PutUint32(conn[8:], uint32(event.TypeTCPConnect))
	binary.LittleEndian.PutUint16(conn[36:], 10) // AF_INET6
	for i := 48; i < 80; i++ {
		conn[i] = 0xfe // the longest address text
	}
	for name, raw := range map[string][]byte{"exec": exec, "connect": conn} {
		t.Run(name, func(t *testing.T) {
			heap := func() uint64 {
				runtime.GC()
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				return m.HeapAlloc
			}
			before := heap()
			q := queue.New(n, queue.ShedLow, event.Classes, func(e event.Event) int { return e.Type.Class() })
			for range n + n/10 { // more than fit, so shedding is included
				e, err := event.Parse(raw)
				if err != nil {
					t.Fatal(err)
				}
				q.Push(e)
			}
			each := (heap() - before) / n
			runtime.KeepAlive(q)
			t.Logf("%d bytes per queued event", each)
			if each > maxQueuedEvent {
				t.Errorf("more than the bound of %d", maxQueuedEvent)
			}
			if name == "exec" && each < maxQueuedEvent/2 {
				t.Errorf("the bound of %d is loose, or this is not the worst case", maxQueuedEvent)
			}
		})
	}
}
