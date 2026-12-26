package queue

import (
	"sync"
	"testing"
	"time"
)

func drain(q *Queue[int]) []int {
	var out []int
	for {
		v, ok := q.TryPop()
		if !ok {
			return out
		}
		out = append(out, v)
	}
}

func TestFIFOWithinCapacity(t *testing.T) {
	q := New[int](4, DropNewest)
	for i := 1; i <= 4; i++ {
		if q.Push(i) {
			t.Fatalf("push %d dropped with room left", i)
		}
	}
	if q.Len() != 4 {
		t.Fatalf("len %d", q.Len())
	}
	got := drain(q)
	want := []int{1, 2, 3, 4}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	if q.Dropped() != 0 {
		t.Fatalf("dropped %d", q.Dropped())
	}
}

func TestDropNewestKeepsOld(t *testing.T) {
	q := New[int](3, DropNewest)
	for i := 1; i <= 5; i++ {
		q.Push(i)
	}
	got := drain(q)
	if len(got) != 3 || got[0] != 1 || got[2] != 3 {
		t.Fatalf("got %v", got)
	}
	if q.Dropped() != 2 || q.Pushed() != 5 {
		t.Fatalf("dropped %d pushed %d", q.Dropped(), q.Pushed())
	}
}

func TestDropOldestKeepsNew(t *testing.T) {
	q := New[int](3, DropOldest)
	for i := 1; i <= 5; i++ {
		q.Push(i)
	}
	got := drain(q)
	if len(got) != 3 || got[0] != 3 || got[2] != 5 {
		t.Fatalf("got %v", got)
	}
	if q.Dropped() != 2 {
		t.Fatalf("dropped %d", q.Dropped())
	}
	// Order is preserved after wrap-around and more pushes.
	q.Push(6)
	q.Push(7)
	got = drain(q)
	if len(got) != 2 || got[0] != 6 || got[1] != 7 {
		t.Fatalf("after wrap got %v", got)
	}
}

func TestPopBlocksUntilPushOrClose(t *testing.T) {
	q := New[int](2, DropOldest)
	done := make(chan int, 1)
	go func() {
		v, ok := q.Pop()
		if !ok {
			done <- -1
			return
		}
		done <- v
	}()
	select {
	case <-done:
		t.Fatal("Pop returned on an empty queue")
	case <-time.After(20 * time.Millisecond):
	}
	q.Push(9)
	if v := <-done; v != 9 {
		t.Fatalf("got %d", v)
	}

	go func() {
		_, ok := q.Pop()
		if ok {
			done <- 1
		} else {
			done <- -1
		}
	}()
	q.Close()
	if v := <-done; v != -1 {
		t.Fatal("Pop should report closed")
	}
	if !q.Push(1) {
		t.Fatal("push after close must count as dropped")
	}
}

func TestConcurrentProducersNothingLostWithinCapacity(t *testing.T) {
	const producers, each = 8, 1000
	q := New[int](producers*each, DropNewest)
	var wg sync.WaitGroup
	for p := 0; p < producers; p++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				q.Push(p*each + i)
			}
		}(p)
	}
	wg.Wait()
	q.Close()
	seen := make(map[int]bool)
	for {
		v, ok := q.Pop()
		if !ok {
			break
		}
		if seen[v] {
			t.Fatalf("duplicate %d", v)
		}
		seen[v] = true
	}
	if len(seen) != producers*each || q.Dropped() != 0 {
		t.Fatalf("seen %d dropped %d", len(seen), q.Dropped())
	}
}

func TestParsePolicy(t *testing.T) {
	for s, want := range map[string]Policy{"drop-oldest": DropOldest, "oldest": DropOldest, "drop-newest": DropNewest} {
		p, err := ParsePolicy(s)
		if err != nil || p != want {
			t.Fatalf("%s -> %v %v", s, p, err)
		}
		if ParsePolicyString(p) != want.String() {
			t.Fatalf("string mismatch")
		}
	}
	if _, err := ParsePolicy("random"); err == nil {
		t.Fatal("bad policy accepted")
	}
}

func ParsePolicyString(p Policy) string { return p.String() }
