package queue

import (
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"time"
)

// Items are class*1000 + n, so the class can be read back.
func newQ(capacity int, p Policy) *Queue[int] {
	return New(capacity, p, 3, func(v int) int { return v / 1000 })
}

// drain empties a queue that will get no more items.
func drain(q *Queue[int]) []int {
	var out []int
	for q.Len() > 0 {
		v, _ := q.Pop()
		out = append(out, v)
	}
	return out
}

func push(q *Queue[int], vs ...int) (dropped []int) {
	for _, v := range vs {
		if d, ok := q.Push(v); ok {
			dropped = append(dropped, d)
		}
	}
	return dropped
}

func TestPolicies(t *testing.T) {
	for _, tc := range []struct {
		name          string
		policy        Policy
		in            []int
		kept, dropped []int
	}{
		{"fits", ShedLow, []int{2001, 1, 1001}, []int{2001, 1, 1001}, nil},
		{"drop-newest keeps old", DropNewest, []int{1, 2, 3, 4, 5}, []int{1, 2, 3}, []int{4, 5}},
		{"drop-oldest keeps new", DropOldest, []int{1, 2, 3, 4, 5}, []int{3, 4, 5}, []int{1, 2}},
		{"drop-oldest ignores class", DropOldest, []int{1, 2001, 2002, 2003}, []int{2001, 2002, 2003}, []int{1}},
		{"shed-low takes the lowest class", ShedLow, []int{1, 2001, 1001, 2}, []int{1, 1001, 2}, []int{2001}},
		{"shed-low takes the oldest of the class", ShedLow, []int{2001, 1, 2002, 2}, []int{1, 2002, 2}, []int{2001}},
		{"shed-low refuses what everything outranks", ShedLow, []int{1, 2, 1001, 2001}, []int{1, 2, 1001}, []int{2001}},
		{"shed-low within one class drops the oldest", ShedLow, []int{1, 2, 3, 4}, []int{2, 3, 4}, []int{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := newQ(3, tc.policy)
			dropped := push(q, tc.in...)
			if !slices.Equal(dropped, tc.dropped) || q.Dropped() != uint64(len(tc.dropped)) {
				t.Errorf("dropped %v (counted %d), want %v", dropped, q.Dropped(), tc.dropped)
			}
			if got := drain(q); !slices.Equal(got, tc.kept) {
				t.Errorf("kept %v, want %v", got, tc.kept)
			}
		})
	}
}

// Whatever the order, shed-low must keep the best items, lose nothing without
// saying so, and return the rest in arrival order.
func TestShedLowAgainstModel(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for range 300 {
		capacity := 1 + rng.IntN(12)
		q := newQ(capacity, ShedLow)
		var model []int
		for n := range 200 {
			if rng.IntN(3) == 0 && len(model) > 0 {
				if v, ok := q.Pop(); !ok || v != model[0] {
					t.Fatalf("pop %d %v, want %d", v, ok, model[0])
				}
				model = model[1:]
				continue
			}
			v := rng.IntN(3)*1000 + n
			model = append(model, v)
			d, dropped := q.Push(v)
			if dropped != (len(model) > capacity) {
				t.Fatalf("dropped %v with %d of %d", dropped, len(model), capacity)
			}
			if dropped {
				worst := 0
				for i, m := range model {
					// The incoming item goes only if it is alone in its class.
					if m/1000 > model[worst]/1000 {
						worst = i
					}
				}
				if d != model[worst] {
					t.Fatalf("dropped %d, want %d from %v", d, model[worst], model)
				}
				model = slices.Delete(model, worst, worst+1)
			}
		}
		if got := drain(q); !slices.Equal(got, model) {
			t.Fatalf("left %v, want %v", got, model)
		}
	}
}

func TestPopBlocksUntilPushOrClose(t *testing.T) {
	q := newQ(2, DropOldest)
	type res struct {
		v  int
		ok bool
	}
	done := make(chan res, 1)
	pop := func() { v, ok := q.Pop(); done <- res{v, ok} }
	go pop()
	select {
	case <-done:
		t.Fatal("Pop returned on an empty queue")
	case <-time.After(20 * time.Millisecond):
	}
	q.Push(9)
	if r := <-done; !r.ok || r.v != 9 {
		t.Fatalf("got %+v", r)
	}
	go pop()
	q.Close()
	if r := <-done; r.ok {
		t.Fatal("Pop should report closed")
	}
	if _, dropped := q.Push(1); !dropped {
		t.Fatal("push after close must count as dropped")
	}
}

func TestConcurrentUseAccountsForEveryItem(t *testing.T) {
	const producers, each = 8, 2000
	q := newQ(64, ShedLow)
	var popped int
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, ok := q.Pop(); !ok {
				return
			}
			popped++
		}
	}()
	var wg sync.WaitGroup
	for p := range producers {
		wg.Go(func() {
			for i := range each {
				q.Push((p%3)*1000 + i%1000)
			}
		})
	}
	wg.Wait()
	q.Close()
	<-done
	if uint64(popped)+q.Dropped() != producers*each {
		t.Fatalf("popped %d + dropped %d != %d", popped, q.Dropped(), producers*each)
	}
}

func TestParsePolicy(t *testing.T) {
	for _, p := range []Policy{ShedLow, DropOldest, DropNewest} {
		if got, err := ParsePolicy(p.String()); err != nil || got != p {
			t.Fatalf("%s -> %v %v", p, got, err)
		}
	}
	if _, err := ParsePolicy("random"); err == nil {
		t.Fatal("bad policy accepted")
	}
}
