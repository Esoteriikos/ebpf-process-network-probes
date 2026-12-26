package probe

import "testing"

func TestParseNames(t *testing.T) {
	all, err := ParseNames("all")
	if err != nil || len(all) != len(All) {
		t.Fatalf("all: %v %v", all, err)
	}
	some, err := ParseNames("exec, tcp_connect")
	if err != nil || len(some) != 2 || !some[Exec] || !some[TCPConnect] {
		t.Fatalf("some: %v %v", some, err)
	}
	if _, err := ParseNames("exec,bogus"); err == nil {
		t.Fatal("bogus accepted")
	}
}

func TestCountersTotals(t *testing.T) {
	var c Counters
	c.Submitted[1] = 2
	c.Submitted[4] = 3
	c.Dropped[6] = 5
	if c.TotalSubmitted() != 5 || c.TotalDropped() != 5 {
		t.Fatalf("totals %d %d", c.TotalSubmitted(), c.TotalDropped())
	}
}
