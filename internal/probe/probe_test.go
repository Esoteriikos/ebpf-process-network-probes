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
	c.Shed[6] = 4
	if c.TotalSubmitted() != 5 || c.TotalLost() != 9 || c.Lost(6) != 9 {
		t.Fatalf("totals %d %d", c.TotalSubmitted(), c.TotalLost())
	}
}

func TestParseTransport(t *testing.T) {
	for _, want := range []Transport{Single, Watermark, Split} {
		if got, err := ParseTransport(want.String()); err != nil || got != want {
			t.Fatalf("%s: %v %v", want, got, err)
		}
	}
	if _, err := ParseTransport("double"); err == nil {
		t.Fatal("unknown transport accepted")
	}
}
