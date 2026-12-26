package loadgen

import (
	"context"
	"testing"
	"time"
)

func TestPaceHonoursRate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	n := 0
	pace(ctx, time.Now(), 100, func() { n++ })
	// 100/s for 200ms is 20; allow timer slack.
	if n < 15 || n > 25 {
		t.Fatalf("fired %d times, want about 20", n)
	}
}

func TestNetworkOnlyRun(t *testing.T) {
	g, err := New(Config{ConnectRate: 200, UDPRate: 200, Duration: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	r := g.Run(context.Background())
	if r.TCPPort == 0 || r.UDPPort == 0 {
		t.Fatalf("ports not reported: %+v", r.Ready)
	}
	if r.Connect < 40 || r.ConnectFailed != 0 {
		t.Fatalf("connect %d failed %d", r.Connect, r.ConnectFailed)
	}
	if r.UDP < 40 || r.UDPFailed != 0 {
		t.Fatalf("udp %d failed %d", r.UDP, r.UDPFailed)
	}
	if r.NetworkEvents != 2*r.Connect+r.UDP || r.ProcessEvents != 0 {
		t.Fatalf("expected event totals wrong: %+v", r)
	}
}
