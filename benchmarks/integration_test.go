//go:build linux && integration

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"

	"github.com/Esoteriikos/ebpf-process-network-probes/benchmarks/compare"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
)

// The test binary doubles as the load generator, as the benchmarks binary does.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "loadgen" {
		if err := cmdLoadgen(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// Every generated event must be captured exactly once at a modest rate.
func TestCapturesEveryGeneratedEvent(t *testing.T) {
	b := benchFlags{source: "ebpf", rates: "100", classes: "exec,connect,udp", duration: 3 * time.Second,
		settle: 500 * time.Millisecond, queue: 65536, policy: "drop-oldest", ring: "16MiB", transport: "watermark"}
	cfg, err := b.config(false, nil)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := compare.Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	row := rep.Rows[0]
	if g := row.Generated; g.ExecFailed+g.ConnectFailed+g.UDPFailed != 0 {
		t.Fatalf("generator failures: %+v", g)
	}
	for _, ty := range event.Types {
		n := ty.String()
		if row.Expected[n] < 200 || row.Captured[n] != row.Expected[n] {
			t.Errorf("%s: captured %d of %d", n, row.Captured[n], row.Expected[n])
		}
	}
	if row.KernelDrops != 0 || row.QueueDropped != 0 {
		t.Errorf("kernel drops %d, queue drops %d", row.KernelDrops, row.QueueDropped)
	}
}

// A short soak, with rounds that overflow the queue, must lose no exec or
// connect and keep its books straight.
func TestShortSoak(t *testing.T) {
	b := benchFlags{source: "ebpf", rates: "500,50000", hold: "exec=50,connect=50", classes: "exec,connect,udp", duration: 3 * time.Second,
		queue: 4096, policy: "shed-low", ring: "1MiB", transport: "watermark", outputRate: "2MiB"}
	cfg, err := b.config(false, os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	s, err := compare.RunSoak(context.Background(), cfg, 16*time.Second, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Problems) > 0 || len(s.Rounds) < 2 {
		t.Fatalf("%d rounds, problems %q", len(s.Rounds), s.Problems)
	}
	if s.Stats.QueueLost["udp_send"] == 0 {
		t.Error("the queue never overflowed, so this test proves little")
	}
}

// The baseline must work for what it can see: a process and a connection that
// outlive the scan interval.
func TestPollerSeesLongLivedActivity(t *testing.T) {
	b := benchFlags{source: "poll", rates: "20", classes: "connect", duration: time.Second,
		settle: 300 * time.Millisecond, queue: 65536, policy: "drop-oldest", interval: 50 * time.Millisecond, sockPIDs: true}
	cfg, err := b.config(false, nil)
	if err != nil {
		t.Fatal(err)
	}
	src, closeSrc, err := cfg.OpenSource()
	if err != nil {
		t.Fatal(err)
	}
	defer closeSrc()
	ctx, cancel := context.WithCancel(context.Background())
	var events []event.Event
	done := make(chan error)
	go func() { done <- src.Run(ctx, func(e event.Event) { events = append(events, e) }) }()
	time.Sleep(200 * time.Millisecond)
	cmd := exec.Command("sleep", "0.4")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, ty := range []event.Type{event.TypeExec, event.TypeExit} {
		if !slices.ContainsFunc(events, func(e event.Event) bool { return e.Type == ty && int(e.PID) == cmd.Process.Pid && e.Comm == "sleep" }) {
			t.Errorf("poller missed %s of a 400 ms process", ty)
		}
	}
}
