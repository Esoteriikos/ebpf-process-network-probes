package pipeline

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/metrics"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/probe"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/queue"
)

// burstSource emits n events of alternating types as fast as it can, then
// returns. Its kernel counters report submitted=n so the pipeline's summary
// can be checked.
type burstSource struct {
	n     int
	pause time.Duration // optional pause after emitting, before returning
}

func (f burstSource) Run(ctx context.Context, emit func(event.Event)) error {
	for i := 0; i < f.n; i++ {
		ty := event.TypeExec
		if i%2 == 1 {
			ty = event.TypeTCPConnect
		}
		emit(event.Event{Time: time.Unix(0, int64(i)), Type: ty, Source: "test", PID: uint32(i), Comm: "test", Argv: []string{"a && b > c"}})
	}
	if f.pause > 0 {
		time.Sleep(f.pause)
	}
	return nil
}

func (f burstSource) KernelCounters() (probe.Counters, error) {
	var c probe.Counters
	c.Submitted[event.TypeExec] = uint64((f.n + 1) / 2)
	c.Submitted[event.TypeTCPConnect] = uint64(f.n / 2)
	c.Dropped[event.TypeExec] = 3
	return c, nil
}

func TestRunWritesEveryEventWhenQueueIsLarge(t *testing.T) {
	var out bytes.Buffer
	reg := metrics.New()
	seen := 0
	st, err := Run(context.Background(), burstSource{n: 1000}, Config{
		QueueSize: 4096, Policy: queue.DropNewest, Out: &out, Metrics: reg,
		Observe: func(event.Event) { seen++ },
	})
	if err != nil {
		t.Fatal(err)
	}
	if st.Written != 1000 || seen != 1000 || st.QueueDropped != 0 {
		t.Fatalf("written %d seen %d dropped %d", st.Written, seen, st.QueueDropped)
	}
	if st.Read["exec"] != 500 || st.Read["tcp_connect"] != 500 {
		t.Fatalf("read %v", st.Read)
	}
	if st.KernelDropped["exec"] != 3 || st.KernelSubmit["exec"] != 500 {
		t.Fatalf("kernel counters not carried: %v %v", st.KernelSubmit, st.KernelDropped)
	}

	if !strings.Contains(out.String(), `"a && b > c"`) {
		t.Fatalf("argv was escaped: %.200s", out.String())
	}
	lines := 0
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		var e event.Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("bad JSONL line %q: %v", sc.Text(), err)
		}
		lines++
	}
	if lines != 1000 {
		t.Fatalf("%d JSONL lines", lines)
	}

	var sb strings.Builder
	if err := reg.Write(&sb); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`pnp_events_read_total{type="exec"} 500`,
		`pnp_events_written_total{type="tcp_connect"} 500`,
		`pnp_kernel_dropped_total{type="exec"} 3`,
		`pnp_queue_dropped_total{type="exec"} 0`,
		"pnp_queue_capacity 4096",
	} {
		if !strings.Contains(sb.String(), want) {
			t.Fatalf("metrics missing %q:\n%s", want, sb.String())
		}
	}
}

func TestRunCountsQueueDropsWhenWriterIsSlow(t *testing.T) {
	// A tiny queue and a writer slowed by Observe forces drops. The source
	// bursts 500 events in far less time than the writer needs.
	st, err := Run(context.Background(), burstSource{n: 500}, Config{
		QueueSize: 8, Policy: queue.DropOldest,
		Observe: func(event.Event) { time.Sleep(200 * time.Microsecond) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if st.QueueDropped == 0 {
		t.Fatal("expected queue drops")
	}
	if st.Written+st.QueueDropped != 500 {
		t.Fatalf("written %d + dropped %d != 500", st.Written, st.QueueDropped)
	}
	if st.QueuePolicy != "drop-oldest" || st.QueueCapacity != 8 {
		t.Fatalf("policy %s cap %d", st.QueuePolicy, st.QueueCapacity)
	}
}

func TestStatsJSONHasSeconds(t *testing.T) {
	st := Stats{Duration: 1500 * time.Millisecond, Read: map[string]uint64{}}
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"duration_s":1.5`) {
		t.Fatalf("json %s", b)
	}
}

type failingWriter struct{ left int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.left -= len(p); w.left < 0 {
		return 0, errors.New("no space left on device")
	}
	return len(p), nil
}

// endlessSource emits until ctx ends.
type endlessSource struct{ burstSource }

func (endlessSource) Run(ctx context.Context, emit func(event.Event)) error {
	for ctx.Err() == nil {
		emit(event.Event{Type: event.TypeExec})
		time.Sleep(10 * time.Microsecond)
	}
	return nil
}

func TestRunEndsWhenTheOutputFails(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := Run(ctx, endlessSource{}, Config{Out: &failingWriter{left: 1 << 17}})
	if err == nil || !strings.Contains(err.Error(), "no space left") {
		t.Fatalf("err %v", err)
	}
	if ctx.Err() != nil || st.Written == 0 {
		t.Fatalf("ran until the deadline, or wrote nothing (%d)", st.Written)
	}
}

type blockedWriter struct{ release chan struct{} }

func (w blockedWriter) Write(p []byte) (int, error) { <-w.release; return len(p), nil }

func TestRunGivesUpOnAStalledOutput(t *testing.T) {
	w := blockedWriter{make(chan struct{})}
	defer close(w.release)
	st, err := Run(context.Background(), burstSource{n: 100}, Config{Out: w, StallLimit: 50 * time.Millisecond})
	if !errors.Is(err, ErrOutputStalled) {
		t.Fatalf("err %v", err)
	}
	if st.Read["exec"] != 50 {
		t.Fatalf("totals are missing: %+v", st)
	}
}

func TestQueueShedsLowClassesFirst(t *testing.T) {
	// The writer is held until everything has arrived, so the queue overflows.
	hold := make(chan struct{})
	src := sourceFunc(func(emit func(event.Event)) {
		for i := range 1000 {
			ty := event.TypeUDPSend
			if i%100 == 0 {
				ty = event.TypeExec
			}
			emit(event.Event{Type: ty})
		}
		close(hold)
	})
	st, err := Run(context.Background(), src, Config{QueueSize: 50, Policy: queue.ShedLow, Observe: func(event.Event) { <-hold }})
	if err != nil {
		t.Fatal(err)
	}
	if st.QueueLost["exec"] != 0 || st.QueueLost["udp_send"] == 0 || st.Written+st.QueueDropped != 1000 {
		t.Fatalf("lost %v, written %d", st.QueueLost, st.Written)
	}
}

type sourceFunc func(emit func(event.Event))

func (f sourceFunc) Run(_ context.Context, emit func(event.Event)) error { f(emit); return nil }
func (sourceFunc) KernelCounters() (probe.Counters, error)               { return probe.Counters{}, nil }
