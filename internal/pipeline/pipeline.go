// Package pipeline joins an event source to the bounded queue, the JSONL
// writer and the metrics registry, and reports totals when the run ends.
package pipeline

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/metrics"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/probe"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/queue"
)

// Source produces events until the context ends.
type Source interface {
	// Run calls emit for every event, possibly from several goroutines. It
	// returns when ctx is done.
	Run(ctx context.Context, emit func(event.Event)) error
	// KernelCounters returns kernel-side submitted and dropped counts. A
	// source with no kernel side returns zeros.
	KernelCounters() (probe.Counters, error)
}

// Config sets up one run.
type Config struct {
	QueueSize int
	Policy    queue.Policy
	// Out receives one JSON object per line. Nil discards.
	Out io.Writer
	// Metrics receives counters and gauges. Nil disables.
	Metrics *metrics.Registry
	// Observe is called for every event the writer handles, after the queue.
	Observe func(event.Event)
	// MetricsInterval is how often gauges are refreshed. Zero means 1s.
	MetricsInterval time.Duration
	// StallLimit is how long the output may make no progress after the run
	// ends before Run gives up on what is still queued. Zero means 5s.
	StallLimit time.Duration
}

// Stats are the totals for one run.
type Stats struct {
	Duration      time.Duration     `json:"duration_s"`
	Read          map[string]uint64 `json:"read"`
	Written       uint64            `json:"written"`
	QueueDropped  uint64            `json:"queue_dropped"`
	QueueLost     map[string]uint64 `json:"queue_dropped_by_type"`
	QueueCapacity int               `json:"queue_capacity"`
	QueuePolicy   string            `json:"queue_policy"`
	QueueMaxDepth int               `json:"queue_max_depth"`
	Kernel        probe.Counters    `json:"-"`
	KernelSubmit  map[string]uint64 `json:"kernel_submitted"`
	KernelDropped map[string]uint64 `json:"kernel_dropped"`
	KernelShed    map[string]uint64 `json:"kernel_shed"`
}

// MarshalJSON writes the duration in seconds.
func (s Stats) MarshalJSON() ([]byte, error) {
	type alias Stats
	return json.Marshal(struct {
		alias
		Duration float64 `json:"duration_s"`
	}{alias(s), s.Duration.Seconds()})
}

type gauges struct {
	read, written, ksub, kdrop, kshed, qdrop *metrics.CounterVec
	depth, capacity, eps, up                 *metrics.Gauge
}

func register(r *metrics.Registry) *gauges {
	return &gauges{
		read:     r.NewCounterVec("pnp_events_read_total", "Events read from the source, by type.", "type"),
		written:  r.NewCounterVec("pnp_events_written_total", "Events written after the queue, by type.", "type"),
		ksub:     r.NewCounterVec("pnp_kernel_submitted_total", "Events the eBPF programs wrote into the ring buffer, by type.", "type"),
		kdrop:    r.NewCounterVec("pnp_kernel_dropped_total", "Events the eBPF programs dropped because bpf_ringbuf_reserve failed, by type.", "type"),
		kshed:    r.NewCounterVec("pnp_kernel_shed_total", "Events the eBPF programs refused at the class fill limit, to leave space for higher classes, by type.", "type"),
		qdrop:    r.NewCounterVec("pnp_queue_dropped_total", "Events dropped by the full user-space queue, by type.", "type"),
		depth:    r.NewGauge("pnp_queue_depth", "Events waiting in the user-space queue."),
		capacity: r.NewGauge("pnp_queue_capacity", "Capacity of the user-space queue."),
		eps:      r.NewGauge("pnp_events_per_second", "Events read in the last metrics interval, per second."),
		up:       r.NewGauge("pnp_up", "1 while the pipeline runs."),
	}
}

// ErrOutputStalled means the output stopped accepting events, so the ones
// still queued at the end of the run were not written.
var ErrOutputStalled = errors.New("output stalled")

// perType is one counter per event type.
type perType [event.TypeCount]atomic.Uint64

func (c *perType) byName() map[string]uint64 {
	m := make(map[string]uint64, len(event.Types))
	for _, ty := range event.Types {
		m[ty.String()] = c[ty].Load()
	}
	return m
}

func (c *perType) total() (n uint64) {
	for i := range c {
		n += c[i].Load()
	}
	return n
}

// Run drives src until ctx ends or the output fails, then writes what is
// queued and returns totals. The totals are valid even when err is not nil.
func Run(ctx context.Context, src Source, cfg Config) (Stats, error) {
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 65536
	}
	if cfg.MetricsInterval <= 0 {
		cfg.MetricsInterval = time.Second
	}
	if cfg.StallLimit <= 0 {
		cfg.StallLimit = 5 * time.Second
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	q := queue.New(cfg.QueueSize, cfg.Policy, event.Classes, func(e event.Event) int { return e.Type.Class() })
	var read, written, lost perType
	start := time.Now()

	writerDone := make(chan error, 1)
	go func() {
		err := write(q, cfg, &written)
		cancel() // without an output there is no point in reading on
		writerDone <- err
	}()

	var stopMetrics func()
	if cfg.Metrics != nil {
		stopMetrics = publish(cfg, src, q, &read, &written, &lost)
	}

	err := src.Run(ctx, func(e event.Event) {
		read[e.Type].Add(1)
		if victim, dropped := q.Push(e); dropped {
			lost[victim.Type].Add(1)
		}
	})
	q.Close()
	if werr := waitForWriter(writerDone, &written, cfg.StallLimit); werr != nil {
		err = werr
	}
	if stopMetrics != nil {
		stopMetrics()
	}

	st := Stats{
		Duration:      time.Since(start),
		Read:          read.byName(),
		Written:       written.total(),
		QueueDropped:  lost.total(),
		QueueLost:     lost.byName(),
		QueueCapacity: q.Cap(),
		QueuePolicy:   q.Policy().String(),
		QueueMaxDepth: q.MaxLen(),
		KernelSubmit:  map[string]uint64{},
		KernelDropped: map[string]uint64{},
		KernelShed:    map[string]uint64{},
	}
	if kc, kerr := src.KernelCounters(); kerr == nil {
		st.Kernel = kc
		for _, ty := range event.Types {
			st.KernelSubmit[ty.String()] = kc.Submitted[ty]
			st.KernelDropped[ty.String()] = kc.Dropped[ty]
			st.KernelShed[ty.String()] = kc.Shed[ty]
		}
	}
	return st, err
}

// write moves events from the queue to the output until the queue is closed
// and empty or a write fails.
func write(q *queue.Queue[event.Event], cfg Config, written *perType) error {
	var bw *bufio.Writer
	var enc *json.Encoder
	if cfg.Out != nil {
		bw = bufio.NewWriterSize(cfg.Out, 1<<16)
		enc = json.NewEncoder(bw)
		enc.SetEscapeHTML(false) // keep && and > in argv readable
	}
	for {
		e, ok := q.Pop()
		if !ok {
			break
		}
		e.SplitArgv()
		if enc != nil {
			err := enc.Encode(e)
			if err == nil && q.Len() == 0 {
				err = bw.Flush()
			}
			if err != nil {
				return fmt.Errorf("write events: %w", err)
			}
		}
		written[e.Type].Add(1)
		if cfg.Observe != nil {
			cfg.Observe(e)
		}
	}
	if bw != nil {
		if err := bw.Flush(); err != nil {
			return fmt.Errorf("write events: %w", err)
		}
	}
	return nil
}

// waitForWriter waits as long as the writer makes progress.
func waitForWriter(done <-chan error, written *perType, limit time.Duration) error {
	for last := written.total(); ; {
		select {
		case err := <-done:
			return err
		case <-time.After(limit):
		}
		now := written.total()
		if now == last {
			return fmt.Errorf("%w for %s", ErrOutputStalled, limit)
		}
		last = now
	}
}

// publish keeps the metrics current until the returned function is called.
func publish(cfg Config, src Source, q *queue.Queue[event.Event], read, written, lost *perType) (stop func()) {
	g := register(cfg.Metrics)
	g.capacity.Set(float64(q.Cap()))
	g.up.Set(1)
	refresh := func() {
		g.depth.Set(float64(q.Len()))
		kc, err := src.KernelCounters()
		for _, ty := range event.Types {
			name := ty.String()
			g.read.Set(name, read[ty].Load())
			g.written.Set(name, written[ty].Load())
			g.qdrop.Set(name, lost[ty].Load())
			if err == nil {
				g.ksub.Set(name, kc.Submitted[ty])
				g.kdrop.Set(name, kc.Dropped[ty])
				g.kshed.Set(name, kc.Shed[ty])
			}
		}
	}
	refresh()
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(cfg.MetricsInterval)
		defer tick.Stop()
		last, lastAt := read.total(), time.Now()
		for {
			select {
			case <-quit:
				return
			case now := <-tick.C:
				refresh()
				total := read.total()
				g.eps.Set(float64(total-last) / now.Sub(lastAt).Seconds())
				last, lastAt = total, now
			}
		}
	}()
	return func() {
		close(quit)
		<-done
		refresh()
		g.up.Set(0)
	}
}

// TracerSource adapts a probe.Tracer to Source.
type TracerSource struct {
	T *probe.Tracer
}

// Run reads every ring buffer until ctx is done, then detaches the probes and
// reads what is left. Detaching first means that nothing can be sent after the
// last read, so the kernel's count and the number of events read are equal.
// The tracer sends no more events after Run returns.
func (s TracerSource) Run(ctx context.Context, emit func(event.Event)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	readers := s.T.Readers()
	detached := make(chan error, 1)
	go func() {
		<-ctx.Done()
		err := s.T.Detach()
		// Flush is the only reader call that is safe while Read blocks: the
		// others wait for the lock Read holds.
		for _, r := range readers {
			err = errors.Join(err, r.Flush())
		}
		detached <- err
	}()
	errs := make(chan error, len(readers))
	for _, r := range readers {
		go func() {
			err := readRing(r, emit)
			cancel() // when one reader fails, stop the others too
			errs <- err
		}()
	}
	var err error
	for range readers {
		err = errors.Join(err, <-errs)
	}
	return errors.Join(err, <-detached)
}

// readRing reads until the reader is flushed and empty.
func readRing(r *probe.Reader, emit func(event.Event)) error {
	for {
		e, err := r.Read()
		if probe.IsDone(err) {
			return nil
		}
		if err != nil {
			return err
		}
		emit(e)
	}
}

// KernelCounters reads the kernel counters map.
func (s TracerSource) KernelCounters() (probe.Counters, error) { return s.T.Counters() }
