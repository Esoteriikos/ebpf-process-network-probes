// Package pipeline joins an event source to the bounded queue, the JSONL
// writer and the metrics registry, and reports totals when the run ends.
package pipeline

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"sync"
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
}

// Stats are the totals for one run.
type Stats struct {
	Duration      time.Duration     `json:"duration_s"`
	Read          map[string]uint64 `json:"read"`
	Written       uint64            `json:"written"`
	QueueDropped  uint64            `json:"queue_dropped"`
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
		qdrop:    r.NewCounterVec("pnp_queue_dropped_total", "Events dropped by the user-space queue, by policy.", "policy"),
		depth:    r.NewGauge("pnp_queue_depth", "Events waiting in the user-space queue."),
		capacity: r.NewGauge("pnp_queue_capacity", "Capacity of the user-space queue."),
		eps:      r.NewGauge("pnp_events_per_second", "Events read in the last metrics interval, per second."),
		up:       r.NewGauge("pnp_up", "1 while the pipeline runs."),
	}
}

// Run drives src until ctx ends, then drains the queue and returns totals.
func Run(ctx context.Context, src Source, cfg Config) (Stats, error) {
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 65536
	}
	if cfg.MetricsInterval <= 0 {
		cfg.MetricsInterval = time.Second
	}
	q := queue.New[event.Event](cfg.QueueSize, cfg.Policy)
	var g *gauges
	if cfg.Metrics != nil {
		g = register(cfg.Metrics)
		g.capacity.Set(float64(q.Cap()))
		g.up.Set(1)
		defer g.up.Set(0)
	}

	var mu sync.Mutex
	read := make([]uint64, event.TypeCount)
	written := make([]uint64, event.TypeCount)

	start := time.Now()
	emit := func(e event.Event) {
		mu.Lock()
		read[e.Type]++
		mu.Unlock()
		if g != nil {
			g.read.With(e.Type.String()).Add(1)
		}
		q.Push(e)
	}

	// Writer goroutine.
	var wg sync.WaitGroup
	wg.Add(1)
	writeErr := make(chan error, 1)
	go func() {
		defer wg.Done()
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
			if enc != nil {
				if err := enc.Encode(e); err != nil {
					select {
					case writeErr <- err:
					default:
					}
				}
				if q.Len() == 0 {
					_ = bw.Flush()
				}
			}
			mu.Lock()
			written[e.Type]++
			mu.Unlock()
			if g != nil {
				g.written.With(e.Type.String()).Add(1)
			}
			if cfg.Observe != nil {
				cfg.Observe(e)
			}
		}
		if bw != nil {
			_ = bw.Flush()
		}
	}()

	// Gauge refresher.
	refreshCtx, stopRefresh := context.WithCancel(context.Background())
	refreshDone := make(chan struct{})
	go func() {
		defer close(refreshDone)
		if g == nil {
			return
		}
		tick := time.NewTicker(cfg.MetricsInterval)
		defer tick.Stop()
		var last uint64
		lastT := time.Now()
		for {
			select {
			case <-refreshCtx.Done():
				return
			case now := <-tick.C:
				mu.Lock()
				var total uint64
				for _, n := range read {
					total += n
				}
				mu.Unlock()
				dt := now.Sub(lastT).Seconds()
				if dt > 0 {
					g.eps.Set(float64(total-last) / dt)
				}
				last, lastT = total, now
				g.depth.Set(float64(q.Len()))
				g.qdrop.Set(q.Policy().String(), q.Dropped())
				if kc, err := src.KernelCounters(); err == nil {
					for _, ty := range event.Types {
						g.ksub.Set(ty.String(), kc.Submitted[ty])
						g.kdrop.Set(ty.String(), kc.Dropped[ty])
						g.kshed.Set(ty.String(), kc.Shed[ty])
					}
				}
			}
		}
	}()

	runErr := src.Run(ctx, emit)
	q.Close()
	wg.Wait()
	stopRefresh()
	<-refreshDone

	st := Stats{
		Duration:      time.Since(start),
		Read:          map[string]uint64{},
		QueueDropped:  q.Dropped(),
		QueueCapacity: q.Cap(),
		QueuePolicy:   q.Policy().String(),
		QueueMaxDepth: q.MaxLen(),
		KernelSubmit:  map[string]uint64{},
		KernelDropped: map[string]uint64{},
		KernelShed:    map[string]uint64{},
	}
	mu.Lock()
	for _, ty := range event.Types {
		st.Read[ty.String()] = read[ty]
		st.Written += written[ty]
	}
	mu.Unlock()
	if kc, err := src.KernelCounters(); err == nil {
		st.Kernel = kc
		for _, ty := range event.Types {
			st.KernelSubmit[ty.String()] = kc.Submitted[ty]
			st.KernelDropped[ty.String()] = kc.Dropped[ty]
			st.KernelShed[ty.String()] = kc.Shed[ty]
		}
		if g != nil {
			for _, ty := range event.Types {
				g.ksub.Set(ty.String(), kc.Submitted[ty])
				g.kdrop.Set(ty.String(), kc.Dropped[ty])
				g.kshed.Set(ty.String(), kc.Shed[ty])
			}
		}
	}
	if g != nil {
		g.qdrop.Set(q.Policy().String(), q.Dropped())
		g.depth.Set(0)
	}
	select {
	case err := <-writeErr:
		if runErr == nil {
			runErr = err
		}
	default:
	}
	return st, runErr
}

// TracerSource adapts a probe.Tracer to Source.
type TracerSource struct {
	T *probe.Tracer
}

// drainLimit bounds how long Run keeps reading after ctx ends, in case events
// arrive faster than they can be drained.
const drainLimit = 5 * time.Second

// Run reads every ring buffer until ctx is done, then drains what is left.
func (s TracerSource) Run(ctx context.Context, emit func(event.Event)) error {
	readers := s.T.Readers()
	errs := make(chan error, len(readers))
	for _, r := range readers {
		go func() { errs <- readRing(ctx, r, emit) }()
	}
	var first error
	for range readers {
		if err := <-errs; err != nil && first == nil {
			first = err
			// The other readers still run; stop them too.
			for _, r := range readers {
				_ = r.Flush()
			}
		}
	}
	return first
}

func readRing(ctx context.Context, r *probe.Reader, emit func(event.Event)) error {
	// Flush is the only reader call that is safe while Read blocks: the
	// others wait for the lock Read holds.
	stop := context.AfterFunc(ctx, func() { _ = r.Flush() })
	defer stop()
	var drainUntil time.Time
	for {
		e, err := r.Read()
		if err != nil {
			if probe.IsDone(err) {
				return nil
			}
			return err
		}
		emit(e)
		if ctx.Err() == nil {
			continue
		}
		if now := time.Now(); drainUntil.IsZero() {
			drainUntil = now.Add(drainLimit)
		} else if now.After(drainUntil) {
			return nil
		}
	}
}

// KernelCounters reads the kernel counters map.
func (s TracerSource) KernelCounters() (probe.Counters, error) { return s.T.Counters() }
