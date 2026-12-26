//go:build linux

package probe

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
)

// Tracer owns the loaded programs, their links and the ring buffer readers.
type Tracer struct {
	objs      probesObjects
	links     []link.Link
	readers   []*Reader
	ringBytes uint32
	Attach    AttachResult
}

// Reader reads one ring buffer. It is not safe for concurrent use, but
// different Readers are independent.
type Reader struct {
	rd  *ringbuf.Reader
	rec ringbuf.Record
	// bootWall is wall-clock time at monotonic zero, used to turn ts_ns into Time.
	bootWall time.Time
}

// Open loads and attaches the programs.
func Open(opts Options) (*Tracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock limit: %w", err)
	}
	spec, err := loadProbes()
	if err != nil {
		return nil, fmt.Errorf("load spec: %w", err)
	}
	if opts.RingBytes == 0 {
		opts.RingBytes = 16 << 20
	}
	page := uint32(os.Getpagesize())
	sizes := map[string]uint32{"events": opts.RingBytes, "events_mid": page, "events_low": page}
	if opts.Transport == Split {
		sizes = map[string]uint32{"events": opts.RingBytes / 2, "events_mid": opts.RingBytes / 4, "events_low": opts.RingBytes / 4}
	}
	for name, n := range sizes {
		if n == 0 || n&(n-1) != 0 || n%page != 0 {
			return nil, fmt.Errorf("ring buffer size %d: %s gets %d bytes, which must be a power of two and a multiple of %d", opts.RingBytes, name, n, page)
		}
		spec.Maps[name].MaxEntries = n
	}
	for name, v := range map[string]any{
		"cfg_transport": uint32(opts.Transport), "cfg_ring_bytes": sizes["events"],
		"cfg_fixed_records": opts.FixedRecords, "cfg_fixed_argv": opts.FixedArgv,
	} {
		if err := spec.Variables[name].Set(v); err != nil {
			return nil, fmt.Errorf("set %s: %w", name, err)
		}
	}

	t := &Tracer{ringBytes: opts.RingBytes, Attach: AttachResult{Failed: map[Name]error{}}}
	if err := spec.LoadAndAssign(&t.objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("load programs: %+v", ve)
		}
		return nil, fmt.Errorf("load programs: %w", err)
	}

	want := opts.Probes
	if want == nil {
		want, _ = ParseNames("all")
	}
	attach := func(n Name, f func() (link.Link, error)) error {
		if !want[n] {
			return nil
		}
		l, err := f()
		if err != nil {
			t.Attach.Failed[n] = err
			if opts.Strict {
				return fmt.Errorf("attach %s: %w", n, err)
			}
			return nil
		}
		t.links = append(t.links, l)
		t.Attach.Attached = append(t.Attach.Attached, n)
		return nil
	}
	steps := []struct {
		n Name
		f func() (link.Link, error)
	}{
		{Exec, func() (link.Link, error) {
			return link.Tracepoint("sched", "sched_process_exec", t.objs.HandleExec, nil)
		}},
		{Exit, func() (link.Link, error) {
			return link.Tracepoint("sched", "sched_process_exit", t.objs.HandleExit, nil)
		}},
		{Fork, func() (link.Link, error) { return link.AttachTracing(link.TracingOptions{Program: t.objs.HandleFork}) }},
		{TCPConnect, func() (link.Link, error) { return link.Kprobe("tcp_connect", t.objs.HandleTcpConnect, nil) }},
		{TCPAccept, func() (link.Link, error) { return link.Kretprobe("inet_csk_accept", t.objs.HandleInetCskAccept, nil) }},
		{UDPSend, func() (link.Link, error) { return link.Kprobe("udp_sendmsg", t.objs.HandleUdpSendmsg, nil) }},
	}
	for _, s := range steps {
		if err := attach(s.n, s.f); err != nil {
			t.Close()
			return nil, err
		}
	}
	if len(t.Attach.Attached) == 0 {
		t.Close()
		return nil, fmt.Errorf("no probe attached: %s", t.Attach.Summary())
	}

	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Close()
		return nil, fmt.Errorf("clock_gettime: %w", err)
	}
	bootWall := time.Now().Add(-time.Duration(ts.Nano()))
	rings := []*ebpf.Map{t.objs.Events}
	if opts.Transport == Split {
		rings = append(rings, t.objs.EventsMid, t.objs.EventsLow)
	}
	for _, m := range rings {
		rd, err := ringbuf.NewReader(m)
		if err != nil {
			t.Close()
			return nil, fmt.Errorf("open ring buffer: %w", err)
		}
		t.readers = append(t.readers, &Reader{rd: rd, bootWall: bootWall})
	}
	return t, nil
}

// RingBytes is the ring buffer space for all classes together.
func (t *Tracer) RingBytes() uint32 { return t.ringBytes }

// Readers returns one reader per ring buffer, the highest class first.
func (t *Tracer) Readers() []*Reader { return t.readers }

// Read blocks for the next event.
func (r *Reader) Read() (event.Event, error) {
	if err := r.rd.ReadInto(&r.rec); err != nil {
		return event.Event{}, err
	}
	e, err := event.Parse(r.rec.RawSample)
	if err != nil {
		return event.Event{}, err
	}
	e.Time = r.bootWall.Add(time.Duration(e.TsNs))
	return e, nil
}

// Flush makes Read return everything already in the ring buffer and then an
// error for which IsDone is true. It is safe to call while Read blocks.
func (r *Reader) Flush() error { return r.rd.Flush() }

// IsDone reports whether err ends a run normally: the reader was flushed or
// closed.
func IsDone(err error) bool {
	return errors.Is(err, ringbuf.ErrFlushed) || errors.Is(err, ringbuf.ErrClosed)
}

// Counters reads the per-CPU counters map and sums over CPUs.
func (t *Tracer) Counters() (Counters, error) {
	var c Counters
	for block, dst := range []*[event.TypeCount]uint64{&c.Submitted, &c.Dropped, &c.Shed} {
		for ty := range dst {
			var vals []uint64
			if err := t.objs.Counters.Lookup(uint32(block*len(dst)+ty), &vals); err != nil {
				return c, fmt.Errorf("read counter %d for %s: %w", block, event.Type(ty), err)
			}
			for _, v := range vals {
				dst[ty] += v
			}
		}
	}
	return c, nil
}

// Detach stops the probes. What they already sent can still be read, and the
// counters stay readable. Detaching again does nothing.
func (t *Tracer) Detach() error {
	var first error
	for _, l := range t.links {
		if err := l.Close(); err != nil && first == nil {
			first = err
		}
	}
	t.links = nil
	return first
}

// Close detaches the probes and frees everything.
func (t *Tracer) Close() error {
	first := t.Detach()
	for _, r := range t.readers {
		if err := r.rd.Close(); err != nil && first == nil {
			first = err
		}
	}
	if err := t.objs.Close(); err != nil && first == nil {
		first = err
	}
	return first
}
