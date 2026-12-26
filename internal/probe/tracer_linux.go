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

// Tracer owns the loaded programs, their links and the ring buffer reader.
type Tracer struct {
	objs   probesObjects
	links  []link.Link
	rd     *ringbuf.Reader
	rec    ringbuf.Record
	Attach AttachResult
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
	if opts.RingBytes&(opts.RingBytes-1) != 0 || opts.RingBytes%uint32(os.Getpagesize()) != 0 {
		return nil, fmt.Errorf("ring buffer size %d must be a power of two and a multiple of %d", opts.RingBytes, os.Getpagesize())
	}
	spec.Maps["events"].MaxEntries = opts.RingBytes

	t := &Tracer{Attach: AttachResult{Failed: map[Name]error{}}}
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

	rd, err := ringbuf.NewReader(t.objs.Events)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("open ring buffer: %w", err)
	}
	t.rd = rd

	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Close()
		return nil, fmt.Errorf("clock_gettime: %w", err)
	}
	t.bootWall = time.Now().Add(-time.Duration(ts.Nano()))
	return t, nil
}

// RingBytes is the ring buffer size actually in use.
func (t *Tracer) RingBytes() uint32 { return t.objs.Events.MaxEntries() }

// Read blocks for the next event. It is not safe for concurrent use.
func (t *Tracer) Read() (event.Event, error) {
	if err := t.rd.ReadInto(&t.rec); err != nil {
		return event.Event{}, err
	}
	e, err := event.Parse(t.rec.RawSample)
	if err != nil {
		return event.Event{}, err
	}
	e.Time = t.bootWall.Add(time.Duration(e.TsNs))
	return e, nil
}

// SetDeadline bounds later Reads. It blocks while a Read is in progress.
func (t *Tracer) SetDeadline(d time.Time) { t.rd.SetDeadline(d) }

// Flush makes Read return everything already in the ring buffer and then an
// error for which IsDone is true.
func (t *Tracer) Flush() error { return t.rd.Flush() }

// IsDone reports whether err ends a run normally: the reader was flushed or
// closed, or hit its deadline.
func IsDone(err error) bool {
	return errors.Is(err, ringbuf.ErrFlushed) || errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded)
}

// Counters reads the per-CPU counters map and sums over CPUs.
func (t *Tracer) Counters() (Counters, error) {
	var c Counters
	for ty := event.Type(0); ty < event.TypeCount; ty++ {
		var vals []uint64
		if err := t.objs.Counters.Lookup(uint32(ty), &vals); err != nil {
			return c, fmt.Errorf("read submitted[%s]: %w", ty, err)
		}
		for _, v := range vals {
			c.Submitted[ty] += v
		}
		vals = vals[:0]
		if err := t.objs.Counters.Lookup(uint32(event.TypeCount)+uint32(ty), &vals); err != nil {
			return c, fmt.Errorf("read dropped[%s]: %w", ty, err)
		}
		for _, v := range vals {
			c.Dropped[ty] += v
		}
	}
	return c, nil
}

// Close detaches everything.
func (t *Tracer) Close() error {
	var first error
	if t.rd != nil {
		if err := t.rd.Close(); err != nil && first == nil {
			first = err
		}
	}
	for _, l := range t.links {
		if err := l.Close(); err != nil && first == nil {
			first = err
		}
	}
	if err := t.objs.Close(); err != nil && first == nil {
		first = err
	}
	return first
}
