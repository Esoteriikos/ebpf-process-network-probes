//go:build !linux

package probe

import (
	"errors"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
)

// ErrUnsupported is returned on every platform but Linux.
var ErrUnsupported = errors.New("eBPF probes need a Linux kernel")

// Tracer is a stub off Linux.
type Tracer struct{ Attach AttachResult }

// Reader is a stub off Linux.
type Reader struct{}

// Open always fails off Linux.
func Open(Options) (*Tracer, error) { return nil, ErrUnsupported }

func (t *Tracer) RingBytes() uint32           { return 0 }
func (t *Tracer) Readers() []*Reader          { return nil }
func (t *Tracer) Counters() (Counters, error) { return Counters{}, ErrUnsupported }
func (t *Tracer) Detach() error               { return nil }
func (t *Tracer) Close() error                { return nil }

func (r *Reader) Read() (event.Event, error) { return event.Event{}, ErrUnsupported }
func (r *Reader) Flush() error               { return ErrUnsupported }

// IsDone is always false off Linux.
func IsDone(error) bool { return false }
