//go:build !linux

package probe

import (
	"errors"
	"time"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
)

// ErrUnsupported is returned on every platform but Linux.
var ErrUnsupported = errors.New("eBPF probes need a Linux kernel")

// Tracer is a stub off Linux.
type Tracer struct{ Attach AttachResult }

// Open always fails off Linux.
func Open(Options) (*Tracer, error) { return nil, ErrUnsupported }

func (t *Tracer) RingBytes() uint32           { return 0 }
func (t *Tracer) Read() (event.Event, error)  { return event.Event{}, ErrUnsupported }
func (t *Tracer) SetDeadline(time.Time)       {}
func (t *Tracer) Counters() (Counters, error) { return Counters{}, ErrUnsupported }
func (t *Tracer) Close() error                { return nil }

// Flush always fails off Linux.
func (t *Tracer) Flush() error { return ErrUnsupported }

// IsDone is always false off Linux.
func IsDone(error) bool { return false }
