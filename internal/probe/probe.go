// Package probe loads the eBPF programs, attaches them and reads the ring
// buffer. It only builds on Linux; other platforms get a stub that fails.
package probe

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
)

// Name identifies one attach point.
type Name string

const (
	Exec       Name = "exec"
	Exit       Name = "exit"
	Fork       Name = "fork"
	TCPConnect Name = "tcp_connect"
	TCPAccept  Name = "tcp_accept"
	UDPSend    Name = "udp_send"
)

// All lists every probe in attach order.
var All = []Name{Exec, Exit, Fork, TCPConnect, TCPAccept, UDPSend}

// ParseNames turns "exec,exit" or "all" into a set.
func ParseNames(s string) (map[Name]bool, error) {
	out := map[Name]bool{}
	if s == "" || s == "all" {
		for _, n := range All {
			out[n] = true
		}
		return out, nil
	}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		found := false
		for _, n := range All {
			if string(n) == part {
				out[n] = true
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown probe %q (want one of %s)", part, joinNames(All))
		}
	}
	return out, nil
}

func joinNames(ns []Name) string {
	s := make([]string, len(ns))
	for i, n := range ns {
		s[i] = string(n)
	}
	return strings.Join(s, ",")
}

// Transport says how event classes share ring buffer space. The values match
// enum transport in bpf/event.h.
type Transport uint32

const (
	// Single is one ring buffer, first come first served.
	Single Transport = iota
	// Watermark is one ring buffer in which low-value events are refused
	// above half full and mid-value events above three quarters.
	Watermark
	// Split gives half the space to a ring buffer for high-value events and
	// a quarter each to one for mid-value and one for low-value events.
	Split
)

var transportNames = []string{"single", "watermark", "split"}

func (t Transport) String() string {
	if int(t) < len(transportNames) {
		return transportNames[t]
	}
	return fmt.Sprintf("transport%d", uint32(t))
}

// ParseTransport is the inverse of String.
func ParseTransport(s string) (Transport, error) {
	if i := slices.Index(transportNames, s); i >= 0 {
		return Transport(i), nil
	}
	return 0, fmt.Errorf("unknown transport %q (want one of %s)", s, strings.Join(transportNames, ", "))
}

// Options configures the loader.
type Options struct {
	// RingBytes is the ring buffer space for all classes together. It must
	// be a power of two and a multiple of the page size, and at least four
	// pages for Split. Zero means 16 MiB.
	RingBytes uint32
	Transport Transport
	// FixedRecords gives every event the same record size, with an argv
	// block whether it needs one or not. FixedArgv never shortens argv to
	// save an exec. They turn off two choices so each can be measured.
	FixedRecords bool
	FixedArgv    bool
	// Probes selects which programs to attach. Nil means all.
	Probes map[Name]bool
	// Strict makes a failed attach fatal instead of logged.
	Strict bool
}

// Counters are the kernel-side totals read from the counters map.
type Counters struct {
	Submitted [event.TypeCount]uint64
	Dropped   [event.TypeCount]uint64 // no space left
	Shed      [event.TypeCount]uint64 // refused at the class limit to leave space for higher classes
}

// Lost is what the kernel side did not send for one type.
func (c Counters) Lost(t event.Type) uint64 { return c.Dropped[t] + c.Shed[t] }

// TotalLost sums losses over all types.
func (c Counters) TotalLost() uint64 {
	var n uint64
	for t := range c.Dropped {
		n += c.Lost(event.Type(t))
	}
	return n
}

// TotalSubmitted sums submissions over all types.
func (c Counters) TotalSubmitted() uint64 {
	var n uint64
	for _, v := range c.Submitted {
		n += v
	}
	return n
}

// AttachResult records which probes attached and which failed.
type AttachResult struct {
	Attached []Name
	Failed   map[Name]error
}

// Summary is one line per probe, for logs.
func (a AttachResult) Summary() string {
	parts := make([]string, 0, len(a.Attached)+len(a.Failed))
	for _, n := range a.Attached {
		parts = append(parts, string(n)+"=ok")
	}
	failed := make([]string, 0, len(a.Failed))
	for n := range a.Failed {
		failed = append(failed, string(n))
	}
	sort.Strings(failed)
	for _, n := range failed {
		parts = append(parts, n+"=FAILED("+a.Failed[Name(n)].Error()+")")
	}
	return strings.Join(parts, " ")
}
