// Package probe loads the eBPF programs, attaches them and reads the ring
// buffer. It only builds on Linux; other platforms get a stub that fails.
package probe

import (
	"fmt"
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

// Options configures the loader.
type Options struct {
	// RingBytes is the ring buffer size. It must be a power of two and a
	// multiple of the page size. Zero means 16 MiB.
	RingBytes uint32
	// Probes selects which programs to attach. Nil means all.
	Probes map[Name]bool
	// Strict makes a failed attach fatal instead of logged.
	Strict bool
}

// Counters are the kernel-side totals read from the counters map.
type Counters struct {
	Submitted [event.TypeCount]uint64
	Dropped   [event.TypeCount]uint64
}

// TotalDropped sums drops over all types.
func (c Counters) TotalDropped() uint64 {
	var n uint64
	for _, v := range c.Dropped {
		n += v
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
