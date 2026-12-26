// Package event defines the event schema shared by the eBPF probes and the
// /proc poller, and parses the fixed-size record the probes write to the ring
// buffer (see bpf/event.h).
package event

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"
)

// Type identifies what happened. The numbers match enum ev_type in bpf/event.h.
type Type uint32

const (
	TypeNone Type = iota
	TypeExec
	TypeExit
	TypeFork
	TypeTCPConnect
	TypeTCPAccept
	TypeUDPSend
	TypeCount
)

var typeNames = [TypeCount]string{
	"none", "exec", "exit", "fork", "tcp_connect", "tcp_accept", "udp_send",
}

// Types lists every real event type in order.
var Types = []Type{TypeExec, TypeExit, TypeFork, TypeTCPConnect, TypeTCPAccept, TypeUDPSend}

func (t Type) String() string {
	if t < TypeCount {
		return typeNames[t]
	}
	return fmt.Sprintf("type%d", uint32(t))
}

// Class ranks a type by what it is worth when not everything fits, from 0, the
// most valuable, to Classes-1. It matches enum ev_class in bpf/event.h.
func (t Type) Class() int {
	switch t {
	case TypeExec, TypeTCPConnect:
		return 0
	case TypeExit, TypeTCPAccept:
		return 1
	}
	return 2
}

// Classes is the number of classes.
const Classes = 3

// ParseType is the inverse of String.
func ParseType(s string) (Type, bool) {
	for i, n := range typeNames {
		if n == s {
			return Type(i), true
		}
	}
	return TypeNone, false
}

func (t Type) MarshalJSON() ([]byte, error) { return json.Marshal(t.String()) }

func (t *Type) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, ok := ParseType(s)
	if !ok {
		return fmt.Errorf("unknown event type %q", s)
	}
	*t = v
	return nil
}

// Event is one process or network event. The eBPF probes and the /proc
// poller both produce this shape so their output can be compared line for line.
type Event struct {
	// Time is wall-clock time. For eBPF events it is derived from TsNs.
	Time time.Time `json:"time"`
	// TsNs is the kernel monotonic clock in nanoseconds for eBPF events and
	// zero for polled events.
	TsNs   uint64 `json:"ts_ns,omitempty"`
	Type   Type   `json:"type"`
	Source string `json:"source"` // "ebpf" or "poll"
	PID    uint32 `json:"pid"`
	PPID   uint32 `json:"ppid,omitempty"`
	UID    uint32 `json:"uid"`
	Comm   string `json:"comm"`

	Argv          []string `json:"argv,omitempty"`
	ArgvTruncated bool     `json:"argv_truncated,omitempty"`
	argvBlock     string   // argv as the kernel wrote it, until SplitArgv
	ExitCode      *uint32  `json:"exit_code,omitempty"`
	Signal        uint32   `json:"signal,omitempty"` // signal that killed the process

	Family string `json:"family,omitempty"` // "inet" or "inet6"
	SAddr  string `json:"saddr,omitempty"`
	SPort  uint16 `json:"sport,omitempty"`
	DAddr  string `json:"daddr,omitempty"`
	DPort  uint16 `json:"dport,omitempty"`
	Bytes  uint32 `json:"bytes,omitempty"`
}

// Layout of struct event in bpf/event.h. An exec record has an argv block
// after it.
const (
	HeaderSize  = 96
	CommLen     = 16
	ArgvFull    = 1024
	ArgvShort   = 128
	offTsNs     = 0
	offType     = 8
	offPID      = 12
	offPPID     = 16
	offUID      = 20
	offExitCode = 24
	offBytes    = 28
	offArgvLen  = 32
	offFamily   = 36
	offSPort    = 38
	offDPort    = 40
	offSAddr    = 48
	offDAddr    = 64
	offComm     = 80
)

const (
	afInet  = 2
	afInet6 = 10
)

// Parse decodes one raw ring buffer record. It does not set Time; the caller
// knows the boot time offset. Argv stays empty until SplitArgv.
func Parse(raw []byte) (Event, error) {
	if len(raw) < HeaderSize {
		return Event{}, fmt.Errorf("event record is %d bytes, want at least %d", len(raw), HeaderSize)
	}
	le := binary.LittleEndian
	e := Event{
		TsNs:   le.Uint64(raw[offTsNs:]),
		Type:   Type(le.Uint32(raw[offType:])),
		Source: "ebpf",
		PID:    le.Uint32(raw[offPID:]),
		PPID:   le.Uint32(raw[offPPID:]),
		UID:    le.Uint32(raw[offUID:]),
		Comm:   cString(raw[offComm : offComm+CommLen]),
	}
	if e.Type == TypeNone || e.Type >= TypeCount {
		return Event{}, fmt.Errorf("unknown event type %d", uint32(e.Type))
	}
	switch e.Type {
	case TypeExec:
		full := le.Uint32(raw[offArgvLen:])
		block := raw[HeaderSize:]
		e.ArgvTruncated = uint64(full) > uint64(len(block))
		if !e.ArgvTruncated {
			block = block[:full]
		}
		e.argvBlock = string(block)
	case TypeExit:
		status := le.Uint32(raw[offExitCode:])
		code := status >> 8 & 0xff
		e.ExitCode = &code
		e.Signal = status & 0x7f
	case TypeTCPConnect, TypeTCPAccept, TypeUDPSend:
		fam := le.Uint16(raw[offFamily:])
		e.SPort = le.Uint16(raw[offSPort:])
		e.DPort = le.Uint16(raw[offDPort:])
		e.Bytes = le.Uint32(raw[offBytes:])
		switch fam {
		case afInet:
			e.Family = "inet"
			e.SAddr = net.IP(raw[offSAddr : offSAddr+4]).String()
			e.DAddr = net.IP(raw[offDAddr : offDAddr+4]).String()
		case afInet6:
			e.Family = "inet6"
			e.SAddr = net.IP(raw[offSAddr : offSAddr+16]).String()
			e.DAddr = net.IP(raw[offDAddr : offDAddr+16]).String()
		default:
			e.Family = fmt.Sprintf("af%d", fam)
		}
	}
	return e, nil
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// SplitArgv fills Argv from the block Parse kept. A block of 1024 bytes can
// hold hundreds of arguments, and as a slice they would take many times the
// space, so events wait in the queue unsplit.
func (e *Event) SplitArgv() {
	if b := strings.TrimSuffix(e.argvBlock, "\x00"); b != "" {
		e.Argv = strings.Split(b, "\x00")
	}
	e.argvBlock = ""
}
