// Package poller is the baseline: it scans /proc and /proc/net/tcp at a fixed
// interval and turns the differences between two scans into events with the
// same schema the eBPF probes use. It cannot see anything that starts and
// ends between two scans, cannot see UDP sends at all, and cannot tell a fork
// from an exec.
package poller

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/probe"
)

// Config sets the scan interval and the /proc root (for tests).
type Config struct {
	Interval time.Duration
	ProcRoot string
	// SocketPIDs resolves the owning pid of a new socket by scanning
	// /proc/[pid]/fd. It costs a full fd walk whenever a new socket appears.
	SocketPIDs bool
}

type procKey struct {
	pid       uint32
	startTime uint64
}

type procInfo struct {
	ppid uint32
	uid  uint32
	comm string
}

type sockInfo struct {
	local, remote string
	lport, rport  uint16
	family        string
	inode         uint64
	state         int
}

// Poller holds state between scans.
type Poller struct {
	cfg    Config
	procs  map[procKey]procInfo
	socks  map[string]struct{} // address pair as written in /proc/net -> seen
	scans  atomic.Uint64
	scanNs atomic.Int64 // total time spent scanning
}

// New makes a poller. The first scan only records state; events start from
// the second scan.
func New(cfg Config) *Poller {
	if cfg.Interval <= 0 {
		cfg.Interval = 100 * time.Millisecond
	}
	if cfg.ProcRoot == "" {
		cfg.ProcRoot = "/proc"
	}
	return &Poller{cfg: cfg, procs: map[procKey]procInfo{}, socks: map[string]struct{}{}}
}

// Scans is the number of scans done so far.
func (p *Poller) Scans() uint64 { return p.scans.Load() }

// ScanTime is the total time spent inside scans.
func (p *Poller) ScanTime() time.Duration { return time.Duration(p.scanNs.Load()) }

// KernelCounters are always zero: there is no kernel side.
func (p *Poller) KernelCounters() (probe.Counters, error) { return probe.Counters{}, nil }

// Run scans until ctx ends.
func (p *Poller) Run(ctx context.Context, emit func(event.Event)) error {
	if err := p.Scan(nil); err != nil {
		return fmt.Errorf("first scan: %w", err)
	}
	tick := time.NewTicker(p.cfg.Interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			if err := p.Scan(emit); err != nil {
				return err
			}
		}
	}
}

// Scan does one pass. With a nil emit it only records state.
func (p *Poller) Scan(emit func(event.Event)) error {
	t0 := time.Now()
	defer func() {
		p.scans.Add(1)
		p.scanNs.Add(int64(time.Since(t0)))
	}()
	now := time.Now()
	if err := p.scanProcs(now, emit); err != nil {
		return err
	}
	return p.scanSockets(now, emit)
}

func (p *Poller) scanProcs(now time.Time, emit func(event.Event)) error {
	dir, err := os.Open(p.cfg.ProcRoot)
	if err != nil {
		return err
	}
	entries, err := dir.ReadDir(-1) // unlike os.ReadDir, keeps the kernel's order
	dir.Close()
	if err != nil {
		return err
	}
	seen := make(map[procKey]struct{}, len(entries))
	// Highest pid first: /proc lists pids in ascending order, and the newest
	// processes are the ones most likely to be gone by the end of the scan.
	for _, de := range slices.Backward(entries) {
		pid64, err := strconv.ParseUint(de.Name(), 10, 32)
		if err != nil {
			continue
		}
		pid := uint32(pid64)
		dir := filepath.Join(p.cfg.ProcRoot, de.Name())
		stat, err := os.ReadFile(filepath.Join(dir, "stat"))
		if err != nil {
			continue // exited while we looked
		}
		comm, ppid, start, ok := parseStat(stat)
		if !ok {
			continue
		}
		key := procKey{pid, start}
		seen[key] = struct{}{}
		// The same process with a new name has exec'd since the last scan.
		if old, known := p.procs[key]; known && old.comm == comm {
			continue
		}
		info := procInfo{ppid: ppid, comm: comm, uid: readUID(filepath.Join(dir, "status"))}
		p.procs[key] = info
		if emit == nil {
			continue
		}
		argv := readCmdline(filepath.Join(dir, "cmdline"))
		emit(event.Event{
			Time: now, Type: event.TypeExec, Source: "poll",
			PID: pid, PPID: ppid, UID: info.uid, Comm: comm, Argv: argv,
		})
	}
	for key, info := range p.procs {
		if _, ok := seen[key]; ok {
			continue
		}
		delete(p.procs, key)
		if emit != nil {
			emit(event.Event{
				Time: now, Type: event.TypeExit, Source: "poll",
				PID: key.pid, PPID: info.ppid, UID: info.uid, Comm: info.comm,
			})
		}
	}
	return nil
}

// parseStat pulls comm, ppid and starttime out of /proc/[pid]/stat.
func parseStat(b []byte) (comm string, ppid uint32, start uint64, ok bool) {
	open := bytes.IndexByte(b, '(')
	closeIdx := bytes.LastIndexByte(b, ')')
	if open < 0 || closeIdx < open {
		return "", 0, 0, false
	}
	comm = string(b[open+1 : closeIdx])
	fields := strings.Fields(string(b[closeIdx+1:]))
	// fields[0]=state fields[1]=ppid ... fields[19]=starttime
	if len(fields) < 20 {
		return "", 0, 0, false
	}
	pp, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil {
		return "", 0, 0, false
	}
	st, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return "", 0, 0, false
	}
	return comm, uint32(pp), st, true
}

func readUID(statusPath string) uint32 {
	f, err := os.Open(statusPath)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Uid:") {
			fs := strings.Fields(line)
			if len(fs) >= 2 {
				u, _ := strconv.ParseUint(fs[1], 10, 32)
				return uint32(u)
			}
		}
	}
	return 0
}

func readCmdline(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return nil
	}
	b = bytes.TrimSuffix(b, []byte{0})
	parts := bytes.Split(b, []byte{0})
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = string(p)
	}
	return out
}

// TCP states from include/net/tcp_states.h.
const (
	tcpEstablished = 1
	tcpListen      = 10
)

func (p *Poller) scanSockets(now time.Time, emit func(event.Event)) error {
	seen := make(map[string]struct{}, len(p.socks))
	listen := map[uint16]bool{}
	var fresh []sockInfo
	for _, name := range []string{"tcp", "tcp6"} {
		v6 := name == "tcp6"
		b, err := os.ReadFile(filepath.Join(p.cfg.ProcRoot, "net", name))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		_, b, _ = bytes.Cut(b, []byte("\n")) // header
		for line := range bytes.Lines(b) {
			// "  sl: local remote st ...". The two addresses identify the
			// socket, so one already seen costs a map lookup and no parsing.
			_, rest, ok := bytes.Cut(line, []byte(": "))
			i := bytes.IndexByte(rest, ' ')
			if !ok || i < 0 || len(rest) < 2*i+4 {
				continue
			}
			key, state := rest[:2*i+1], string(rest[2*i+2:2*i+4])
			if state == "07" { // closed
				continue
			}
			if _, known := p.socks[string(key)]; known && state != "0A" {
				seen[string(key)] = struct{}{}
				continue
			}
			s, ok := parseProcNetLine(string(line), v6)
			if !ok {
				continue
			}
			if s.state == tcpListen {
				listen[s.lport] = true
				continue
			}
			seen[string(key)] = struct{}{}
			fresh = append(fresh, s)
		}
	}
	p.socks = seen
	if emit == nil {
		return nil
	}
	var pidOf map[uint64]uint32
	for _, s := range fresh {
		ty := event.TypeTCPConnect
		if listen[s.lport] {
			ty = event.TypeTCPAccept
		}
		e := event.Event{
			Time: now, Type: ty, Source: "poll", Family: s.family,
			SAddr: s.local, SPort: s.lport, DAddr: s.remote, DPort: s.rport,
		}
		if p.cfg.SocketPIDs && s.inode != 0 {
			if pidOf == nil {
				pidOf = p.socketOwners()
			}
			if pid, ok := pidOf[s.inode]; ok {
				e.PID = pid
				if info, ok := p.lookupProc(pid); ok {
					e.PPID, e.UID, e.Comm = info.ppid, info.uid, info.comm
				}
			}
		}
		emit(e)
	}
	return nil
}

func (p *Poller) lookupProc(pid uint32) (procInfo, bool) {
	for k, v := range p.procs {
		if k.pid == pid {
			return v, true
		}
	}
	return procInfo{}, false
}

// socketOwners maps socket inode to pid by reading every /proc/[pid]/fd.
func (p *Poller) socketOwners() map[uint64]uint32 {
	out := map[uint64]uint32{}
	entries, err := os.ReadDir(p.cfg.ProcRoot)
	if err != nil {
		return out
	}
	for _, de := range entries {
		pid64, err := strconv.ParseUint(de.Name(), 10, 32)
		if err != nil {
			continue
		}
		fdDir := filepath.Join(p.cfg.ProcRoot, de.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
				ino, err := strconv.ParseUint(target[8:len(target)-1], 10, 64)
				if err == nil {
					out[ino] = uint32(pid64)
				}
			}
		}
	}
	return out
}

// parseProcNetLine decodes one line such as
//
//	0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 12345 1 ...
func parseProcNetLine(line string, v6 bool) (sockInfo, bool) {
	fs := strings.Fields(line)
	if len(fs) < 10 {
		return sockInfo{}, false
	}
	local, lport, ok1 := parseAddr(fs[1], v6)
	remote, rport, ok2 := parseAddr(fs[2], v6)
	st, err := strconv.ParseUint(fs[3], 16, 8)
	if !ok1 || !ok2 || err != nil {
		return sockInfo{}, false
	}
	inode, _ := strconv.ParseUint(fs[9], 10, 64)
	fam := "inet"
	if v6 {
		fam = "inet6"
	}
	return sockInfo{local: local, remote: remote, lport: lport, rport: rport, family: fam, inode: inode, state: int(st)}, true
}

// parseAddr decodes "0100007F:1F90". IPv4 is one little-endian 32-bit word;
// IPv6 is four little-endian 32-bit words.
func parseAddr(s string, v6 bool) (string, uint16, bool) {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return "", 0, false
	}
	raw, err := hex.DecodeString(s[:i])
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.ParseUint(s[i+1:], 16, 16)
	if err != nil {
		return "", 0, false
	}
	if v6 {
		if len(raw) != 16 {
			return "", 0, false
		}
		ip := make(net.IP, 16)
		for w := 0; w < 4; w++ {
			ip[w*4+0] = raw[w*4+3]
			ip[w*4+1] = raw[w*4+2]
			ip[w*4+2] = raw[w*4+1]
			ip[w*4+3] = raw[w*4+0]
		}
		return ip.String(), uint16(port), true
	}
	if len(raw) != 4 {
		return "", 0, false
	}
	ip := net.IPv4(raw[3], raw[2], raw[1], raw[0])
	return ip.String(), uint16(port), true
}
