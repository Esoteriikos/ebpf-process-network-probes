// Package loadgen produces process and network events at set rates so the
// probes and the poller can be tested and measured against known counts.
//
// Each exec operation runs a copy of /bin/true named pnp-child, which gives
// one fork, one exec and one exit with comm "pnp-child". Each connect
// operation dials a TCP listener the generator owns and closes, which gives
// one tcp_connect to the listener port and one tcp_accept from it. Each UDP
// operation sends one datagram to a UDP socket the generator owns.
package loadgen

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// ChildComm is the comm of every exec'd child.
const ChildComm = "pnp-child"

// Config sets the rates. A rate of zero disables that class.
type Config struct {
	ExecRate    float64
	ConnectRate float64
	UDPRate     float64
	Duration    time.Duration
	// Workers bounds how many operations run at once. Default 64.
	Workers int
	// ChildPath is the binary to exec. Empty picks /bin/true copied to a
	// temp file named pnp-child.
	ChildPath string
}

// Ready is printed first when the generator runs as a subprocess, so the
// parent knows which ports and pid to look for.
type Ready struct {
	Ready     bool   `json:"ready"`
	PID       int    `json:"pid"`
	TCPPort   int    `json:"tcp_port"`
	UDPPort   int    `json:"udp_port"`
	ChildComm string `json:"child_comm"`
}

// Result is what was actually generated.
type Result struct {
	Ready
	Exec          uint64  `json:"exec"`
	ExecFailed    uint64  `json:"exec_failed"`
	Connect       uint64  `json:"connect"`
	ConnectFailed uint64  `json:"connect_failed"`
	UDP           uint64  `json:"udp"`
	UDPFailed     uint64  `json:"udp_failed"`
	DurationS     float64 `json:"duration_s"`
	ExecPerSec    float64 `json:"exec_per_s"`
	ConnectPerSec float64 `json:"connect_per_s"`
	UDPPerSec     float64 `json:"udp_per_s"`
	WantExecRate  float64 `json:"want_exec_rate"`
	WantConnRate  float64 `json:"want_connect_rate"`
	WantUDPRate   float64 `json:"want_udp_rate"`
	ProcessEvents uint64  `json:"expected_process_events"`
	NetworkEvents uint64  `json:"expected_network_events"`
}

// Generator owns the listeners.
type Generator struct {
	cfg   Config
	tcpLn net.Listener
	udpPC net.PacketConn
	child string
	tmp   string
}

// New prepares the listeners and the child binary.
func New(cfg Config) (*Generator, error) {
	if cfg.Workers <= 0 {
		cfg.Workers = 64
	}
	g := &Generator{cfg: cfg}
	var err error
	if cfg.ConnectRate > 0 {
		g.tcpLn, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("tcp listen: %w", err)
		}
	}
	if cfg.UDPRate > 0 {
		g.udpPC, err = net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			g.Close()
			return nil, fmt.Errorf("udp listen: %w", err)
		}
	}
	if cfg.ExecRate > 0 {
		g.child = cfg.ChildPath
		if g.child == "" {
			g.child, g.tmp, err = prepareChild()
			if err != nil {
				g.Close()
				return nil, err
			}
		}
		// The first exec in a Go process also forks once to check that the
		// kernel supports pidfds. Do it now, so the load is one fork per exec.
		if err := exec.Command(g.child).Run(); err != nil {
			g.Close()
			return nil, fmt.Errorf("run child: %w", err)
		}
	}
	return g, nil
}

// prepareChild copies /bin/true to a temp directory under the name pnp-child.
func prepareChild() (path, tmp string, err error) {
	var src string
	for _, c := range []string{"/bin/true", "/usr/bin/true"} {
		if _, err := os.Stat(c); err == nil {
			src = c
			break
		}
	}
	if src == "" {
		return "", "", fmt.Errorf("no /bin/true to use as exec child; pass --child")
	}
	tmp, err = os.MkdirTemp("", "pnp-loadgen-")
	if err != nil {
		return "", "", err
	}
	path = filepath.Join(tmp, ChildComm)
	in, err := os.Open(src)
	if err != nil {
		return "", "", err
	}
	defer in.Close()
	out, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return "", "", err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return "", "", err
	}
	return path, tmp, out.Close()
}

// Ready describes the listeners.
func (g *Generator) Ready() Ready {
	r := Ready{Ready: true, PID: os.Getpid(), ChildComm: ChildComm}
	if g.tcpLn != nil {
		r.TCPPort = g.tcpLn.Addr().(*net.TCPAddr).Port
	}
	if g.udpPC != nil {
		r.UDPPort = g.udpPC.LocalAddr().(*net.UDPAddr).Port
	}
	return r
}

// Close releases listeners and the temp child.
func (g *Generator) Close() {
	if g.tcpLn != nil {
		g.tcpLn.Close()
	}
	if g.udpPC != nil {
		g.udpPC.Close()
	}
	if g.tmp != "" {
		os.RemoveAll(g.tmp)
	}
}

// Run generates load for cfg.Duration or until ctx ends.
func (g *Generator) Run(ctx context.Context) Result {
	res := Result{Ready: g.Ready(), WantExecRate: g.cfg.ExecRate, WantConnRate: g.cfg.ConnectRate, WantUDPRate: g.cfg.UDPRate}
	ctx, cancel := context.WithTimeout(ctx, g.cfg.Duration)
	defer cancel()

	// Servers.
	var serverWG sync.WaitGroup
	if g.tcpLn != nil {
		serverWG.Add(1)
		go func() {
			defer serverWG.Done()
			for {
				c, err := g.tcpLn.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}
	if g.udpPC != nil {
		serverWG.Add(1)
		go func() {
			defer serverWG.Done()
			buf := make([]byte, 64)
			for {
				if _, _, err := g.udpPC.ReadFrom(buf); err != nil {
					return
				}
			}
		}()
	}

	var udpConn *net.UDPConn
	if g.udpPC != nil {
		c, err := net.DialUDP("udp", nil, g.udpPC.LocalAddr().(*net.UDPAddr))
		if err == nil {
			udpConn = c
			defer c.Close()
		}
	}

	var execN, execF, connN, connF, udpN, udpF atomic.Uint64
	work := make(chan func(), g.cfg.Workers)
	var workers sync.WaitGroup
	for i := 0; i < g.cfg.Workers; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for f := range work {
				f()
			}
		}()
	}

	tcpAddr := ""
	if g.tcpLn != nil {
		tcpAddr = g.tcpLn.Addr().String()
	}
	ops := []struct {
		rate float64
		do   func()
	}{
		{g.cfg.ExecRate, func() {
			if err := exec.Command(g.child).Run(); err != nil {
				execF.Add(1)
			} else {
				execN.Add(1)
			}
		}},
		{g.cfg.ConnectRate, func() {
			c, err := net.DialTimeout("tcp", tcpAddr, 2*time.Second)
			if err != nil {
				connF.Add(1)
				return
			}
			c.Close()
			connN.Add(1)
		}},
		{g.cfg.UDPRate, func() {
			if udpConn == nil {
				udpF.Add(1)
				return
			}
			if _, err := udpConn.Write([]byte("pnp")); err != nil {
				udpF.Add(1)
			} else {
				udpN.Add(1)
			}
		}},
	}

	start := time.Now()
	var pacers sync.WaitGroup
	for _, op := range ops {
		if op.rate <= 0 {
			continue
		}
		pacers.Add(1)
		go func(rate float64, do func()) {
			defer pacers.Done()
			pace(ctx, start, rate, func() {
				select {
				case work <- do:
				case <-ctx.Done():
				}
			})
		}(op.rate, op.do)
	}
	pacers.Wait()
	close(work)
	workers.Wait()
	elapsed := time.Since(start)

	g.Close()
	serverWG.Wait()

	res.Exec, res.ExecFailed = execN.Load(), execF.Load()
	res.Connect, res.ConnectFailed = connN.Load(), connF.Load()
	res.UDP, res.UDPFailed = udpN.Load(), udpF.Load()
	res.DurationS = elapsed.Seconds()
	if res.DurationS > 0 {
		res.ExecPerSec = float64(res.Exec) / res.DurationS
		res.ConnectPerSec = float64(res.Connect) / res.DurationS
		res.UDPPerSec = float64(res.UDP) / res.DurationS
	}
	res.ProcessEvents = 3 * res.Exec
	res.NetworkEvents = 2*res.Connect + res.UDP
	return res
}

// pace calls fire at the given rate until ctx ends. When fire falls behind
// (the workers are saturated) it catches up in a burst rather than
// stretching the run, so the requested count is honoured when possible.
func pace(ctx context.Context, start time.Time, rate float64, fire func()) {
	interval := time.Duration(float64(time.Second) / rate)
	for i := 0; ; i++ {
		target := start.Add(time.Duration(i) * interval)
		d := time.Until(target)
		if d > 0 {
			t := time.NewTimer(d)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		} else if ctx.Err() != nil {
			return
		}
		fire()
	}
}

// WriteJSON writes v as one JSON line.
func WriteJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}
