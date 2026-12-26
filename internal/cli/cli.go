// Package cli holds the flags and output handling shared by the commands.
package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/metrics"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/pipeline"
)

// Common are the flags every event source takes.
type Common struct {
	Out      string
	Metrics  string
	Queue    int
	Policy   string
	Duration time.Duration
	Quiet    bool
}

// Register adds the flags to fs.
func (c *Common) Register(fs *flag.FlagSet) {
	fs.StringVar(&c.Out, "out", "-", "JSONL output: a file path, - for stdout, or none")
	fs.StringVar(&c.Metrics, "metrics", "", "serve Prometheus metrics at this address, e.g. :9090 (empty disables)")
	fs.IntVar(&c.Queue, "queue", 65536, "user-space queue capacity in events")
	fs.StringVar(&c.Policy, "policy", "shed-low", "what a full queue drops: shed-low, drop-oldest or drop-newest")
	fs.DurationVar(&c.Duration, "duration", 0, "stop after this long (0 runs until interrupted)")
	fs.BoolVar(&c.Quiet, "quiet", false, "do not print the summary at the end")
}

// Output opens the event output. The writer is nil when events are discarded.
func (c *Common) Output() (io.Writer, func(), error) {
	switch c.Out {
	case "-":
		return os.Stdout, func() {}, nil
	case "", "none":
		return nil, func() {}, nil
	}
	f, err := os.Create(c.Out)
	if err != nil {
		return nil, nil, err
	}
	return f, func() { f.Close() }, nil
}

// Context ends on interrupt, SIGTERM or the duration flag. After that a second
// interrupt kills the process, in case the output is stuck.
func (c *Common) Context() (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	if c.Duration > 0 {
		ctx2, cancel := context.WithTimeout(ctx, c.Duration)
		return ctx2, func() { cancel(); stop() }
	}
	return ctx, stop
}

// ServeMetrics serves reg at addr/metrics. An empty addr does nothing.
func ServeMetrics(addr string, reg *metrics.Registry) error {
	if addr == "" {
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("metrics: %w", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", reg)
	go func() {
		if err := http.Serve(ln, mux); err != nil {
			fmt.Fprintln(os.Stderr, "metrics:", err)
		}
	}()
	return nil
}

// PrintSummary writes the run totals and extra as one JSON line on stderr.
func PrintSummary(st pipeline.Stats, extra map[string]any) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	for k, v := range extra {
		m[k] = v
	}
	b, err = json.Marshal(m)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "summary: %s\n", b)
	return nil
}

// ParseBytes accepts 4096, 64KiB, 16MiB.
func ParseBytes(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	mult := uint64(1)
	for _, suf := range []struct {
		s string
		m uint64
	}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}} {
		if strings.HasSuffix(s, suf.s) {
			s = strings.TrimSuffix(s, suf.s)
			mult = suf.m
			break
		}
	}
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("bad size %q", s)
	}
	return n * mult, nil
}
