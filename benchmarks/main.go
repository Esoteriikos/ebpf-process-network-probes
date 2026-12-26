// Command benchmarks measures the eBPF probes against a /proc poller.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Esoteriikos/ebpf-process-network-probes/benchmarks/compare"
	"github.com/Esoteriikos/ebpf-process-network-probes/benchmarks/loadgen"
	"github.com/Esoteriikos/ebpf-process-network-probes/benchmarks/poller"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/cli"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/metrics"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/pipeline"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/probe"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/queue"
)

const usage = `usage: benchmarks <command> [flags]

commands:
  run      generate load at several rates against one source; write JSON
  soak     run one source for hours under changing load; fail on any problem
  demo     one rate against the probes; print a table and sample events
  poll     the baseline: scan /proc and /proc/net/tcp at an interval
  table    print a Markdown table from the JSON files of earlier runs
  loadgen  fork, connect and send UDP at set rates; print what was generated

Run "benchmarks <command> -h" for flags.
`

func main() {
	commands := map[string]func([]string) error{
		"run": cmdRun, "soak": cmdSoak, "demo": cmdDemo, "poll": cmdPoll, "loadgen": cmdLoadgen, "table": cmdTable,
	}
	if len(os.Args) < 2 || commands[os.Args[1]] == nil {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := commands[os.Args[1]](os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func cmdPoll(args []string) error {
	fs := flag.NewFlagSet("poll", flag.ExitOnError)
	var c cli.Common
	c.Register(fs)
	interval := fs.Duration("interval", 100*time.Millisecond, "scan interval")
	sockPIDs := fs.Bool("socket-pids", true, "resolve socket owners by scanning /proc/[pid]/fd when a new socket appears")
	procRoot := fs.String("proc", "/proc", "proc mount point")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pol, err := queue.ParsePolicy(c.Policy)
	if err != nil {
		return err
	}
	out, closeOut, err := c.Output()
	if err != nil {
		return err
	}
	defer closeOut()

	p := poller.New(poller.Config{Interval: *interval, ProcRoot: *procRoot, SocketPIDs: *sockPIDs})
	fmt.Fprintf(os.Stderr, "polling %s every %s, queue: %d (%s)\n", *procRoot, *interval, c.Queue, pol)
	reg := metrics.New()
	if err := cli.ServeMetrics(c.Metrics, reg); err != nil {
		return err
	}
	ctx, cancel := c.Context()
	defer cancel()
	st, err := pipeline.Run(ctx, p, pipeline.Config{QueueSize: c.Queue, Policy: pol, Out: out, Metrics: reg})
	if !c.Quiet {
		err = errors.Join(err, cli.PrintSummary(st, map[string]any{"scans": p.Scans(), "scan_time_s": p.ScanTime().Seconds(), "interval_ms": interval.Milliseconds()}))
	}
	return err
}

func cmdLoadgen(args []string) error {
	fs := flag.NewFlagSet("loadgen", flag.ExitOnError)
	var cfg loadgen.Config
	fs.Float64Var(&cfg.ExecRate, "exec-rate", 100, "execs per second (fork+exec+exit of pnp-child)")
	fs.Float64Var(&cfg.ConnectRate, "connect-rate", 100, "TCP connects per second to a local listener")
	fs.Float64Var(&cfg.UDPRate, "udp-rate", 100, "UDP datagrams per second to a local socket")
	fs.DurationVar(&cfg.Duration, "duration", 5*time.Second, "how long to generate")
	fs.IntVar(&cfg.Workers, "workers", 64, "concurrent operations")
	fs.StringVar(&cfg.ChildPath, "child", "", "binary to exec (default: a copy of /bin/true named pnp-child)")
	runID := fs.String("run-id", "", "set by run: identifies this process, and makes it wait for a line on stdin before starting")
	if err := fs.Parse(args); err != nil {
		return err
	}
	g, err := loadgen.New(cfg)
	if err != nil {
		return err
	}
	if err := loadgen.WriteJSON(os.Stdout, g.Ready()); err != nil {
		return err
	}
	if *runID != "" {
		if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
			return fmt.Errorf("waiting for start: %w", err)
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	res := g.Run(ctx)
	return loadgen.WriteJSON(os.Stdout, res)
}

type benchFlags struct {
	source                  string
	rates                   string
	classes                 string
	repeat                  int
	duration                time.Duration
	settle                  time.Duration
	queue                   int
	policy                  string
	ring                    string
	transport               string
	fixedRecords, fixedArgv bool
	hold, outputRate, name  string
	interval                time.Duration
	sockPIDs                bool
	out                     string
}

func addBench(fs *flag.FlagSet, b *benchFlags) {
	fs.StringVar(&b.source, "source", "ebpf", "ebpf or poll")
	fs.StringVar(&b.rates, "rates", "100,500,1000,2000", "comma list of per-class rates (operations per second)")
	fs.StringVar(&b.classes, "classes", "exec,connect,udp", "which load classes to generate")
	fs.IntVar(&b.repeat, "repeat", 1, "runs per rate")
	fs.DurationVar(&b.duration, "duration", 5*time.Second, "load duration per rate")
	fs.DurationVar(&b.settle, "settle", time.Second, "wait before and after load for late events")
	fs.IntVar(&b.queue, "queue", 65536, "user-space queue capacity")
	fs.StringVar(&b.policy, "policy", "shed-low", "queue policy")
	fs.StringVar(&b.ring, "ringbuf-bytes", "16MiB", "ring buffer size (ebpf)")
	fs.StringVar(&b.transport, "transport", "watermark", "watermark, split or single (ebpf)")
	fs.BoolVar(&b.fixedRecords, "fixed-records", false, "give every event the same record size (ebpf)")
	fs.StringVar(&b.hold, "hold", "", "fixed rates for some classes, such as exec=200,connect=200; the rest follow --rates")
	fs.StringVar(&b.outputRate, "output-rate", "", "write events to an output of this many bytes per second, such as 5MiB (empty: count only)")
	fs.StringVar(&b.name, "name", "", "label for this configuration in tables")
	fs.BoolVar(&b.fixedArgv, "fixed-argv", false, "never shorten argv (ebpf)")
	fs.DurationVar(&b.interval, "interval", 100*time.Millisecond, "scan interval (poll)")
	fs.BoolVar(&b.sockPIDs, "socket-pids", true, "resolve socket owners (poll)")
	fs.StringVar(&b.out, "out", "", "write the JSON report here (empty: stdout)")
}

func (b *benchFlags) config(samples bool, log io.Writer) (compare.Config, error) {
	pol, err := queue.ParsePolicy(b.policy)
	if err != nil {
		return compare.Config{}, err
	}
	var rates []float64
	for _, s := range strings.Split(b.rates, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		r, err := strconv.ParseFloat(s, 64)
		if err != nil || r <= 0 {
			return compare.Config{}, fmt.Errorf("bad rate %q", s)
		}
		rates = append(rates, r)
	}
	if len(rates) == 0 {
		return compare.Config{}, fmt.Errorf("no rates")
	}
	classes := map[string]bool{}
	for _, c := range strings.Split(b.classes, ",") {
		c = strings.TrimSpace(c)
		switch c {
		case "exec", "connect", "udp":
			classes[c] = true
		case "":
		default:
			return compare.Config{}, fmt.Errorf("unknown class %q", c)
		}
	}
	hold := map[string]float64{}
	for _, kv := range strings.FieldsFunc(b.hold, func(r rune) bool { return r == ',' }) {
		c, v, _ := strings.Cut(kv, "=")
		rate, err := strconv.ParseFloat(v, 64)
		if err != nil || rate < 0 || (c != "exec" && c != "connect" && c != "udp") {
			return compare.Config{}, fmt.Errorf("bad held rate %q", kv)
		}
		hold[c] = rate
	}
	var outputRate uint64
	if b.outputRate != "" {
		if outputRate, err = cli.ParseBytes(b.outputRate); err != nil {
			return compare.Config{}, err
		}
	}
	self, err := os.Executable()
	if err != nil {
		return compare.Config{}, err
	}
	cfg := compare.Config{
		SourceName: b.source, Rates: rates, Repeat: b.repeat, Classes: classes, Hold: hold, OutputBytesPerSec: int(outputRate), Name: b.name, Duration: b.duration,
		QueueSize: b.queue, Policy: pol, Self: self, Settle: b.settle, Samples: samples,
		Extra: map[string]any{}, Log: log,
	}
	switch b.source {
	case "ebpf":
		ringBytes, err := cli.ParseBytes(b.ring)
		if err != nil {
			return compare.Config{}, err
		}
		transport, err := probe.ParseTransport(b.transport)
		if err != nil {
			return compare.Config{}, err
		}
		cfg.Extra["ringbuf_bytes"] = ringBytes
		cfg.Extra["transport"] = b.transport
		cfg.Extra["fixed_records"] = b.fixedRecords
		cfg.Extra["fixed_argv"] = b.fixedArgv
		cfg.OpenSource = func() (pipeline.Source, func(), error) {
			t, err := probe.Open(probe.Options{RingBytes: uint32(ringBytes), Transport: transport, FixedRecords: b.fixedRecords, FixedArgv: b.fixedArgv})
			if err != nil {
				return nil, nil, err
			}
			if len(t.Attach.Failed) > 0 {
				fmt.Fprintln(os.Stderr, "attach:", t.Attach.Summary())
			}
			return pipeline.TracerSource{T: t}, func() { t.Close() }, nil
		}
	case "poll":
		cfg.Extra["interval_ms"] = b.interval.Milliseconds()
		cfg.Extra["socket_pids"] = b.sockPIDs
		cfg.OpenSource = func() (pipeline.Source, func(), error) {
			return poller.New(poller.Config{Interval: b.interval, SocketPIDs: b.sockPIDs}), func() {}, nil
		}
	default:
		return compare.Config{}, fmt.Errorf("source must be ebpf or poll")
	}
	return cfg, nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	var b benchFlags
	addBench(fs, &b)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := b.config(false, os.Stderr)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	rep, err := compare.Run(ctx, cfg)
	if err != nil {
		return err
	}
	return b.write(rep)
}

// write puts a report where --out says.
func (b *benchFlags) write(report any) error {
	w := io.Writer(os.Stdout)
	if b.out != "" {
		if err := os.MkdirAll(filepath.Dir(b.out), 0o755); err != nil {
			return err
		}
		f, err := os.Create(b.out)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
		fmt.Fprintln(os.Stderr, "wrote", b.out)
	}
	return compare.WriteReport(w, report)
}

func cmdSoak(args []string) error {
	fs := flag.NewFlagSet("soak", flag.ExitOnError)
	var b benchFlags
	addBench(fs, &b)
	// Quiet and flood in turn, with an output too slow for the flood, so the
	// queue fills and drains again and again.
	b.rates, b.hold, b.outputRate, b.duration = "1000,100000", "exec=100,connect=100", "5MiB", time.Minute
	total := fs.Duration("total", 10*time.Minute, "how long to run; --duration is the length of one round")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ringBytes, err := cli.ParseBytes(b.ring)
	if err != nil {
		return err
	}
	cfg, err := b.config(false, os.Stderr)
	if err != nil {
		return err
	}
	pipeline.LimitMemory(b.queue)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	rep, err := compare.RunSoak(ctx, cfg, *total, pipeline.MemoryBound(b.queue, uint32(ringBytes)))
	if err != nil {
		return err
	}
	if err := b.write(rep); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%.0f s, %d rounds, %d events read, peak memory %d MiB of %d MiB allowed\n",
		rep.DurationS, len(rep.Rounds), rep.Stats.Written+rep.Stats.QueueDropped, rep.PeakRSS>>20, rep.MemoryBound>>20)
	if len(rep.Problems) > 0 {
		return fmt.Errorf("%d problems:\n%s", len(rep.Problems), strings.Join(rep.Problems, "\n"))
	}
	return nil
}

func cmdDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	var b benchFlags
	addBench(fs, &b)
	b.rates = "200"
	b.duration = 5 * time.Second
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := b.config(true, nil)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	fmt.Printf("source=%s kernel=%s rates=%s per class for %s\n", b.source, compare.KernelRelease(), b.rates, b.duration)
	rep, err := compare.Run(ctx, cfg)
	if err != nil {
		return err
	}
	for _, row := range rep.Rows {
		fmt.Printf("\ngenerated: exec=%d connect=%d udp=%d in %.1fs\n", row.Generated.Exec, row.Generated.Connect, row.Generated.UDP, row.DurationS)
		fmt.Printf("%-12s %9s %9s %8s\n", "event", "expected", "captured", "ratio")
		for _, ty := range event.Types {
			n := ty.String()
			fmt.Printf("%-12s %9d %9d %8.3f\n", n, row.Expected[n], row.Captured[n], row.CaptureRatio[n])
		}
		fmt.Printf("read %d events (%d/s, all processes); kernel drops %d; queue drops %d; max queue depth %d; source cpu %.2fs\n",
			row.ReadTotal, int(row.ReadPerSec), row.KernelDrops, row.QueueDropped, row.QueueMaxDepth, row.CPUSeconds)
		if len(row.Samples) > 0 {
			fmt.Println("\none sample event per type:")
			keys := make([]string, 0, len(row.Samples))
			for k := range row.Samples {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				bs, _ := json.Marshal(row.Samples[k])
				fmt.Println(string(bs))
			}
		}
	}
	return nil
}

func cmdTable(paths []string) error {
	if len(paths) == 0 {
		return fmt.Errorf("usage: benchmarks table results/*.json")
	}
	var reps []compare.Report
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var rep compare.Report
		if err := json.Unmarshal(b, &rep); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		reps = append(reps, rep)
	}
	return compare.Table(os.Stdout, reps)
}
