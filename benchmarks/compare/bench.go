// Package compare runs the load generator against a source (the eBPF probes or
// the /proc poller) at several rates and records how many of the generated
// events were captured and how many were dropped at each stage.
package compare

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Esoteriikos/ebpf-process-network-probes/benchmarks/loadgen"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/pipeline"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/queue"
)

// Config is one benchmark run over several rates.
type Config struct {
	SourceName string // "ebpf" or "poll"
	// OpenSource builds the source for one rate. Called once per rate so
	// state (ring buffer, poller maps) starts clean.
	OpenSource func() (pipeline.Source, func(), error)
	Rates      []float64
	Repeat     int             // runs per rate, at least one
	Classes    map[string]bool // exec, connect, udp
	// Hold fixes the rate of some classes while the others follow Rates.
	Hold map[string]float64
	// OutputBytesPerSec makes the pipeline write its JSON to an output of
	// this speed. Zero counts events without writing them.
	OutputBytesPerSec int
	// Name labels the report in tables.
	Name      string
	Duration  time.Duration
	QueueSize int
	Policy    queue.Policy
	// Self is the path of this binary, run as "loadgen" in a subprocess so
	// its CPU time is not counted against the source.
	Self string
	// Settle is how long to wait after the generator exits before stopping
	// the source, so late events (poller scans, exits) are counted.
	Settle time.Duration
	// Samples keeps the first captured event of each type for display.
	Samples bool
	// Extra is copied into every row (ring buffer size, poll interval).
	Extra map[string]any
	// Log receives progress lines. Nil silences.
	Log io.Writer
}

// Row is the result for one rate.
type Row struct {
	Source        string                 `json:"source"`
	Rate          float64                `json:"rate_per_class"`
	DurationS     float64                `json:"duration_s"`
	Generated     loadgen.Result         `json:"generated"`
	Expected      map[string]uint64      `json:"expected"`
	Captured      map[string]uint64      `json:"captured"`
	CaptureRatio  map[string]float64     `json:"capture_ratio"`
	ReadTotal     uint64                 `json:"read_total"`
	ReadPerSec    float64                `json:"read_per_s"`
	KernelDropped map[string]uint64      `json:"kernel_dropped"`
	KernelDrops   uint64                 `json:"kernel_dropped_total"`
	QueueDropped  uint64                 `json:"queue_dropped"`
	QueueLost     map[string]uint64      `json:"queue_dropped_by_type"`
	KernelShed    map[string]uint64      `json:"kernel_shed"`
	QueueMaxDepth int                    `json:"queue_max_depth"`
	CPUSeconds    float64                `json:"source_cpu_s"`
	WindowS       float64                `json:"window_s"` // time the source ran, load plus settling
	Extra         map[string]any         `json:"extra,omitempty"`
	Samples       map[string]event.Event `json:"samples,omitempty"`
}

// Report is the file written to results/.
type Report struct {
	Name       string             `json:"name,omitempty"`
	Date       string             `json:"date"`
	Kernel     string             `json:"kernel"`
	GoVersion  string             `json:"go_version"`
	NumCPU     int                `json:"num_cpu"`
	Source     string             `json:"source"`
	Policy     string             `json:"queue_policy"`
	QueueSize  int                `json:"queue_size"`
	Classes    []string           `json:"classes"`
	Hold       map[string]float64 `json:"held_rates,omitempty"`
	OutputRate int                `json:"output_bytes_per_s,omitempty"`
	Extra      map[string]any     `json:"extra,omitempty"`
	Rows       []Row              `json:"rows"`
}

// Run executes every rate and returns the report.
func Run(ctx context.Context, cfg Config) (Report, error) {
	if cfg.Settle <= 0 {
		cfg.Settle = time.Second
	}
	rep := Report{
		Date: time.Now().UTC().Format(time.RFC3339), Kernel: KernelRelease(),
		GoVersion: runtime.Version(), NumCPU: runtime.NumCPU(), Source: cfg.SourceName,
		Policy: cfg.Policy.String(), QueueSize: cfg.QueueSize, Extra: cfg.Extra,
		Name: cfg.Name, Hold: cfg.Hold, OutputRate: cfg.OutputBytesPerSec,
	}
	for _, c := range []string{"exec", "connect", "udp"} {
		if cfg.Classes[c] {
			rep.Classes = append(rep.Classes, c)
		}
	}
	for i := range len(cfg.Rates) * max(cfg.Repeat, 1) {
		// Cycle through the rates so drift hits all of them alike.
		rate := cfg.Rates[i%len(cfg.Rates)]
		row, err := runOne(ctx, cfg, rate)
		if err != nil {
			return rep, fmt.Errorf("rate %g: %w", rate, err)
		}
		rep.Rows = append(rep.Rows, row)
		if cfg.Log != nil {
			fmt.Fprintf(cfg.Log, "%s rate=%g read=%d/s captured exec=%.3f connect=%.3f udp=%.3f kernel_drops=%d queue_drops=%d cpu=%.2fs\n",
				cfg.SourceName, rate, int(row.ReadPerSec), row.CaptureRatio["exec"], row.CaptureRatio["tcp_connect"], row.CaptureRatio["udp_send"], row.KernelDrops, row.QueueDropped, row.CPUSeconds)
		}
	}
	return rep, nil
}

type counters struct {
	mu       sync.Mutex
	ready    loadgen.Ready
	have     bool
	runID    string
	parent   uint32 // generator pid as the source reports it
	captured map[event.Type]uint64
	samples  map[string]event.Event
}

func newCounters() *counters {
	return &counters{runID: fmt.Sprintf("run-%d-%d", os.Getpid(), time.Now().UnixNano()), captured: map[event.Type]uint64{}, samples: map[string]event.Event{}}
}

// waitFor returns the counts once the high-value ones have reached want, or
// when limit has passed. Late events are normal: the queue may still be full.
func (c *counters) waitFor(want map[event.Type]uint64, limit time.Duration) map[event.Type]uint64 {
	for deadline := time.Now().Add(limit); ; time.Sleep(50 * time.Millisecond) {
		c.mu.Lock()
		all := true
		for _, ty := range highValue {
			all = all && c.captured[ty] >= want[ty]
		}
		got := maps.Clone(c.captured)
		c.mu.Unlock()
		if all || time.Now().After(deadline) {
			return got
		}
	}
}

// start arms the counters. It waits until the source has reported the
// generator's own exec, so no generated event can arrive unmatched. A poller
// can miss that exec; then pid, the parent's view, is used.
func (c *counters) start(r loadgen.Ready, pid uint32) {
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		c.mu.Lock()
		found := c.parent != 0
		c.mu.Unlock()
		if found {
			break
		}
	}
	// Let the events of the generator's warm-up exec pass uncounted.
	time.Sleep(200 * time.Millisecond)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.parent == 0 {
		c.parent = pid
	}
	c.ready, c.have = r, true
}

func (c *counters) observe(e event.Event, keepSamples bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Kernel pids differ from getpid() inside a pid namespace, so take the
	// generator's pid from its own exec event, found by run id.
	if c.parent == 0 && e.Type == event.TypeExec && slices.Contains(e.Argv, c.runID) {
		c.parent = e.PID
		return
	}
	if !c.have || c.parent == 0 {
		return
	}
	match := false
	switch e.Type {
	case event.TypeExec, event.TypeExit:
		match = e.PPID == c.parent && e.Comm == c.ready.ChildComm
	case event.TypeFork:
		match = e.PPID == c.parent
	case event.TypeTCPConnect:
		match = int(e.DPort) == c.ready.TCPPort
	case event.TypeTCPAccept:
		match = int(e.SPort) == c.ready.TCPPort
	case event.TypeUDPSend:
		match = int(e.DPort) == c.ready.UDPPort
	}
	if !match {
		return
	}
	c.captured[e.Type]++
	if keepSamples {
		if _, ok := c.samples[e.Type.String()]; !ok {
			c.samples[e.Type.String()] = e
		}
	}
}

func runOne(ctx context.Context, cfg Config, rate float64) (Row, error) {
	src, closeSrc, err := cfg.OpenSource()
	if err != nil {
		return Row{}, err
	}
	defer closeSrc()

	cnt := newCounters()
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var stats pipeline.Stats
	var runErr error
	done := make(chan struct{})
	var out io.Writer
	if cfg.OutputBytesPerSec > 0 {
		out = &pacedWriter{rate: cfg.OutputBytesPerSec}
	}
	cpu0 := CPUTime()
	go func() {
		defer close(done)
		stats, runErr = pipeline.Run(runCtx, src, pipeline.Config{
			QueueSize: cfg.QueueSize, Policy: cfg.Policy, Out: out,
			Observe: func(e event.Event) { cnt.observe(e, cfg.Samples) },
		})
	}()

	// Let the source settle (the poller needs its first scan) before load.
	time.Sleep(cfg.Settle)

	gen, err := runLoadgen(ctx, cfg, rate, cnt)
	if err != nil {
		cancel()
		<-done
		return Row{}, err
	}

	time.Sleep(cfg.Settle)
	cancel()
	<-done
	cpu := CPUTime() - cpu0
	if runErr != nil {
		return Row{}, runErr
	}

	row := Row{
		Source: cfg.SourceName, Rate: rate, DurationS: gen.DurationS, Generated: gen,
		Expected: map[string]uint64{}, Captured: map[string]uint64{}, CaptureRatio: map[string]float64{},
		KernelDropped: stats.KernelDropped, KernelShed: stats.KernelShed, QueueLost: stats.QueueLost, KernelDrops: stats.Kernel.TotalLost(),
		QueueDropped: stats.QueueDropped, QueueMaxDepth: stats.QueueMaxDepth,
		CPUSeconds: cpu.Seconds(), WindowS: stats.Duration.Seconds(), Extra: cfg.Extra,
	}
	expected := expected(gen)
	cnt.mu.Lock()
	for _, ty := range event.Types {
		row.Expected[ty.String()] = expected[ty]
		row.Captured[ty.String()] = cnt.captured[ty]
		if expected[ty] > 0 {
			row.CaptureRatio[ty.String()] = float64(cnt.captured[ty]) / float64(expected[ty])
		}
	}
	if cfg.Samples {
		row.Samples = cnt.samples
	}
	cnt.mu.Unlock()
	for _, n := range stats.Read {
		row.ReadTotal += n
	}
	if stats.Duration > 0 {
		row.ReadPerSec = float64(row.ReadTotal) / stats.Duration.Seconds()
	}
	return row, nil
}

// expected is how many events of each type a run of the generator causes.
func expected(gen loadgen.Result) map[event.Type]uint64 {
	return map[event.Type]uint64{
		event.TypeExec: gen.Exec, event.TypeExit: gen.Exec, event.TypeFork: gen.Exec,
		event.TypeTCPConnect: gen.Connect, event.TypeTCPAccept: gen.Connect,
		event.TypeUDPSend: gen.UDP,
	}
}

// runLoadgen runs "<self> loadgen ..." and parses its ready line and result.
func runLoadgen(ctx context.Context, cfg Config, rate float64, cnt *counters) (loadgen.Result, error) {
	zero := func(c string) string {
		if held, ok := cfg.Hold[c]; ok {
			return strconv.FormatFloat(held, 'f', -1, 64)
		}
		if cfg.Classes[c] {
			return strconv.FormatFloat(rate, 'f', -1, 64)
		}
		return "0"
	}
	cmd := exec.CommandContext(ctx, cfg.Self, "loadgen",
		"--exec-rate", zero("exec"), "--connect-rate", zero("connect"), "--udp-rate", zero("udp"),
		"--duration", cfg.Duration.String(), "--run-id", cnt.runID)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return loadgen.Result{}, err
	}
	start, err := cmd.StdinPipe()
	if err != nil {
		return loadgen.Result{}, err
	}
	if err := cmd.Start(); err != nil {
		return loadgen.Result{}, fmt.Errorf("start loadgen: %w", err)
	}
	defer cmd.Wait() // reaps the child on early return; a second Wait is harmless
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 1<<16), 1<<20)
	var ready loadgen.Ready
	if !sc.Scan() || json.Unmarshal(sc.Bytes(), &ready) != nil || !ready.Ready {
		_ = cmd.Process.Kill()
		return loadgen.Result{}, fmt.Errorf("loadgen did not report ready")
	}
	cnt.start(ready, uint32(cmd.Process.Pid))
	if _, err := io.WriteString(start, "go\n"); err != nil {
		_ = cmd.Process.Kill()
		return loadgen.Result{}, fmt.Errorf("start load: %w", err)
	}
	var res loadgen.Result
	if !sc.Scan() {
		return res, fmt.Errorf("loadgen printed no result")
	}
	if err := json.Unmarshal(sc.Bytes(), &res); err != nil {
		return res, fmt.Errorf("loadgen result: %w", err)
	}
	return res, nil
}

// pacedWriter accepts data at a fixed speed and discards it, like a slow disk
// or a slow log collector.
type pacedWriter struct {
	rate int
	free time.Time // when the device has finished what it was given
}

func (w *pacedWriter) Write(p []byte) (int, error) {
	now := time.Now()
	if w.free.Before(now) {
		w.free = now
	}
	w.free = w.free.Add(time.Duration(len(p)) * time.Second / time.Duration(w.rate))
	time.Sleep(time.Until(w.free))
	return len(p), nil
}

// WriteReport writes the report as indented JSON.
func WriteReport(w io.Writer, rep any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}
