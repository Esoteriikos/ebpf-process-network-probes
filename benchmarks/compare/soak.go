package compare

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/pipeline"
)

// highValue are the types that must never be lost.
var highValue = []event.Type{event.TypeExec, event.TypeTCPConnect}

// Round is one stretch of load during a soak.
type Round struct {
	AtS       float64           `json:"at_s"` // when it ended, since the start
	UDPRate   float64           `json:"udp_rate"`
	Generated map[string]uint64 `json:"generated"`
	Captured  map[string]uint64 `json:"captured"`
	RSS       uint64            `json:"rss_bytes"`
	Heap      uint64            `json:"heap_bytes"`
}

// Soak is the result of one long run of a single source.
type Soak struct {
	Date        string             `json:"date"`
	Kernel      string             `json:"kernel"`
	GoVersion   string             `json:"go_version"`
	NumCPU      int                `json:"num_cpu"`
	HeldRates   map[string]float64 `json:"held_rates"`
	UDPRates    []float64          `json:"udp_rates"`
	RoundS      float64            `json:"round_s"`
	OutputRate  int                `json:"output_bytes_per_s"`
	Extra       map[string]any     `json:"extra,omitempty"`
	DurationS   float64            `json:"duration_s"`
	Generated   map[string]uint64  `json:"generated"`
	Captured    map[string]uint64  `json:"captured"`
	Stats       pipeline.Stats     `json:"stats"`
	PeakRSS     uint64             `json:"peak_rss_bytes"`
	MemoryBound uint64             `json:"memory_bound_bytes"`
	CPUSeconds  float64            `json:"source_cpu_s"`
	Problems    []string           `json:"problems"`
	Rounds      []Round            `json:"rounds"`
}

// RunSoak keeps one source open for total and runs the load generator in
// rounds of cfg.Duration, cycling through cfg.Rates. It ends early, without an
// error, when ctx ends. Anything that went wrong is listed in Problems.
func RunSoak(ctx context.Context, cfg Config, total time.Duration, memoryBound uint64) (Soak, error) {
	s := Soak{
		Date: time.Now().UTC().Format(time.RFC3339), Kernel: KernelRelease(), GoVersion: runtime.Version(), NumCPU: runtime.NumCPU(),
		HeldRates: cfg.Hold, UDPRates: cfg.Rates, RoundS: cfg.Duration.Seconds(), OutputRate: cfg.OutputBytesPerSec,
		Extra: cfg.Extra, MemoryBound: memoryBound, Problems: []string{},
		Generated: map[string]uint64{}, Captured: map[string]uint64{},
	}
	src, closeSrc, err := cfg.OpenSource()
	if err != nil {
		return s, err
	}
	defer closeSrc()

	var out io.Writer
	if cfg.OutputBytesPerSec > 0 {
		out = &pacedWriter{rate: cfg.OutputBytesPerSec}
	}
	var current atomic.Pointer[counters]
	current.Store(newCounters())
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var runErr error
	done := make(chan struct{})
	start, cpu0 := time.Now(), CPUTime()
	go func() {
		defer close(done)
		s.Stats, runErr = pipeline.Run(runCtx, src, pipeline.Config{
			QueueSize: cfg.QueueSize, Policy: cfg.Policy, Out: out,
			Observe: func(e event.Event) { current.Load().observe(e, false) },
		})
	}()

	for i := 0; time.Since(start)+cfg.Duration <= total; i++ {
		rate := cfg.Rates[i%len(cfg.Rates)]
		cnt := newCounters()
		current.Store(cnt)
		gen, err := runLoadgen(ctx, cfg, rate, cnt)
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			cancel()
			<-done
			return s, errors.Join(err, runErr)
		}
		want := expected(gen)
		got := cnt.waitFor(want, 20*time.Second)
		r := Round{AtS: time.Since(start).Seconds(), UDPRate: rate, Generated: map[string]uint64{}, Captured: map[string]uint64{}}
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		r.Heap = m.HeapAlloc
		r.RSS, s.PeakRSS = memoryUse()
		for _, ty := range event.Types {
			n := ty.String()
			r.Generated[n], r.Captured[n] = want[ty], got[ty]
			s.Generated[n] += want[ty]
			s.Captured[n] += got[ty]
		}
		for _, ty := range highValue {
			if got[ty] != want[ty] {
				s.Problems = append(s.Problems, fmt.Sprintf("round %d: captured %d of %d %s events", i, got[ty], want[ty], ty))
			}
		}
		s.Rounds = append(s.Rounds, r)
		if cfg.Log != nil {
			fmt.Fprintf(cfg.Log, "%s udp=%g/s exec=%d/%d connect=%d/%d udp_send=%d/%d rss=%dMiB heap=%dMiB problems=%d\n",
				time.Since(start).Round(time.Second), rate, got[event.TypeExec], want[event.TypeExec], got[event.TypeTCPConnect], want[event.TypeTCPConnect],
				got[event.TypeUDPSend], want[event.TypeUDPSend], r.RSS>>20, r.Heap>>20, len(s.Problems))
		}
	}
	cancel()
	<-done
	s.DurationS, s.CPUSeconds = time.Since(start).Seconds(), (CPUTime() - cpu0).Seconds()
	_, s.PeakRSS = memoryUse()
	if runErr != nil {
		s.Problems = append(s.Problems, runErr.Error())
	}
	s.check()
	return s, nil
}

// check adds what the totals show to Problems.
func (s *Soak) check() {
	bad := func(format string, args ...any) { s.Problems = append(s.Problems, fmt.Sprintf(format, args...)) }
	if len(s.Rounds) == 0 {
		bad("no round finished")
	}
	var read uint64
	for _, ty := range event.Types {
		n := ty.String()
		read += s.Stats.Read[n]
		if s.Stats.Read[n] != s.Stats.KernelSubmit[n] {
			bad("%s: the kernel sent %d events and %d were read", n, s.Stats.KernelSubmit[n], s.Stats.Read[n])
		}
	}
	if read != s.Stats.Written+s.Stats.QueueDropped {
		bad("%d events read, but %d written and %d dropped", read, s.Stats.Written, s.Stats.QueueDropped)
	}
	for _, ty := range highValue {
		n := ty.String()
		if lost := s.Stats.KernelDropped[n] + s.Stats.KernelShed[n] + s.Stats.QueueLost[n]; lost > 0 {
			bad("%s: %d events lost", n, lost)
		}
	}
	if s.MemoryBound > 0 && s.PeakRSS > s.MemoryBound {
		bad("peak memory %d is over the bound of %d", s.PeakRSS, s.MemoryBound)
	}
}

var vmLine = regexp.MustCompile(`(?m)^Vm(RSS|HWM):\s+(\d+) kB$`)

// memoryUse returns resident memory now and at its peak, or zeros where /proc
// does not exist.
func memoryUse() (now, peak uint64) {
	b, _ := os.ReadFile("/proc/self/status")
	for _, m := range vmLine.FindAllSubmatch(b, -1) {
		kb, _ := strconv.ParseUint(string(m[2]), 10, 64)
		if string(m[1]) == "RSS" {
			now = kb << 10
		} else {
			peak = kb << 10
		}
	}
	return now, peak
}
