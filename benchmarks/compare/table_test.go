package compare

import (
	"strings"
	"testing"
	"time"

	"github.com/Esoteriikos/ebpf-process-network-probes/benchmarks/loadgen"
)

func TestTableTakesMedianOfRepeats(t *testing.T) {
	row := func(exec float64, drops uint64) Row {
		return Row{Rate: 100, DurationS: 2, WindowS: 4, CPUSeconds: 1, KernelDrops: drops,
			Expected:     map[string]uint64{"exec": 200, "fork": 200},
			CaptureRatio: map[string]float64{"exec": exec},
			Generated:    loadgen.Result{ProcessEvents: 600, NetworkEvents: 200}}
	}
	rep := Report{Source: "poll", Extra: map[string]any{"interval_ms": 10.0},
		Rows: []Row{row(0.9, 7), row(0.1, 1), row(0.5, 3)}}
	var sb strings.Builder
	if err := Table(&sb, []Report{rep}); err != nil {
		t.Fatal(err)
	}
	want := "| poller, 10 ms | 100 | 400 | 50.0% | | 0.0% | | | | 3 | 0 | 25.0% |"
	if !strings.Contains(sb.String(), want) {
		t.Fatalf("got\n%s\nwant row\n%s", sb.String(), want)
	}
}

func TestPacedWriterKeepsItsSpeed(t *testing.T) {
	w := &pacedWriter{rate: 1 << 20}
	start := time.Now()
	for range 10 {
		if _, err := w.Write(make([]byte, 10<<10)); err != nil {
			t.Fatal(err)
		}
	}
	// 100 KiB at 1 MiB/s is just under 98 ms. A busy machine can be slower.
	if d := time.Since(start); d < 95*time.Millisecond {
		t.Fatalf("took %s", d)
	}
}
