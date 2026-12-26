package compare

import (
	"fmt"
	"io"
	"slices"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
)

// Table writes the reports as one Markdown table, a row per source and rate.
// Repeated runs of a rate are reduced to their median.
func Table(w io.Writer, reps []Report) error {
	cols := []event.Type{event.TypeExec, event.TypeExit, event.TypeFork, event.TypeTCPConnect, event.TypeTCPAccept, event.TypeUDPSend}
	fmt.Fprint(w, "| Source | Asked rate/s per class | Generated events/s |")
	for _, c := range cols {
		fmt.Fprintf(w, " %s |", c)
	}
	fmt.Fprint(w, " Kernel drops | Queue drops | Reader CPU |\n|---|---|---|")
	for range cols {
		fmt.Fprint(w, "---|")
	}
	fmt.Fprint(w, "---|---|---|\n")
	for _, rep := range reps {
		var rates []float64
		by := map[float64][]Row{}
		for _, r := range rep.Rows {
			if by[r.Rate] == nil {
				rates = append(rates, r.Rate)
			}
			by[r.Rate] = append(by[r.Rate], r)
		}
		slices.Sort(rates)
		for _, rate := range rates {
			rows := by[rate]
			med := func(f func(Row) float64) float64 {
				v := make([]float64, len(rows))
				for i, r := range rows {
					v[i] = f(r)
				}
				return median(v)
			}
			fmt.Fprintf(w, "| %s | %g | %.0f |", rep.Label(), rate, med(func(r Row) float64 {
				return float64(r.Generated.ProcessEvents+r.Generated.NetworkEvents) / r.DurationS
			}))
			for _, c := range cols {
				if rows[0].Expected[c.String()] == 0 {
					fmt.Fprint(w, " |") // this load does not generate it
					continue
				}
				fmt.Fprintf(w, " %.1f%% |", 100*med(func(r Row) float64 { return r.CaptureRatio[c.String()] }))
			}
			_, err := fmt.Fprintf(w, " %.0f | %.0f | %.1f%% |\n",
				med(func(r Row) float64 { return float64(r.KernelDrops) }),
				med(func(r Row) float64 { return float64(r.QueueDropped) }),
				100*med(func(r Row) float64 { return r.CPUSeconds / r.WindowS }))
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// Label names the source and the setting that matters most for it.
func (r Report) Label() string {
	if r.Name != "" {
		return r.Name
	}
	if ms, ok := r.Extra["interval_ms"]; ok {
		return fmt.Sprintf("poller, %v ms", ms)
	}
	if b, ok := r.Extra["ringbuf_bytes"].(float64); ok {
		return fmt.Sprintf("probes, %g KiB ring", b/1024)
	}
	return r.Source
}

func median(v []float64) float64 {
	slices.Sort(v)
	n := len(v)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return v[n/2]
	}
	return (v[n/2-1] + v[n/2]) / 2
}
