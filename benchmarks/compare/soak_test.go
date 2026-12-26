package compare

import (
	"strings"
	"testing"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/pipeline"
)

func TestSoakCheck(t *testing.T) {
	good := func() Soak {
		return Soak{
			Rounds: []Round{{}}, PeakRSS: 10, MemoryBound: 20,
			Stats: pipeline.Stats{
				Read: map[string]uint64{"exec": 5, "udp_send": 9}, KernelSubmit: map[string]uint64{"exec": 5, "udp_send": 9},
				KernelDropped: map[string]uint64{"udp_send": 3}, KernelShed: map[string]uint64{}, QueueLost: map[string]uint64{"udp_send": 4},
				Written: 10, QueueDropped: 4,
			},
		}
	}
	for want, change := range map[string]func(*Soak){
		"":                  func(*Soak) {},
		"no round":          func(s *Soak) { s.Rounds = nil },
		"were read":         func(s *Soak) { s.Stats.KernelSubmit["udp_send"]++ },
		"written and":       func(s *Soak) { s.Stats.Written-- },
		"exec: 1 events":    func(s *Soak) { s.Stats.KernelShed["exec"]++ },
		"exec: 2 events":    func(s *Soak) { s.Stats.QueueLost["exec"] += 2 },
		"over the bound of": func(s *Soak) { s.PeakRSS = 21 },
	} {
		s := good()
		change(&s)
		s.check()
		if want == "" && len(s.Problems) > 0 || want != "" && (len(s.Problems) != 1 || !strings.Contains(s.Problems[0], want)) {
			t.Errorf("%q: got %q", want, s.Problems)
		}
	}
}
