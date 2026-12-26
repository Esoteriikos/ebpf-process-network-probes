// Package metrics exposes counters and gauges in the Prometheus text format.
// It is written by hand so the binary has no dependency beyond cilium/ebpf.
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
)

// Registry holds a fixed set of metrics and serves them over HTTP.
type Registry struct {
	mu       sync.Mutex
	counters map[string]*CounterVec
	gauges   map[string]*Gauge
}

// New makes an empty registry.
func New() *Registry {
	return &Registry{counters: map[string]*CounterVec{}, gauges: map[string]*Gauge{}}
}

// CounterVec is a monotonically increasing counter split by one label.
type CounterVec struct {
	name, help, label string
	mu                sync.Mutex
	vals              map[string]*atomic.Uint64
}

// NewCounterVec registers a counter with one label. A second registration of
// the same name returns the first.
func (r *Registry) NewCounterVec(name, help, label string) *CounterVec {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.counters[name]; ok {
		return c
	}
	c := &CounterVec{name: name, help: help, label: label, vals: map[string]*atomic.Uint64{}}
	r.counters[name] = c
	return c
}

// With returns the counter for one label value, creating it at zero.
func (c *CounterVec) With(value string) *atomic.Uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.vals[value]
	if !ok {
		v = &atomic.Uint64{}
		c.vals[value] = v
	}
	return v
}

// Set overwrites the counter for a label value. It exists for counters whose
// source of truth is a kernel map read on each scrape.
func (c *CounterVec) Set(value string, n uint64) { c.With(value).Store(n) }

// Gauge is a value that goes up and down.
type Gauge struct {
	name, help string
	bits       atomic.Uint64
}

// NewGauge registers a gauge.
func (r *Registry) NewGauge(name, help string) *Gauge {
	r.mu.Lock()
	defer r.mu.Unlock()
	if g, ok := r.gauges[name]; ok {
		return g
	}
	g := &Gauge{name: name, help: help}
	r.gauges[name] = g
	return g
}

// Set stores a float value.
func (g *Gauge) Set(v float64) { g.bits.Store(floatBits(v)) }

// Get reads the value.
func (g *Gauge) Get() float64 { return bitsFloat(g.bits.Load()) }

// Write renders every metric in the Prometheus text exposition format.
func (r *Registry) Write(w io.Writer) error {
	r.mu.Lock()
	names := make([]string, 0, len(r.counters)+len(r.gauges))
	for n := range r.counters {
		names = append(names, n)
	}
	for n := range r.gauges {
		names = append(names, n)
	}
	sort.Strings(names)
	counters, gauges := r.counters, r.gauges
	r.mu.Unlock()

	for _, n := range names {
		if c, ok := counters[n]; ok {
			if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", c.name, c.help, c.name); err != nil {
				return err
			}
			c.mu.Lock()
			labels := make([]string, 0, len(c.vals))
			for l := range c.vals {
				labels = append(labels, l)
			}
			sort.Strings(labels)
			for _, l := range labels {
				if _, err := fmt.Fprintf(w, "%s{%s=%q} %d\n", c.name, c.label, l, c.vals[l].Load()); err != nil {
					c.mu.Unlock()
					return err
				}
			}
			c.mu.Unlock()
			continue
		}
		g := gauges[n]
		if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", g.name, g.help, g.name, g.name, g.Get()); err != nil {
			return err
		}
	}
	return nil
}

// ServeHTTP serves the metrics page.
func (r *Registry) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_ = r.Write(w)
}
