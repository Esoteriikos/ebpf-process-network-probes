// Command probes traces process and network events with eBPF.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/cli"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/metrics"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/pipeline"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/probe"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/queue"
)

const usage = `usage: probes trace [flags]

Load the eBPF probes and write process and network events as JSON lines.
Needs root. Run "probes trace -h" for flags.
`

func main() {
	if len(os.Args) < 2 || os.Args[1] != "trace" {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := cmdTrace(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func cmdTrace(args []string) error {
	fs := flag.NewFlagSet("trace", flag.ExitOnError)
	var c cli.Common
	c.Register(fs)
	ring := fs.String("ringbuf-bytes", "16MiB", "kernel ring buffer size (power of two, multiple of page size; suffixes KiB, MiB)")
	transport := fs.String("transport", "watermark", "how event classes share the ring buffer: watermark, split or single")
	probes := fs.String("probes", "all", "comma list of probes: exec,exit,fork,tcp_connect,tcp_accept,udp_send")
	strict := fs.Bool("strict", false, "fail if any probe does not attach")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ringBytes, err := cli.ParseBytes(*ring)
	if err != nil {
		return err
	}
	tr, err := probe.ParseTransport(*transport)
	if err != nil {
		return err
	}
	names, err := probe.ParseNames(*probes)
	if err != nil {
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

	t, err := probe.Open(probe.Options{RingBytes: uint32(ringBytes), Transport: tr, Probes: names, Strict: *strict})
	if err != nil {
		return err
	}
	defer t.Close()
	// Handle signals before saying that the probes are attached: whoever waits
	// for that line may interrupt right after it.
	ctx, cancel := c.Context()
	defer cancel()
	fmt.Fprintf(os.Stderr, "attached: %s\nring buffer: %d bytes (%s), queue: %d (%s), memory bound: %d MiB\n", t.Attach.Summary(), t.RingBytes(), tr, c.Queue, pol, pipeline.MemoryBound(c.Queue, t.RingBytes())>>20)

	pipeline.LimitMemory(c.Queue)
	reg := metrics.New()
	if err := cli.ServeMetrics(c.Metrics, reg); err != nil {
		return err
	}
	st, err := pipeline.Run(ctx, pipeline.TracerSource{T: t}, pipeline.Config{QueueSize: c.Queue, Policy: pol, Out: out, Metrics: reg})
	if !c.Quiet {
		err = errors.Join(err, cli.PrintSummary(st, map[string]any{"attached": t.Attach.Attached, "ringbuf_bytes": t.RingBytes()}))
	}
	return err
}
