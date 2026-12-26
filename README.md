# ebpf-process-network-probes

Linux eBPF probes that record process and network events, keep the ones that matter most when a flood arrives, and answer one question: how many events per second can be captured, with how few drops, compared with polling `/proc`?

## Quickstart

You need Linux 5.10 or later with BTF (`/sys/kernel/btf/vmlinux` exists), x86-64, root, Go 1.25, clang and the libbpf headers.

```sh
sudo apt-get install -y clang llvm libbpf-dev make
make
sudo ./bin/probes trace --duration 10s
```

Each event is one JSON line on stdout:

```json
{"time":"2026-12-26T09:15:17.070371582Z","ts_ns":173040585320,"type":"tcp_connect","source":"ebpf","pid":3207,"ppid":3206,"uid":0,"comm":"probes.test","family":"inet","saddr":"127.0.0.1","sport":37218,"daddr":"127.0.0.1","dport":38811}
{"time":"2026-12-26T09:15:17.071202058Z","ts_ns":173041415796,"type":"exec","source":"ebpf","pid":3218,"ppid":3207,"uid":0,"comm":"sh","argv":["/bin/sh","-c","exit 3","trace-1798276517070738861"]}
{"time":"2026-12-26T09:15:17.071574421Z","ts_ns":173041788159,"type":"exit","source":"ebpf","pid":3218,"ppid":3207,"uid":0,"comm":"sh","exit_code":3}
```

On exit, a summary on stderr gives the events read, written and dropped at each stage, by type. Useful flags:

| Flag | Meaning |
|---|---|
| `--probes exec,tcp_connect` | attach only these probes |
| `--ringbuf-bytes 16MiB` | kernel ring buffer size, a power of two |
| `--transport watermark` | how event types share the ring buffer: `watermark`, `split` or `single` |
| `--queue 65536` | user-space queue capacity, in events |
| `--policy shed-low` | what a full queue drops: `shed-low`, `drop-oldest` or `drop-newest` |
| `--metrics 127.0.0.1:9090` | serve Prometheus metrics at `/metrics` |
| `--out events.jsonl` | write events to a file, or `none` |

## Probes

| Event | Attach point | Fields beyond pid, ppid, uid, comm and time |
|---|---|---|
| `exec` | tracepoint `sched_process_exec` | argv, up to 1024 bytes, marked when truncated |
| `exit` | tracepoint `sched_process_exit` | exit code, or the signal that killed the process |
| `fork` | BTF tracepoint `sched_process_fork` | none; threads are skipped |
| `tcp_connect` | kprobe `tcp_connect` | addresses and ports, IPv4 and IPv6 |
| `tcp_accept` | kretprobe `inet_csk_accept` | addresses and ports, IPv4 and IPv6 |
| `udp_send` | kprobe `udp_sendmsg` | addresses, ports and length, IPv4 |

If a probe cannot attach, the rest still run and the startup line names the one that failed. `--strict` makes that an error.

## Metrics

| Metric | Meaning |
|---|---|
| `pnp_kernel_submitted_total{type}` | events the probes put in the ring buffer |
| `pnp_kernel_dropped_total{type}` | events lost because the ring buffer was full |
| `pnp_kernel_shed_total{type}` | events refused to keep space for more valuable ones |
| `pnp_events_read_total{type}` | events read from the ring buffer |
| `pnp_queue_dropped_total{type}` | events dropped by the full queue |
| `pnp_events_written_total{type}` | events written out |
| `pnp_queue_depth`, `pnp_queue_capacity` | how full the queue is |
| `pnp_events_per_second` | read rate over the last second |

## Results

Measured on GitHub-hosted Linux runners: Ubuntu 24.04, 4 CPUs, 16 GB, kernel 7.0, Go 1.25.3. Each number in the first three tables is the median of three 5-second runs. Reader CPU is the time used by the user-space process.

**Exec and connect events survive a flood.** UDP datagrams flood a 64 KiB ring buffer and an output that accepts only 5 MiB per second, while 200 programs start and 200 connections open every second. With priorities, every one of those was kept on all three machines. "Before" is one plain ring buffer with fixed-size records and a queue that drops the oldest event. `make pressure`, commits `21c0699` and `2d4d09e`:

| CPU | Datagrams sent per second | exec kept, before | exec kept, with priorities | tcp_connect kept, before | tcp_connect kept, with priorities |
|---|---|---|---|---|---|
| Intel Xeon 6975P-C | 245,600 | 14.1% | 100.0% | 13.5% | 100.0% |
| Intel Xeon Platinum 8573C | 102,300 | 31.6% | 100.0% | 31.3% | 100.0% |
| AMD EPYC 9V74 | 64,000 | 51.0% | 100.0% | 50.5% | 100.0% |

**Every event captured under mixed load.** The load starts processes that exit at once, opens TCP connections that close at once, and sends UDP datagrams. At 12,000 events per second the probes captured all of them with 15.5% of one CPU in the reader. The `/proc` poller, scanning every 10 ms, caught 0.1% of those short-lived processes and used more than one CPU. `make benchmark` on an AMD EPYC 9V74, commit `e514ea3`:

| Events generated per second | Source | exec | exit | fork | tcp_connect | tcp_accept | udp_send | Reader CPU |
|---|---|---|---|---|---|---|---|---|
| 600 | poller, 100 ms | 0.0% | 0.0% | not visible | 9.8% | 96.0% | not visible | 76.4% |
| 600 | poller, 10 ms | 1.2% | 1.2% | not visible | 12.0% | 95.2% | not visible | 113.2% |
| 600 | probes, 16 MiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 2.1% |
| 12,000 | poller, 100 ms | 0.1% | 0.1% | not visible | 16.0% | 72.9% | not visible | 95.3% |
| 12,000 | poller, 10 ms | 0.1% | 0.1% | not visible | 17.3% | 71.9% | not visible | 106.5% |
| 12,000 | probes, 16 MiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 15.5% |

**263,100 datagrams per second with no loss.** UDP sends only, as fast as each machine could send them, with the default 16 MiB ring buffer. Commit `106b238` is the first version, before priorities. `make benchmark`:

| CPU | Datagrams sent per second | Captured | Reader CPU | Commit |
|---|---|---|---|---|
| Intel Xeon 6975P-C | 263,100 | 100.0% | 43.8% | `106b238` |
| AMD EPYC 9V74 | 74,100 | 100.0% | 48.5% | `e514ea3` |
| AMD EPYC 7763 | 42,700 | 100.0% | 51.1% | `2d4d09e` |

**Steady over time.** In a soak of 5.5 hours that alternates between quiet and flood every minute, 979,220,736 events were read, all 1,920,077 execs and 1,920,056 connects were captured, and memory peaked at 83 MiB of the 192 MiB it may use. `make soak SOAK=5h30m` on an Intel Xeon Platinum 8573C, commit `036eb3f`.

The full tables, the command for each and the design choices are in [docs/writeup.md](docs/writeup.md). The raw data is in [results/](results/), and [docs/runbook.md](docs/runbook.md) lists every measurement command.

## Design

**The hard problem is a burst.** The ring buffer in the kernel and the queue in user space both have a fixed size. When either is full, an event is lost. A larger buffer only moves that point, so the design decides which event goes.

- **Rank the events.** Exec and TCP connect say the most. Exit and accept come next. Fork and UDP send give way first.
- **Keep space for the best ones.** Low-value events are refused once the ring buffer is half full, and mid-value events at three quarters.
- **Shorten before losing.** A long command line takes up to 1024 bytes when there is room, and 128 when the buffer is filling up.
- **Shed from the queue by rank.** A full queue drops the oldest event of the lowest rank it holds, and keeps the rest in order.
- **Count every loss where it happens, by type.** The totals add up from the kernel to the output.
- **Bound the memory.** It follows from the queue length and the ring buffer size, is printed at startup, and is 192 MiB with the defaults.

Rejected: blocking the reader, which moves the loss into the kernel, and detecting loss from sequence gaps, which cannot say what was lost. One ring buffer per rank is available as `--transport split`. Sharing one keeps events in order and lets any type use idle space.

## Compared with Tetragon and Falco

Both are complete security tools with rules, Kubernetes metadata and support for many kernels, and Tetragon can also stop a process from inside the kernel. This project is a small, readable tracer for six events that makes the loss at each stage and the drop policy visible and measurable.

## Tests

```sh
make test         # unit tests, any platform
make integration  # loads the probes into the running kernel, needs sudo
```

The integration tests check event fields against known processes and connections, flood the ring buffer and the queue to check what survives, and stop, kill and block the tracer to check that nothing goes missing without being counted. CI runs them on kernels 5.10, 5.15, 6.1, 6.6, 6.8, 6.12, 6.18, 7.0 and 7.3. `make kernel-test KERNEL=6.1` runs them on another kernel in a virtual machine.

## Resume names

Linux eBPF Trace Probe

## Licence

MIT, see [LICENSE](LICENSE). The eBPF programs are dual BSD/GPL, which the kernel requires for the helpers they call.
