# ebpf-process-network-probes

Linux eBPF probes that record process and network events, count every event they lose, and answer one question: how many events per second can be captured, with how few drops, compared with polling `/proc`?

## Quickstart

You need Linux 5.8 or later with BTF (`/sys/kernel/btf/vmlinux` exists), x86-64, root, Go 1.25, clang and the libbpf headers.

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

On exit, a summary on stderr gives the events read, written and dropped at each stage. Useful flags:

| Flag | Meaning |
|---|---|
| `--probes exec,tcp_connect` | attach only these probes |
| `--ringbuf-bytes 16MiB` | kernel ring buffer size, a power of two |
| `--queue 65536` | user-space queue capacity, in events |
| `--policy drop-oldest` | what a full queue drops: `drop-oldest` or `drop-newest` |
| `--metrics 127.0.0.1:9090` | serve Prometheus metrics at `/metrics` |
| `--out events.jsonl` | write events to a file, or `none` |

## Probes

| Event | Attach point | Fields beyond pid, ppid, uid, comm and time |
|---|---|---|
| `exec` | tracepoint `sched_process_exec` | argv, up to 256 bytes, marked when truncated |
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
| `pnp_events_read_total{type}` | events read from the ring buffer |
| `pnp_queue_dropped_total{policy}` | events dropped by the full queue |
| `pnp_events_written_total{type}` | events written out |
| `pnp_queue_depth`, `pnp_queue_capacity` | how full the queue is |
| `pnp_events_per_second` | read rate over the last second |

## Results

Measured on a GitHub-hosted Linux runner: Ubuntu 24.04, Intel Xeon 6975P-C, 4 CPUs, 16 GB, kernel 7.0.0-1018-aws, Go 1.25.3, commit `106b238`. Each number is the median of three 5-second runs. Raw data is in `results/`.

**Every event captured under mixed load.** The load starts processes that exit at once, opens TCP connections that close at once, and sends UDP datagrams. At 12,000 events per second the probes captured all of them, with about a tenth of one CPU in the reader. The `/proc` poller, scanning every 10 ms, caught 0.5% of those short-lived processes and used more than one CPU.

| Events generated per second | Source | exec | exit | fork | tcp_connect | tcp_accept | udp_send | Reader CPU |
|---|---|---|---|---|---|---|---|---|
| 600 | poller, 100 ms | 0.0% | 0.0% | not visible | 17.2% | 93.4% | not visible | 51.4% |
| 600 | poller, 10 ms | 1.4% | 1.4% | not visible | 20.2% | 89.4% | not visible | 121.2% |
| 600 | probes, 16 MiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 1.8% |
| 12,000 | poller, 100 ms | 0.4% | 0.4% | not visible | 35.3% | 58.3% | not visible | 67.1% |
| 12,000 | poller, 10 ms | 0.5% | 0.5% | not visible | 40.1% | 54.3% | not visible | 119.5% |
| 12,000 | probes, 16 MiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 10.3% |

**263,000 datagrams per second with no loss.** With the default 16 MiB ring buffer, UDP sends only:

| Datagrams sent per second | Ring buffer | Captured | Reader CPU |
|---|---|---|---|
| 20,000 | 16 MiB | 100.0% | 7.3% |
| 100,000 | 16 MiB | 100.0% | 23.9% |
| 263,100 | 16 MiB | 100.0% | 43.8% |

`make benchmark` reproduces every row. The full tables, the command for each row and the trade-offs are in [docs/writeup.md](docs/writeup.md), and the raw data is in [results/](results/).

## Design

**The hard problem is a burst.** The ring buffer has a fixed size. When user space falls behind, `bpf_ringbuf_reserve` fails and the event is gone. A larger buffer only moves that point.

- **Count losses where they happen.** A failed reserve increments a per-CPU counter for that event type. Gaps in a sequence number would show that something was lost, but not what.
- **Keep the ring buffer reader fast.** It only parses and queues. Writing happens on the other side of a bounded queue, so a slow disk fills the queue rather than the kernel buffer.
- **Make the queue policy a choice.** `drop-oldest` keeps the most recent activity. `drop-newest` keeps the start of a burst. Blocking the reader was rejected because it moves the loss into the kernel.
- **Use tracepoints where they exist.** The process tracepoints are more stable across kernels than function names. TCP connect, TCP accept and UDP send need kprobes.
- **One ring buffer for all types.** It keeps events in order.

## Compared with Tetragon and Falco

Both are complete security tools with rules, Kubernetes metadata and support for many kernels, and Tetragon can also stop a process from inside the kernel. This project is a small, readable tracer for six events that makes the loss at each stage and the drop policy visible and measurable.

## Tests

```sh
make test         # unit tests, any platform
make integration  # loads the probes into the running kernel, needs sudo
```

The integration tests check event fields against known processes and connections, overflow a one-page ring buffer to check the drop counters, and slow the writer to check both queue policies. CI runs them on Ubuntu 22.04 and 24.04.

## Resume names

Linux eBPF Trace Probe

## Licence

MIT, see [LICENSE](LICENSE). The eBPF programs are dual BSD/GPL, which the kernel requires for the helpers they call.
