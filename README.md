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

Measured on a GitHub-hosted Linux runner: Ubuntu 24.04, Intel Xeon 6975P-C, 4 CPUs, 16 GB, kernel 7.0.0-1018-aws, Go 1.25.3, commit `106b238`. Each number is the median of three 5-second runs. Events are parsed, queued and counted but not written to disk. Raw data is in `results/`.

**Mixed load.** Processes that start and exit at once, TCP connections that close at once, and UDP datagrams to local sockets. Percentages are the share of generated events captured. The probes dropped nothing here.

| Events generated per second | Source | exec | exit | fork | tcp_connect | tcp_accept | udp_send | Reader CPU |
|---|---|---|---|---|---|---|---|---|
| 600 | poller, 100 ms | 0.0% | 0.0% | not visible | 17.2% | 93.4% | not visible | 51.4% |
| 600 | poller, 10 ms | 1.4% | 1.4% | not visible | 20.2% | 89.4% | not visible | 121.2% |
| 600 | probes, 64 KiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 1.8% |
| 600 | probes, 16 MiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 1.8% |
| 3,000 | poller, 100 ms | 0.3% | 0.3% | not visible | 21.2% | 87.4% | not visible | 54.7% |
| 3,000 | poller, 10 ms | 0.8% | 0.8% | not visible | 22.2% | 88.5% | not visible | 118.7% |
| 3,000 | probes, 64 KiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 4.1% |
| 3,000 | probes, 16 MiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 4.1% |
| 6,000 | poller, 100 ms | 0.3% | 0.3% | not visible | 23.5% | 82.6% | not visible | 54.7% |
| 6,000 | poller, 10 ms | 0.6% | 0.6% | not visible | 25.1% | 79.5% | not visible | 122.8% |
| 6,000 | probes, 64 KiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 7.1% |
| 6,000 | probes, 16 MiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 7.2% |
| 12,000 | poller, 100 ms | 0.4% | 0.4% | not visible | 35.3% | 58.3% | not visible | 67.1% |
| 12,000 | poller, 10 ms | 0.5% | 0.5% | not visible | 40.1% | 54.3% | not visible | 119.5% |
| 12,000 | probes, 64 KiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 10.5% |
| 12,000 | probes, 16 MiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 10.3% |

**UDP only, to find where the probes start losing events.**

| Datagrams sent per second | Ring buffer | Captured | Dropped in the kernel, per run | Reader CPU |
|---|---|---|---|---|
| 20,000 | 64 KiB | 100.0% | 0 | 7.3% |
| 20,000 | 16 MiB | 100.0% | 0 | 7.3% |
| 100,000 | 64 KiB | 100.0% | 0 | 24.0% |
| 100,000 | 16 MiB | 100.0% | 0 | 23.9% |
| 268,300 | 64 KiB | 91.7% | 112,713 | 42.3% |
| 263,100 | 16 MiB | 100.0% | 0 | 43.8% |

What the numbers say:

- **Short-lived activity is where polling fails.** The poller saw almost none of the processes. A process that outlives the scan interval would be seen.
- **The poller sees many closed connections** because the kernel keeps them listed for up to a minute after they close. It reports them late and usually without a pid.
- **Scanning more often did not fix it.** At 10 ms the poller used more than one CPU and still missed almost every process.
- **Ring buffer size decides the drop point.** The 64 KiB buffer lost events at the highest rate. The 16 MiB buffer lost none at the highest rate this load generator reached.

Where eBPF loses:

- It needs root, a kernel with BTF, and clang to build. The poller is plain Go and runs unprivileged for most fields.
- Kernel support has to be checked version by version. `/proc` has kept its format for decades.
- Reader CPU leaves out the time the probes spend inside the kernel, which is charged to the traced processes. The real cost is higher than the table shows.

To reproduce all rows, run `make benchmark`. The command for each source:

```sh
R="sudo ./bin/benchmarks run --rates 100,500,1000,2000 --repeat 3 --duration 5s"
$R --source poll --interval 100ms --out results/poller-100ms.json
$R --source poll --interval 10ms --out results/poller-010ms.json
$R --source ebpf --ringbuf-bytes 64KiB --out results/probes-64KiB.json
$R --source ebpf --ringbuf-bytes 16MiB --out results/probes-16MiB.json

F="sudo ./bin/benchmarks run --source ebpf --classes udp --rates 20000,100000,400000 --repeat 3 --duration 5s"
$F --ringbuf-bytes 64KiB --out results/udp-probes-64KiB.json
$F --ringbuf-bytes 16MiB --out results/udp-probes-16MiB.json

./bin/benchmarks table results/*.json
```

## Design

**The hard problem is a burst.** The ring buffer has a fixed size. When user space falls behind, `bpf_ringbuf_reserve` fails and the event is gone. A larger buffer only moves that point.

- **Count losses where they happen.** A failed reserve increments a per-CPU counter for that event type. Gaps in a sequence number would show that something was lost, but not what.
- **Keep the ring buffer reader fast.** It only parses and queues. Writing happens on the other side of a bounded queue, so a slow disk fills the queue rather than the kernel buffer.
- **Make the queue policy a choice.** `drop-oldest` keeps the most recent activity. `drop-newest` keeps the start of a burst. Blocking the reader was rejected because it moves the loss into the kernel.
- **Use tracepoints where they exist.** The process tracepoints are more stable across kernels than function names. TCP connect, TCP accept and UDP send need kprobes.
- **One ring buffer for all types.** It keeps events in order. The cost is that a flood of UDP sends can push out an `exec`.

## Compared with Tetragon and Falco

Both are complete security tools with rules, Kubernetes metadata and support for many kernels, and Tetragon can also stop a process from inside the kernel. This project does none of that. It covers six events, and makes the loss at each stage and the drop policy visible and measurable.

## Tests

```sh
make test         # unit tests, any platform
make integration  # loads the probes into the running kernel, needs sudo
```

The integration tests check event fields against known processes and connections, overflow a one-page ring buffer to check the drop counters, and slow the writer to check both queue policies. CI runs them on Ubuntu 22.04 and 24.04.

## Limits

- x86-64 only, because the kprobes read arguments from registers.
- Kprobes depend on kernel function names, which can change between versions.
- UDP covers IPv4. IPv6 datagrams go through `udpv6_sendmsg`, which has no probe.
- `tcp_connect` records attempts, including ones that fail.
- The probes only observe. A process with root can detach them.
- Pids are those of the initial pid namespace, so they differ from what a container sees.
- An exit is reported when the main thread exits, which can be before its other threads finish.

## Resume names

Linux eBPF Trace Probe
