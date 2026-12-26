# Plan: ebpf-process-network-probes

From the roadmap in `Github_Updates/github-roadmap.md`. Standards in `Github_Updates/projects/STANDARDS.md`.

### `ebpf-process-network-probes` (backlog)

**Question:** how many process and network events per second can be captured, with how few drops, compared with polling `/proc` and `/proc/net/tcp` at a fixed interval?

**One sentence:** Go and C eBPF probes for process execution, exit and fork and for TCP connect, TCP accept and UDP send, moved to user space through a bounded ring buffer with counted drops and a configurable back-pressure policy, measured against a `/proc` poller on the same load.

**Resume names:** Linux eBPF Trace Probe, Windows Sensor Lab

**Parts:** C probe sources under `bpf/`, Go loader and event pipeline using `cilium/ebpf` (CO-RE where the kernel allows), a bounded user-space queue, JSONL writer, Prometheus metrics, a load generator, a `/proc` poller that emits the same event schema, container build and test scripts, GitHub Actions job on a Linux runner.

**Baseline:** a user-space poller in Go that scans `/proc/[pid]/stat` and `/proc/net/tcp` every N milliseconds and reports process starts, exits and new TCP connections by diffing two scans. This is what a monitoring agent without kernel hooks does, and what `ps` and `netstat` in a loop do. It misses anything that starts and ends between two scans, and its cost grows with the number of processes and sockets rather than with the event rate.

**Hard problem:** bounded ring buffers and back-pressure under event bursts without losing the events that matter to a security reader. The kernel-side ring buffer has a fixed size. When user space falls behind, `bpf_ringbuf_reserve` fails and the event is gone before anyone sees it. The user-space queue between the ring buffer reader and the writer is also bounded. The choices are what to count, where to drop, and which events to protect: an `execve` of a new binary is worth more than the hundredth `udp_sendmsg` from the same socket. Level 1 counts every drop at both stages and makes the user-space policy configurable (drop oldest versus drop newest). Level 3 adds per-class reservations and a policy that sheds low-value classes first.

| Level | Features |
|---|---|
| 1 Works | Process probes (`sched_process_exec`, `sched_process_exit`, `sched_process_fork`) and network probes (`tcp_connect`, `inet_csk_accept`, `udp_sendmsg`) load and emit events; ring buffer transport with kernel drop counter and bounded user-space queue with drop-oldest or drop-newest; JSONL output; Prometheus metrics; load generator; `/proc` poller with the same schema; unit and container integration tests; CI on a Linux runner; `make` then one command to trace |
| 2 Measured | Events per second and drop rate for probes and poller across load rates, raw numbers in `results/`, README table; where eBPF loses: setup, kernel compatibility, root |
| 3 Hard part | Per-class ring buffer reservations or several ring buffers with priorities, class-aware shedding (exec and connect kept, fork and UDP shed first), argv truncation policy, tests showing each choice lowers the loss of high-value events under the same burst; a Windows ETW probe behind the same schema only if time allows |
| 4 Proven | Soak under hours of load, memory bound proven, behaviour when user space stops reading, kernel version matrix, write-up |

- **Done when (level 1):** `make` builds and `sudo ./bin/probes trace` writes events; a load generator run with known counts is captured exactly at a modest rate; metrics expose captures and drops; the poller emits the same schema; unit tests and kernel integration tests pass in CI.
- **Done when (level 2):** a results table with probe and poller events per second and drop rate at several load rates, hardware and kernel version stated, the command to reproduce, and a paragraph on where eBPF loses.
- **Needs:** a Linux kernel 5.8 or later with BTF, x86-64, root. The code targets a standard Linux host.

## Tetragon and Falco

Tetragon (Cilium) and Falco (Sysdig, CNCF) are the two eBPF security tools people actually run. Tetragon loads kernel-side tracing policies, filters in the kernel and can kill a process before a syscall returns; it is built for Kubernetes and ships its own event pipeline. Falco turns a syscall stream into alerts through a rules engine, with a modern eBPF probe replacing the old kernel module, and reports its own drop counters when the consumer falls behind. Both are products with a rules language, enforcement and a Kubernetes story. This project is not a product. It takes one slice of what they do, process and network events through a ring buffer, and measures it: how many events per second a probe set captures on a given kernel, how many are dropped at each stage under bursts, and how that compares with polling. The drop policy is the object of study, not a tunable left at a default. Nothing here enforces, matches rules or talks to Kubernetes.

## Status

**Level 2 of 4, 2026-12-26.**

- **Level 1, done.** Probes, ring buffer, bounded queue, metrics, load generator, poller and tests. CI loads the probes into kernels 6.8 and 7.0. The pipeline tests also passed on a 5.15 kernel in a container on the development machine.
- **Level 2, done.** Probes against the poller at four mixed rates, and a UDP flood that finds the drop point. Measured on a GitHub-hosted runner, which is a shared virtual machine. Repeating it on dedicated hardware would make the CPU figures firmer.
- **Next, level 3.** Protect `exec` and `tcp_connect` when a flood of low-value events fills the ring buffer.

## Decisions

- **2026-12-25, tracepoints for process events, kprobes for network events.** `sched_process_exec`, `sched_process_exit` and `sched_process_fork` are stable tracepoints; argv comes from the process memory and the parent from the task struct. There are no stable tracepoints for TCP connect and accept, so those are kprobes on `tcp_connect` and `inet_csk_accept` (kretprobe for the accepted socket) and `udp_sendmsg`. Kprobes depend on kernel symbols and may fail on some kernels; the loader reports which probes attached and continues with the rest.
- **2026-12-25, one ring buffer at level 1.** A single `BPF_MAP_TYPE_RINGBUF` with one kernel drop counter per event class. Several ring buffers with priorities is the level 3 design, kept out of level 1 so the baseline is the plain thing people build first.
- **2026-12-25, drops are counted in kernel.** When `bpf_ringbuf_reserve` returns NULL the probe increments a per-CPU counter keyed by event class in an array map. User space reads it each metrics scrape. This is the number the whole project is about, so it is not estimated from sequence gaps.
- **2026-12-26, the poller is a benchmark, not a mode.** It lives under `benchmarks/` with the load generator. The `probes` command only traces.
- **2026-12-26, the eBPF object is built, not committed.** `make generate` compiles it, so the source and the object cannot drift apart. The cost is that a build needs clang.
- **2026-12-26, a small hand-written kernel header instead of a generated `vmlinux.h`.** It lists only the fields the probes read. CO-RE finds the real offsets at load time from the running kernel's BTF.
- **2026-12-26, fork uses the BTF tracepoint.** The plain tracepoint only carries thread ids, so a new thread looks like a new process. The BTF version passes both task structs, and threads are skipped before any ring buffer space is used.
- **2026-12-26, shutdown only calls `Flush` on the ring buffer reader.** Setting a deadline waits for the lock a blocked read holds, which hung an idle run on interrupt. A test covers it.
- **2026-12-26, the benchmark finds the load generator by its argv.** Kernel pids differ from `getpid()` inside a pid namespace, so the pid is taken from the generator's own exec event, and load starts only after that.
- **2026-12-26, the poller reads the newest processes first.** The first version read oldest first and captured no execs at all, because short-lived processes had gone before their turn. Known sockets are no longer parsed again on each scan. A weak baseline would have flattered the probes.
