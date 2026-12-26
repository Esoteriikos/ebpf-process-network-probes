# Write-up

## The question

How many process and network events per second can be captured, with how few drops, compared with polling `/proc` and `/proc/net/tcp` at a fixed interval?

And when something must be lost, can it be the events that matter least?

## The design

An event passes through two places with fixed space, the ring buffer in the kernel and the queue in user space:

```
probe -> ring buffer -> reader -> queue -> writer -> output
```

It can be lost at either. The kernel loses events when the reader falls behind, and the queue loses them when the output is slow. Neither can be allowed to grow, so the design is about what to drop, and about counting it.

**Classes.** Each event type has a class.

| Class | Types | Reason |
|---|---|---|
| high | `exec`, `tcp_connect` | which program ran, and where it connected |
| mid | `exit`, `tcp_accept` | complete the picture |
| low | `fork`, `udp_send` | a fork is mostly implied by the exec that follows, and one datagram says little |

**Ring buffer: watermarks.** All types share one ring buffer. Low-value events are refused once it is half full, and mid-value events once it is three quarters full. The last quarter is for exec and connect only.

**Record size.** Only exec carries arguments, so every other record takes 96 bytes. The first version used 352 for all.

**Arguments.** An exec gets up to 1024 bytes of argv while the ring buffer is under half full, and 128 after that. The end of a long command line is worth less than knowing the program ran. A cut argv is always marked.

**Queue: shed-low.** A full queue drops the oldest event of the lowest class it holds. The rest still come out in order of arrival.

**Counting.** A failed reserve increments a per-CPU counter for that type, and so does a refusal at a watermark. The queue counts by type as well. Every event sent by the kernel is read, and every event read is either written or counted as dropped. The soak test checks both sums.

**Memory.** The queue holds a fixed number of events, and an event has a largest possible size, so memory has an upper limit:

```
queue length x 1536 bytes + 2 x ring buffer size + 64 MiB
```

That is 192 MiB with the defaults. It is printed at startup. The largest possible queued event measures 1272 bytes. To keep that true, argv waits in the queue as one block and is split only when written, because hundreds of short arguments take far more space as a list. The ring buffer counts twice because the reader maps its pages twice.

**When something stops.**

| What happens | Result |
|---|---|
| The process stops reading | The ring buffer fills to its watermarks. Later exec and connect events still fit, and all other losses are counted. |
| The output blocks | The queue fills and sheds low-value events. An interrupt still ends the run: it waits five seconds for progress, then exits with an error. |
| The output fails, for example a full disk | The run ends with that error. |
| The process is killed | The kernel detaches and unloads the probes. |

## What was rejected

- **A ring buffer for each class.** It works as well as watermarks at keeping high-value events, and is available as `--transport split`. But space reserved for one class sits idle while another overflows, and events from different buffers arrive out of order.
- **Gaps in sequence numbers to detect loss.** They show that something was lost, but not what.
- **Blocking the reader when the queue is full.** It only moves the loss into the kernel.
- **`drop-oldest` and `drop-newest` as the default queue policy.** Both lose high-value events in proportion to the flood. They remain as options.
- **Dropping argv entirely under pressure.** 128 bytes is enough for the program and its first arguments, and costs little.
- **A generated `vmlinux.h`.** It is several megabytes. A short header with only the fields the probes read does the same, since CO-RE finds the real offsets when the program loads.
- **The plain fork tracepoint.** It reports new threads as if they were processes. The BTF version passes both task structures, so threads are skipped before any space is used.

## Results

Measured on GitHub-hosted Linux runners: Ubuntu 24.04, 4 CPUs, 16 GB, kernel 7.0, Go 1.25.3. GitHub hands out different CPUs, so each table names its own. Each number is the median of three 5-second runs. The JSON files, with commit and run for each, are in [`results/`](../results/README.md), and [runbook.md](runbook.md) has the commands.

### Against polling, mixed load

`make benchmark` on an AMD EPYC 9V74, commit `e514ea3`. Processes that start and exit at once, TCP connections that close at once, and UDP datagrams to local sockets. Percentages are the share of generated events captured. Events are parsed, queued and counted, but not written to disk.

| Events generated per second | Source | exec | exit | fork | tcp_connect | tcp_accept | udp_send | Reader CPU |
|---|---|---|---|---|---|---|---|---|
| 600 | poller, 100 ms | 0.0% | 0.0% | not visible | 9.8% | 96.0% | not visible | 76.4% |
| 600 | poller, 10 ms | 1.2% | 1.2% | not visible | 12.0% | 95.2% | not visible | 113.2% |
| 600 | probes, 64 KiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 2.1% |
| 600 | probes, 16 MiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 2.1% |
| 3,000 | poller, 100 ms | 0.3% | 0.3% | not visible | 11.0% | 94.4% | not visible | 83.9% |
| 3,000 | poller, 10 ms | 0.5% | 0.5% | not visible | 13.0% | 94.2% | not visible | 112.1% |
| 3,000 | probes, 64 KiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 5.3% |
| 3,000 | probes, 16 MiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 5.3% |
| 6,000 | poller, 100 ms | 0.3% | 0.3% | not visible | 11.6% | 87.1% | not visible | 96.6% |
| 6,000 | poller, 10 ms | 0.3% | 0.3% | not visible | 13.0% | 87.0% | not visible | 108.4% |
| 6,000 | probes, 64 KiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 9.3% |
| 6,000 | probes, 16 MiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 9.3% |
| 12,000 | poller, 100 ms | 0.1% | 0.1% | not visible | 16.0% | 72.9% | not visible | 95.3% |
| 12,000 | poller, 10 ms | 0.1% | 0.1% | not visible | 17.3% | 71.9% | not visible | 106.5% |
| 12,000 | probes, 64 KiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 15.5% |
| 12,000 | probes, 16 MiB ring | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 15.5% |

- **Short-lived activity is where polling fails.** The poller saw almost none of the processes. This load is its worst case: each process lives for about a millisecond. A process that outlives the scan interval is seen.
- **The poller sees many closed connections**, because the kernel keeps them listed for up to a minute after they close. It reports them late and without a pid.
- **Scanning more often did not fix it.** At 10 ms the poller used more than one CPU and still missed almost every process.
- **The other two machines agree:** 100% for the probes at every rate, and at most 1.4% of processes for the poller.

### UDP flood

`make benchmark`, UDP sends only, with a reader that keeps up. The rates asked for are 20,000, 100,000 and 400,000 per second. The table shows what the load generator reached.

| CPU | Datagrams sent per second | Ring buffer | Captured | Lost in the kernel, per run | Reader CPU | Commit |
|---|---|---|---|---|---|---|
| Intel Xeon 6975P-C | 20,000 | 64 KiB | 100.0% | 0 | 7.3% | `106b238` |
| Intel Xeon 6975P-C | 20,000 | 16 MiB | 100.0% | 0 | 7.3% | `106b238` |
| Intel Xeon 6975P-C | 100,000 | 64 KiB | 100.0% | 0 | 24.0% | `106b238` |
| Intel Xeon 6975P-C | 100,000 | 16 MiB | 100.0% | 0 | 23.9% | `106b238` |
| Intel Xeon 6975P-C | 268,300 | 64 KiB | 91.7% | 112,713 | 42.3% | `106b238` |
| Intel Xeon 6975P-C | 263,100 | 16 MiB | 100.0% | 0 | 43.8% | `106b238` |
| AMD EPYC 9V74 | 20,000 | 64 KiB | 100.0% | 0 | 18.9% | `e514ea3` |
| AMD EPYC 9V74 | 20,000 | 16 MiB | 100.0% | 0 | 19.0% | `e514ea3` |
| AMD EPYC 9V74 | 74,300 | 64 KiB | 98.7% | 4,790 | 47.9% | `e514ea3` |
| AMD EPYC 9V74 | 75,200 | 16 MiB | 100.0% | 0 | 47.9% | `e514ea3` |
| AMD EPYC 9V74 | 75,300 | 64 KiB | 98.7% | 4,748 | 47.6% | `e514ea3` |
| AMD EPYC 9V74 | 74,100 | 16 MiB | 100.0% | 0 | 48.5% | `e514ea3` |
| AMD EPYC 7763 | 20,000 | 64 KiB | 100.0% | 0 | 31.0% | `2d4d09e` |
| AMD EPYC 7763 | 20,000 | 16 MiB | 100.0% | 0 | 31.2% | `2d4d09e` |
| AMD EPYC 7763 | 42,400 | 64 KiB | 99.9% | 116 | 51.0% | `2d4d09e` |
| AMD EPYC 7763 | 42,500 | 16 MiB | 100.0% | 0 | 51.0% | `2d4d09e` |
| AMD EPYC 7763 | 42,300 | 64 KiB | 100.0% | 37 | 51.0% | `2d4d09e` |
| AMD EPYC 7763 | 42,700 | 16 MiB | 100.0% | 0 | 51.1% | `2d4d09e` |

With the 16 MiB buffer nothing was lost at any rate the generator reached, so the limit of the probes was not found. The 64 KiB buffer lost some at the top rates. The rows at `106b238` used the older 352-byte records, so the loss there should not be compared with the others.

### What each priority choice saves

`make pressure` on an Intel Xeon 6975P-C, commit `21c0699`. A flood of about 244,000 datagrams per second into a 64 KiB ring buffer, an output that accepts 5 MiB per second, and 200 execs and 200 connects per second that should survive. Each run has 1,000 of each. Every row changes one thing.

| Configuration | exec kept | tcp_connect kept | exec and connect lost in the ring buffer | and in the queue | udp_send kept | udp_send lost in the ring buffer |
|---|---|---|---|---|---|---|
| 1. one ring, fixed records, drop-oldest | 14.1% | 13.5% | 15 | 1,705 | 13.6% | 28,038 |
| 2. and compact records | 13.6% | 12.6% | 2 | 1,731 | 13.5% | 2,296 |
| 3. and watermarks | 13.4% | 13.8% | 0 | 1,727 | 13.5% | 15,114 |
| 4. and shed-low queue | 100.0% | 100.0% | 0 | 0 | 13.1% | 16,958 |
| 5. as 4, with a ring per class | 100.0% | 100.0% | 0 | 0 | 13.2% | 26,684 |
| 6. as 4, without watermarks | 100.0% | 99.9% | 1 | 0 | 13.2% | 2,050 |

- **Under a slow output, the queue policy decides.** Without it, about 86% of exec and connect events were lost, whatever the ring buffer did.
- **The ring buffer choices matter at the other stage.** Smaller records cut its losses of exec and connect from 12 to 35 per run to 2 to 3, and watermarks cut them to 0. Row 6 shows the same from the other side: without watermarks a few are still lost.
- **The price is more lost UDP events.** The watermarks refuse them while there is still space. In this load they would have been dropped by the queue anyway.
- **A ring buffer per class did as well** for exec and connect, and lost more UDP events in the kernel than watermarks did.

The same comparison between row 1, "before", and row 4 on three machines:

| CPU | Datagrams sent per second | exec kept, before | exec kept, with priorities | tcp_connect kept, before | tcp_connect kept, with priorities |
|---|---|---|---|---|---|
| Intel Xeon 6975P-C | 245,600 | 14.1% | 100.0% | 13.5% | 100.0% |
| Intel Xeon Platinum 8573C | 102,300 | 31.6% | 100.0% | 31.3% | 100.0% |
| AMD EPYC 9V74 | 64,000 | 51.0% | 100.0% | 50.5% | 100.0% |

The slower the flood a machine can produce, the more survives without priorities. With them nothing is lost on any.

### The ring buffer alone

From the integration tests, which let nobody read a 64 KiB ring buffer. Same result on every kernel in the matrix.

| Test | Without the choice | With it |
|---|---|---|
| 20 execs and 20 connects after a flood of 5,000 datagrams | 0 kept with one plain ring | all 40 kept, with watermarks or with a ring per class |
| 100 execs with more than 2 KB of arguments | 58 kept with fixed 1024-byte argv | 100 kept, 30 with long argv and 70 with short |
| UDP events that fit | 182 with 352-byte records | 630 with 96-byte records |

### When something stops

Also from the integration tests, on Ubuntu 22.04 and 24.04 runners.

- **Stopped with SIGSTOP** during a flood of 50,000 datagrams, with a 256 KiB ring buffer: 50 of 50 execs and 50 of 50 connects were kept and written after it resumed, and 48,789 lost events were counted.
- **Output blocked**, with a 4,096-event queue full of the largest events and a 1 MiB ring buffer: peak memory was 32 MiB, under the limit of 72 MiB. An interrupt ended the run with an error.
- **Killed with SIGKILL:** all six programs were gone from the kernel within the test's 10-second limit.
- **Disk full:** the run ended with `no space left on device`.

### Soak

`make soak SOAK=10m` on an Intel Xeon Platinum 8573C, commit `036eb3f`. One tracer, with 100 execs and 100 connects per second throughout. Every minute the UDP load switches between 1,000 and 100,000 datagrams per second, and the output accepts 5 MiB per second, so the queue fills and drains again and again.

| | |
|---|---|
| Duration | 9 minutes, 9 rounds |
| Kernel | 7.0.0-1020-azure |
| Events read | 24,570,613 |
| `exec` generated and captured | 54,003 and 54,003 |
| `tcp_connect` generated and captured | 54,003 and 54,003 |
| Lost `exec` and `tcp_connect`, all processes | 0 |
| Events shed by the queue, all `udp_send` and `fork` | 19,159,719 |
| Peak memory, and the limit | 82 MiB of 192 MiB |
| Memory after flood rounds, first and last quarter of the run | 81 MiB and 80 MiB |
| Reader and writer CPU | 18.4% |

Every event the kernel sent was read, and every event read was either written or counted as dropped.

### Kernels

CI runs the integration tests on each of these for every change:

| Kernel | Where |
|---|---|
| 5.10, 5.15, 6.1, 6.6, 6.12, 6.18, 7.3 | virtual machine with the images from [cilium/ci-kernels](https://github.com/cilium/ci-kernels) |
| 6.8 | Ubuntu 22.04 runner |
| 7.0 | Ubuntu 24.04 runner |

The first run on 5.10 found a bug that had nothing to do with the kernel. The virtual machine was slow enough for an interrupt to arrive after `trace` said it was ready and before it handled signals.

## Where eBPF loses

- It needs root, a kernel with BTF, and clang to build. The poller is plain Go, and needs root only to match sockets to other users' processes.
- Kernel support has to be checked version by version. `/proc` has kept its format for decades.
- Reader CPU leaves out the time the probes spend inside the kernel, which is charged to the traced processes. The real cost is higher than the tables show.
- The runner is a shared virtual machine, so CPU figures vary more than they would on dedicated hardware.

## Limits

- **Priorities protect against low-value events only.** A flood of execs or connects fills the last quarter too, and then they are lost like anything else. The counters still show it.
- **The classes are fixed in the source.** Someone who cares most about UDP, for DNS for example, would have to change them.
- An attacker who can cause a flood can hide low-value events in it. The counters show how many are missing, not which.
- x86-64 only, because the kprobes read arguments from registers.
- Linux 5.8 is the oldest kernel with the ring buffer. The oldest one in the matrix is 5.10.
- Kprobes depend on kernel function names, which can change between versions.
- UDP covers IPv4. IPv6 datagrams go through `udpv6_sendmsg`, which has no probe.
- `tcp_connect` records attempts, including ones that fail.
- The probes only observe. A process with root can detach them.
- Pids are those of the initial pid namespace, so they differ from what a container sees.
- An exit is reported when the main thread exits, which can be before its other threads finish.
