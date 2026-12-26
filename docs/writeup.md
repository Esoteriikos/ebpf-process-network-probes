# Write-up

## The question

How many process and network events per second can be captured, with how few drops, compared with polling `/proc` and `/proc/net/tcp` at a fixed interval?

## Results so far

Measured on a GitHub-hosted Linux runner: Ubuntu 24.04, Intel Xeon 6975P-C, 4 CPUs, 16 GB, kernel 7.0.0-1018-aws, Go 1.25.3, commit `106b238`. Each number is the median of three 5-second runs. Events are parsed, queued and counted but not written to disk. Raw data is in `results/`.

### Mixed load

Processes that start and exit at once, TCP connections that close at once, and UDP datagrams to local sockets. Percentages are the share of generated events captured. The probes dropped nothing at these rates.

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

- **Short-lived activity is where polling fails.** The poller saw almost none of the processes. This load is its worst case: each process lives for about a millisecond. A process that outlives the scan interval is seen.
- **The poller sees many closed connections**, because the kernel keeps them listed for up to a minute after they close. It reports them late and without a pid.
- **Scanning more often did not fix it.** At 10 ms the poller used more than one CPU and still missed almost every process.

### UDP flood

| Datagrams sent per second | Ring buffer | Captured | Dropped in the kernel, per run | Reader CPU |
|---|---|---|---|---|
| 20,000 | 64 KiB | 100.0% | 0 | 7.3% |
| 20,000 | 16 MiB | 100.0% | 0 | 7.3% |
| 100,000 | 64 KiB | 100.0% | 0 | 24.0% |
| 100,000 | 16 MiB | 100.0% | 0 | 23.9% |
| 268,300 | 64 KiB | 91.7% | 112,713 | 42.3% |
| 263,100 | 16 MiB | 100.0% | 0 | 43.8% |

The 64 KiB buffer lost events at the highest rate. The 16 MiB buffer lost none at the highest rate the load generator reached.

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

## Where eBPF loses

- It needs root, a kernel with BTF, and clang to build. The poller is plain Go, and needs root only to match sockets to other users' processes.
- Kernel support has to be checked version by version. `/proc` has kept its format for decades.
- Reader CPU leaves out the time the probes spend inside the kernel, which is charged to the traced processes. The real cost is higher than the tables show.
- The runner is a shared virtual machine, so CPU figures vary more than they would on dedicated hardware.

## Limits

- x86-64 only, because the kprobes read arguments from registers.
- Kprobes depend on kernel function names, which can change between versions.
- UDP covers IPv4. IPv6 datagrams go through `udpv6_sendmsg`, which has no probe.
- `tcp_connect` records attempts, including ones that fail.
- The probes only observe. A process with root can detach them.
- Pids are those of the initial pid namespace, so they differ from what a container sees.
- An exit is reported when the main thread exits, which can be before its other threads finish.
