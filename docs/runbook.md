# Runbook

Commands for every measurement, with what they need and how long they take. All need Linux with BTF, x86-64, root, Go 1.25, clang and the libbpf headers. Run `make` first. Close other work on the machine, since CPU figures depend on it.

| Measurement | Command | Time | Writes |
|---|---|---|---|
| Probes against the `/proc` poller, and the UDP flood | `make benchmark` | 7 min | `results/probes-*.json`, `poller-*.json`, `udp-probes-*.json` |
| What each priority choice saves | `make pressure` | 3 min | `results/pressure-*.json` |
| Soak, short | `make soak` | 10 min | `results/soak.json` |
| Soak, as published | `make soak SOAK=5h30m` | 5 h 30 min | `results/soak.json` |
| Soak, three days | `make soak SOAK=72h` | 72 h | `results/soak.json` |
| Tests on another kernel | `make kernel-test KERNEL=5.10` | 2 min | nothing |

Print the tables again from saved results with `./bin/benchmarks table results/<files>`. `make` writes to `results/` itself; the published files sit in one folder per machine, described in [results/README.md](../results/README.md).

The first four can run on a GitHub runner instead, one per job:

```sh
gh workflow run benchmark.yml -f target=pressure
gh workflow run benchmark.yml -f target=soak -f soak=5h30m
```

The log ends with the JSON files.

## Dedicated hardware

The published numbers come from a shared virtual machine with 4 CPUs. To repeat them on a physical machine:

```sh
make benchmark REPEAT=5
make pressure REPEAT=5
make soak SOAK=72h
```

A machine with more cores can also show where the probes themselves stop keeping up, which the load generator could not reach on 4 CPUs. Raise the rates until events are lost:

```sh
sudo ./bin/benchmarks run --source ebpf --classes udp --rates 400000,800000,1600000 --repeat 5 --duration 5s --out results/udp-large.json
```

State the CPU, memory, kernel and commit next to any number taken from these runs. The JSON holds the kernel, Go version and CPU count.
