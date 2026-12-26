# Runbook

Commands for every measurement, with what they need and how long they take. All need Linux with BTF, x86-64, root, Go 1.25, clang and the libbpf headers. Run `make` first. Close other work on the machine, since CPU figures depend on it.

| Measurement | Command | Time | Writes |
|---|---|---|---|
| Probes against the `/proc` poller, and the UDP flood | `make benchmark` | 7 min | `results/probes-*.json`, `poller-*.json`, `udp-probes-*.json` |
| What each priority choice saves | `make pressure` | 3 min | `results/pressure-*.json` |
| Soak | `make soak SOAK=10m`, or a longer time such as `5h30m` or `72h` | as given | `results/soak.json` |
| Tests on another kernel | `make kernel-test KERNEL=5.10` | 2 min | nothing |

Print the tables again from saved results with `./bin/benchmarks table results/<files>`. `make` writes to `results/` itself; the published files sit in one folder per machine, described in [results/README.md](../results/README.md).

The first three can run on a GitHub runner instead, one per job. A job there can take up to six hours:

```sh
gh workflow run benchmark.yml -f target=pressure
gh workflow run benchmark.yml -f target=soak -f soak=5h30m
```

The log ends with the JSON files.

## On a larger machine

More repeats, and higher rates for a machine with more cores:

```sh
make benchmark REPEAT=5
make pressure REPEAT=5
sudo ./bin/benchmarks run --source ebpf --classes udp --rates 400000,800000,1600000 --repeat 5 --duration 5s --out results/udp-large.json
```

State the CPU, memory, kernel and commit next to any number taken from these runs. The JSON holds the kernel, Go version and CPU count.
