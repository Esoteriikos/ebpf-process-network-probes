# Results

One folder per machine, because GitHub hands out different ones and their numbers should not be mixed. All are GitHub-hosted runners with Ubuntu 24.04, 4 CPUs, 16 GB of memory and Go 1.25.3. The commands are in [docs/runbook.md](../docs/runbook.md).

| Folder | CPU | Kernel | Files | Commit | Run |
|---|---|---|---|---|---|
| `xeon-6975p` | Intel Xeon 6975P-C | 7.0.0-1018-aws | `probes`, `poller`, `udp-probes` | `106b238` | [51926642601](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51926642601) |
| | | | `pressure` | `21c0699` | [51930333325](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51930333325) |
| `epyc-9v74` | AMD EPYC 9V74 | 7.0.0-1020-azure | `probes`, `poller`, `udp-probes` | `e514ea3` | [51940644285](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51940644285) |
| | | | `pressure` | `2d4d09e` | [51941683854](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51941683854) |
| `epyc-7763` | AMD EPYC 7763 | 7.0.0-1020-azure | `probes`, `poller`, `udp-probes` | `2d4d09e` | [51941683615](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51941683615) |
| `xeon-8573c` | Intel Xeon Platinum 8573C | 7.0.0-1020-azure | `pressure` | `2d4d09e` | [51941684009](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51941684009) |
| | | | `soak` | `036eb3f` | [51940812682](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51940812682) |

- The `xeon-6975p` files at `106b238` are from before priorities and the smaller records. The others are the current design.
- A second benchmark run on the EPYC 7763, [51941683772](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51941683772), gave the same picture and is not stored.
