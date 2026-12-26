# Results

One folder per machine, because GitHub hands out different ones. All are GitHub-hosted runners with Ubuntu 24.04, 4 CPUs, 16 GB of memory and Go 1.25.3. The commands are in [docs/runbook.md](../docs/runbook.md).

| Folder | CPU | Kernel | Files | Commit | Run |
|---|---|---|---|---|---|
| `xeon-6975p` | Intel Xeon 6975P-C | 7.0.0-1018-aws | `probes`, `poller`, `udp-probes` | `106b238` | [51926642601](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51926642601) |
| `xeon-6975p` | Intel Xeon 6975P-C | 7.0.0-1018-aws | `pressure` | `21c0699` | [51930333325](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51930333325) |
| `epyc-9v74` | AMD EPYC 9V74 | 7.0.0-1020-azure | `probes`, `poller`, `udp-probes` | `e514ea3` | [51940644285](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51940644285) |
| `epyc-9v74` | AMD EPYC 9V74 | 7.0.0-1020-azure | `pressure` | `2d4d09e` | [51941683854](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51941683854) |
| `epyc-7763` | AMD EPYC 7763 | 7.0.0-1020-azure | `probes`, `poller`, `udp-probes` | `2d4d09e` | [51941683615](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51941683615) |
| `xeon-8573c` | Intel Xeon Platinum 8573C | 7.0.0-1020-azure | `pressure` | `2d4d09e` | [51941684009](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51941684009) |
| `xeon-8573c` | Intel Xeon Platinum 8573C | 7.0.0-1020-azure | `soak`, 10 minutes | `036eb3f` | [51940812682](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51940812682) |
| `xeon-8573c` | Intel Xeon Platinum 8573C | 7.0.0-1020-azure | `soak-5h30m` | `036eb3f` | [51940810118](https://github.com/Esoteriikos/ebpf-process-network-probes/actions/runs/51940810118) |

The `xeon-6975p` files at `106b238` are from the first version, with one plain ring buffer and 352-byte records. The others are from the current design.
