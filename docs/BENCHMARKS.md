# Benchmarks

Measured by `sudo make bench` (`TestITestBenchmarks` in `internal/daemon`), on the backends directly (no gRPC hop).
Sandboxes: `alpine:3.22`, `--net=none`, 1 CPU, 512 MiB. Each row is 10 runs (exec latency: 50) after one warm-up run that is not counted.

| | |
|---|---|
| CPU | 12th Gen Intel(R) Core(TM) i3-12100F, 8 threads |
| Kernel | 6.18.58.1-microsoft-standard-WSL2 |
| runsc | runsc version release-20261123.2 |
| Firecracker | Firecracker v1.18.0 |
| qt | v0.1.0-rc.1-11-g70ab414 |
| Date | 2026-12-01 |

## Latency

| What | Isolation | n | p50 | p90 | min | max |
|---|---|---|---|---|---|---|
| boot to first exec | gvisor | 10 | 40 ms | 48 ms | 32 ms | 48 ms |
| boot to first exec (golden snapshot) | vm | 10 | 142 ms | 214 ms | 132 ms | 214 ms |
| boot to first exec (cold kernel boot) | vm | 10 | 412 ms | 553 ms | 349 ms | 553 ms |
| exec `true` round trip | gvisor | 50 | 10 ms | 13 ms | 6.0 ms | 19 ms |
| exec `true` round trip | vm | 50 | 19 ms | 21 ms | 14 ms | 22 ms |
| snapshot (memory + disk), VM keeps running | vm | 10 | 633 ms | 2720 ms | 518 ms | 2720 ms |
| restore to first exec | vm | 10 | 148 ms | 159 ms | 134 ms | 159 ms |
| fork ×1 to first exec in every child | vm | 10 | 591 ms | 696 ms | 445 ms | 696 ms |
| fork ×3 to first exec in every child | vm | 10 | 703 ms | 957 ms | 639 ms | 957 ms |

## Cost of recording events

The workload, run alternately with recording on and off in two otherwise identical sandboxes:

```sh
i=0; while [ $i -lt 300 ]; do cat /etc/os-release >/dev/null; echo x > /tmp/f$i; i=$((i+1)); done; rm -f /tmp/f*
```

| Isolation | off p50 | on p50 | overhead | events per run | dropped by the rate limit | off means |
|---|---|---|---|---|---|---|
| gvisor | 1492 ms | 1710 ms | +15% | 1802 | 0 | off: no runtime monitoring, no upper-dir watcher |
| vm | 135 ms | 167 ms | +23% | 1991 | 0 | off: no host subscription; the agent's in-guest watchers run in both |

## Reading these numbers

- **Boot to first exec** is what `qt run` adds before your command starts, minus image
  pulls (cached here). gVisor starts a sandbox kernel in user space. A vm normally resumes
  a pre-booted *golden snapshot* of the guest kernel and agent; a cold kernel boot is the
  fallback when no golden snapshot can be used.
- **Exec round trip** is one `true`, from the host and back: runsc exec for gVisor,
  vsock to the in-guest agent for a vm.
- **Snapshot and fork** write guest RAM (512 MiB here) to disk, so they scale with
  `--memory` and the disk. Each run writes hundreds of MiB, so the slowest runs can take
  several times the median (compare p90 and max with p50); the cause of the slow runs has
  not been isolated. Use small `--memory` for VMs you fork.
- **Recording cost** depends heavily on the workload. This one is nothing but exec and file
  events (about 6 per loop iteration), so it is close to the worst case; ordinary builds
  and test runs spend their time computing, not spawning. The percentage varies by several
  points between runs: in development runs on the same machine gVisor measured between
  +11% and +22%, and vm between +19% and +32%. The workload itself runs about 10× faster in
  a vm than under gVisor, because process creation is expensive in gVisor's user-space
  kernel.
- These are one machine's numbers (a WSL2 VM on a desktop CPU, with nested virtualization
  for Firecracker). Run `sudo make bench` to measure yours.
