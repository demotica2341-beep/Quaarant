# Benchmarks

Measured by `sudo make bench` (`TestITestBenchmarks` in `internal/daemon`), on the backends directly (no gRPC hop).
Sandboxes: `alpine:3.22`, `--net=none`, 1 CPU, 512 MiB. Each row is 10 runs (exec latency: 50) after one warm-up run that is not counted.

| | |
|---|---|
| CPU | 12th Gen Intel(R) Core(TM) i3-12100F, 8 threads |
| Kernel | 6.18.58.1-microsoft-standard-WSL2 |
| runsc | runsc version release-20261123.2 |
| Firecracker | Firecracker v1.18.0 |
| qt | v0.1.0-rc.1-10-g2efaa1e-dirty |
| Date | 2026-12-01 |

## Latency

| What | Isolation | n | p50 | p90 | min | max |
|---|---|---|---|---|---|---|
| boot to first exec | gvisor | 10 | 37 ms | 86 ms | 34 ms | 86 ms |
| boot to first exec (golden snapshot) | vm | 10 | 121 ms | 160 ms | 110 ms | 160 ms |
| boot to first exec (cold kernel boot) | vm | 10 | 329 ms | 345 ms | 309 ms | 345 ms |
| exec `true` round trip | gvisor | 50 | 5.6 ms | 6.3 ms | 5.0 ms | 7.3 ms |
| exec `true` round trip | vm | 50 | 16 ms | 19 ms | 13 ms | 27 ms |
| snapshot (memory + disk), VM keeps running | vm | 10 | 409 ms | 435 ms | 345 ms | 435 ms |
| restore to first exec | vm | 10 | 146 ms | 161 ms | 116 ms | 161 ms |
| fork ×1 to first exec in every child | vm | 10 | 469 ms | 2164 ms | 418 ms | 2164 ms |
| fork ×3 to first exec in every child | vm | 10 | 698 ms | 787 ms | 635 ms | 787 ms |

## Cost of recording events

The workload, run alternately with recording on and off in two otherwise identical sandboxes:

```sh
i=0; while [ $i -lt 300 ]; do cat /etc/os-release >/dev/null; echo x > /tmp/f$i; i=$((i+1)); done; rm -f /tmp/f*
```

| Isolation | off p50 | on p50 | overhead | events per run | dropped by the rate limit | off means |
|---|---|---|---|---|---|---|
| gvisor | 1140 ms | 1364 ms | +20% | 1802 | 0 | off: no runtime monitoring, no upper-dir watcher |
| vm | 122 ms | 149 ms | +22% | 1986 | 0 | off: no host subscription; the agent's in-guest watchers run in both |

## Reading these numbers

- **Boot to first exec** is what `qt run` adds before your command starts, minus image
  pulls (cached here). gVisor starts a sandbox kernel in user space. A vm normally resumes
  a pre-booted *golden snapshot* of the guest kernel and agent; a cold kernel boot is the
  fallback when no golden snapshot can be used.
- **Exec round trip** is one `true`, from the host and back: runsc exec for gVisor,
  vsock to the in-guest agent for a vm.
- **Snapshot and fork** write guest RAM (512 MiB here) to disk, so they scale with
  `--memory` and the disk; their p90 is several times their p50 here. Each run writes
  hundreds of MiB, so they depend on the disk at that moment; the cause of the slow runs has
  not been isolated. Use small `--memory` for VMs you fork.
- **Recording cost** depends heavily on the workload. This one is nothing but exec and file
  events (about 6 per loop iteration), so it is close to the worst case; ordinary builds
  and test runs spend their time computing, not spawning. The percentage varies by several
  points between runs: in development runs on the same machine gVisor measured between
  +11% and +22%. The workload runs much faster in a vm than under gVisor because process
  creation is expensive in gVisor's user-space kernel; recording is a smaller share of the
  slower baseline.
- These are one machine's numbers (a WSL2 VM on a desktop CPU, with nested virtualization
  for Firecracker). Run `sudo make bench` to measure yours.
