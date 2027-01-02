# Milestone M58.5 Core-Wiring Benchmark Specification (`#4318`)

- **Ticket**: `DAB-3483` (`M58.5`, `#4318` benchmark specification)
- **Status**: All live L1/L2 guest and hardware metrics below are **`PendingLive`**. Zero synthetic or fabricated numbers are reported.
- **Related measured baseline**: `docs/benchmarks/m40-vgsp-gpu-sharing.md` (Zen 5 `AMD Ryzen 9 9950X3D`, M40 crate-level `--release` benchmarks; does not cover live M58 L1/L2 guest wiring).

## 1. Live L1/L2 Benchmark Matrix (`PendingLive`)

| Subsystem | Benchmark Workload | Primary Metrics | Baseline Comparison | Status |
| --- | --- | --- | --- | --- |
| `virtio-vsock` | L0/L1 loopback & guest-host `VSOCK_OP_RW` stream (`64 B`, `4 KiB`, `64 KiB` frames) | Throughput (MiB/s), p50/p99 RTT (us), credit-stall count | Linux `vhost_vsock` on identical guest vCPU/RAM config | `PendingLive` |
| `Mach-O` (`macho` + `elysian-bt-macho`) | Cold/warm parse & chained-fixup validation on synthetic + real Mach-O corpus | Cold/warm latency (us/binary), peak RSS (KiB), rejection rate on malformed headers | Host parser reference run | `PendingLive` |
| `vGSP` / `vfio-mdev` | Dual-tenant vGPU lifecycle (`create`, `attach`, `FLR`, `scrub`, `rebind`, `destroy`) | FLR + VRAM scrub latency (ms), TSG switch overhead (us), cross-tenant isolation probe results | M40 Zen 5 in-process baseline (`m40-vgsp-gpu-sharing.md`) | `PendingLive` (`DAB-638`) |
| `VBS` / `elysia-bhyve` | Sandboxed 1-vCPU guest boot to `HLT` + serial I/O exit loop + Capsicum escape matrix | Setup latency (ms), `KVM_EXIT_IO` latency (us/exit), `VmHWM` (KiB), escape block count (`10/10`) | Unsandboxed QEMU/KVM microVM baseline | `PendingLive` |

## 2. Capture & Reporting Rules

When executing these benchmarks on live L1/L2 guests (or physical Zen 5 hardware):

1. Separate **cold** (first invocation / fresh VM) and **warm** (steady-state `>= 1,000` ops or `>= 10` runs) distributions; report `p50`, `p95`, and `p99`.
2. Record exact Git SHAs for both `tyler274/Elysia` and `tyler274/elysian-realm`, host kernel version, CPU governor, vCPU pinning, guest RAM size, and build profile (`--release`).
3. Measure peak process-family memory (`VmHWM` / cgroup `memory.peak`) alongside CPU time (`user` + `sys`).
4. Never mix in-process pure-Rust microbenchmarks with full fork/exec or guest VM round-trips when computing ratios.
5. Keep unexecuted or hardware-blocked rows explicitly marked `PendingLive` or `[hardware-blocked: DAB-638]`.

## 3. Static Readiness Snapshot (Verified Offline)

- `10/10` M58 library roots enforce `#![forbid(unsafe_code)]`.
- `100` Kani proofs (`0` actual `kani::assume` calls) and `23` Loom tests present across the 10 crates.
- `elysia-bhyve` contains `14` `unsafe` blocks, all isolated in `src/main.rs` with `// SAFETY:` comments and `10` negative escape probes (`Probe::OpenHostFile` through `Probe::Exec`).
