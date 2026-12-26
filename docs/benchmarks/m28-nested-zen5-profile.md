# Milestone M28 Nested Sub-Host Zen 5 Performance Profile

> **Track:** Wave 80 `80E-Perf` (`DAB-1479`, `[M28.5]` Independent Perf & Living Book)
> **Status:** `[In Progress]` - host Zen 5 oracle & hardware telemetry measured live on `Cyrene`; live `L1`/`L2` guest VM-exit and `blkdebug` NVMe latencies remain `[env-blocked]` pending `80A` (`DAB-1475`) and `80B` (`DAB-1476`).
> **License:** `MIT OR Apache-2.0`

This report records the independent Zen 5 (`--release`) baseline profile for
`M28` nested virtualization (`L0` host -> `L1` Elysia sub-host -> `L2` guest),
documents live `Cyrene` host capacity constraints after the `DAB-1474` `agents`
pool cutover, and includes the four-point `#4318` security-invariant
preservation audit.

## 1. Host Platform & Hardware Virtualization Telemetry (`Cyrene`, Live)

Measured directly on `Cyrene` without modifying host configuration:

| Property | Measured Value |
| --- | --- |
| CPU | `AMD Ryzen 9 9950X3D 16-Core Processor` (`16` cores / `32` logical CPUs, `AMD-V`) |
| Host kernel | Linux `7.3.8` |
| `/dev/kvm` | Present (`crw-rw-rw- root:kvm`), `KVM_API_VERSION=12` |
| `kvm_amd` parameters | `nested=1`, `npt=Y`, `avic=Y`, `sev=N` |
| SVM CPU flags (`cpu0`) | `avic decodeassists flushbyasid ibs lbrv npt nrip_save pausefilter perfctr_core pfthreshold svm svm_lock tsc_scale vgif vmcb_clean vnmi v_vmsave_vmload x2avic` |
| Host RAM / Swap | `60 GiB` total RAM (`4.1 GiB` available under active CI load); `511 GiB` swap (`90 GiB` used, `421 GiB` free) |
| `agents` ZFS pool | `1.74 TiB` available (`agents/elysian/host` `387M`, `agents/elysian/vms` `192K`) |

> **Operational sizing note:** Because `Cyrene` has `4.1 GiB` free RAM during
> concurrent CI execution, `L1` sub-host profiles under `M28` should default to
> bounded guest memory caps (for example `8-16 GiB` when CI is idle, `2-4 GiB`
> during CI) with disk images placed strictly on `agents/elysian/vms` (zero
> `/tmp` or `rpool` backing files).

## 2. Measured `--release` Microbenchmarks (`elysian-nested-virt-oracle`)

Compiled and executed on `Cyrene` (`rustc 1.100.1`, `--release`,
`x86_64-unknown-linux-gnu`, `black_box`-guarded, `2,000` batches of `100`
iterations = `200,000` operations per benchmark after `10,000` warmup calls;
zero heap allocations in the timed loop):

| Operation | Min (ns) | p50 (ns) | p95 (ns) | p99 (ns) | Max (ns) | Mean (ns) | Throughput (ops/s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `vcpu_latch_cycle` (`enter_guest -> vm_exit -> resume_ready`) | `12` | `12` | `12` | `12` | `48` | `12.0` | `83,063,377` |
| `dma_isolation_and_mmio_guard` (`check_l1_l2_dma_isolation` + `check_nested_mmio_read_u64`) | `3` | `3` | `3` | `3` | `20` | `3.0` | `331,510,028` |
| `negotiate_l2_caps_svm` (`L0 -> L1 -> L2` monotonic subset check) | `2` | `2` | `2` | `2` | `1,030` | `2.5` | `397,140,588` |

These measurements establish that the pure-safe control-plane validation and
epoch-tagged `L2` vCPU state transition primitives add single-digit to `12 ns`
overhead per call, orders of magnitude below a hardware nested SVM VM-exit
cycle.

## 3. Pending Nested `L1`/`L2` Guest Measurements (Honestly Scoped)

No live guest timings are fabricated here. The table below records the exact
status of measurements that require sibling `M28` tracks or bare-metal access:

| Workload | Status | Blocking Dependency |
| --- | --- | --- |
| `L1` KVM boot latency (`PhiLia093` + `swtpm` + `Elysia`) | `[env-blocked]` | Track `80A` (`DAB-1475`, `elysian-subhost-vm.nix` + `elysian-subhost-ctl`) |
| `L1` -> `L2` nested SVM `cpuid` / `rdtsc` / `hlt` VM-exit round-trip | `[env-blocked]` | Track `80A` + `80B` (`DAB-1476`, `elysian-fault-lab`) |
| `QMP blkdebug` NVMe fault-injection & ZFS replay latency | `[env-blocked]` | Track `80B` (`DAB-1476`) |
| `L0 -> L1` `virtio-blk` / `NVMe` throughput on `agents/elysian/vms` | `[env-blocked]` | Track `80A` (`DAB-1475`) |
| Bare-metal `RTX 4090` / `USB3` / `Wi-Fi` VFIO passthrough latency | `[hardware-blocked: DAB-638]` | Track `80F` (`DAB-1480`) + operator cutover window |

When `80A` and `80B` land, capture reproducible baselines into
`tests/nested-fault-lab-baseline.json` and append the measured `L1`/`L2` rows
without altering the historical host oracle rows above.

## 4. `#4318` Four-Point Security-Invariant Preservation Audit

`80E-Perf` introduces documentation and read-only benchmark reporting only (zero
production code or locking changes). Auditing the profiled oracle crate
(`crates/elysian-nested-virt-oracle`, `#![forbid(unsafe_code)]`):

1. **Guard equivalence:** `check_l1_l2_dma_isolation` enforces page alignment,
   non-overflowing `PhysRange`, pairwise disjointness across `L0`/`L1`/`L2`,
   and strict `l2_dma_mapping` containment; `check_nested_mmio_read_u64` rejects
   `0xFFFF_FFFF_FFFF_FFFF` (`MMIO_POISON_64`). No fast path bypasses any check.
2. **Happens-before / Loom:** `AtomicL2VcpuLatch` packs `(state: 3b, epoch: 61b)`
   in one `AtomicU64` with `Acquire`/`AcqRel` CAS transitions, rejecting masked
   high-bit epochs (`epoch | (1u64 << 61)`) and preserving absorbing `Faulted`
   semantics until explicit teardown reset.
3. **Bounded buffers / ABA:** zero heap allocations inside the timed loop;
   61-bit monotonic epoch prevents ABA reuse across `Faulted -> Offline` resets
   and fails closed at `MAX_EPOCH`.
4. **In-place reuse hygiene:** zero retained mutable scratch buffers; benchmark
   harness ran strictly inside `/agents/elysian/host/{tmp,cache}` and deleted
   all temporary build artifacts upon exit.
