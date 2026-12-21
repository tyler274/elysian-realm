# Chapter 7. Hard Real-Time Partitions & Determinism Locks

Real-time workloads care less about average throughput than about bounded
worst-case latency under adversarial best-effort load. Elysia builds temporal
isolation inside `#![forbid(unsafe_code)]` crates (`rt` and `ftmr`), combining
static time partitioning, Constant Bandwidth Server (CBS) reservations
{{cite:abeni1998cbs}}, cache/memory bandwidth partitioning, and hardware-facing
determinism locks.

## 7.1. Real-Time Crate Architecture

| Module | Crate | Responsibility |
| --- | --- | --- |
| `partition.rs` | `rt` | Fixed major-frame time-partition schedules (`MAX_PARTITIONS = 32`, `MAX_WINDOWS = 64`) and INTEGRITY-style IPC capability ACL matrix |
| `cbs.rs` | `rt` | Overflow-safe integer EDF + CBS admission control (`CBS_BANDWIDTH_SCALE = 1_000_000`) and budget replenishment |
| `rt_asym_lock.rs` | `rt` | Determinism lock coupling `rt_isolated_cpu_mask` to OPP pinning, HFI/thermal IRQ masking, and migration blocking |
| `cache_partition.rs` | `rt` | Last-level cache way partitioning policies between RT and best-effort tenants |
| `memguard.rs` | `rt` | Per-core memory-bandwidth throttling reservations |
| `zen5_qos.rs` | `rt` | Zen 5 QoS / RDT policy descriptors |
| `multicore.rs` | `rt` | Multi-core synchronization and partition handoff invariants |
| `fault_policy.rs` | `rt` | Deterministic fault-containment escalation rules |
| `bus_guardian.rs`, `clock_sync.rs`, `consensus.rs`, `quorum.rs` | `ftmr` | Fault-tolerant modular redundancy, replica rings, exact/inexact voting, and quorum channels |

Every module avoids floating-point arithmetic so worst-case path semantics
translate identically across `x86_64`, `aarch64`, and `riscv64` and run cleanly
under host formal verification.

## 7.2. Major/Minor Frame Time Partitioning

Inspired by ARINC 653 avionics hypervisors, `rt::partition` encodes repeating
major frames partitioned into bounded execution windows:

- Strong typing via `PartitionId(u16)` keeps partition indices within
  `0..MAX_PARTITIONS` (`32`), bounding the inter-partition IPC ACL matrix.
- Static schedule validation runs before activation and rejects:
  - zero-duration windows,
  - overlapping intervals inside the major frame,
  - windows extending past the major frame boundary, and
  - duplicate or unauthorized partition assignments.
- An explicit ACL matrix governs which partitions may exchange IPC messages,
  ensuring spatial isolation accompanies temporal slicing.

## 7.3. Overflow-Safe CBS Admission Control

Dynamic sporadic tasks run under Earliest Deadline First (EDF) mediated by
Constant Bandwidth Servers {{cite:abeni1998cbs}}. Each server is parameterized
by `CbsParams { runtime_ns, period_ns }` satisfying `runtime_ns > 0` and
`period_ns >= runtime_ns`.

To eliminate floating-point rounding drift and silent integer overflow:

- Utilization is represented on a fixed-point integer scale:
  `CBS_BANDWIDTH_SCALE = 1_000_000` (representing `100.0000%` CPU bandwidth).
- Admission checks accumulate per-server bandwidth using checked/widened integer
  arithmetic, failing closed whenever a new server would push total utilization
  past the configured ceiling or overflow intermediate products.
- When a task exhausts `runtime_ns`, CBS postpones its virtual deadline and
  replenishes its budget cleanly rather than starving sibling servers or
  best-effort tasks.

## 7.4. The Hard-RT Determinism Lock

Heterogeneous power management and firmware interrupts introduce microsecond-to-
millisecond jitter if left active on real-time cores. Whenever cores appear in
`rt_isolated_cpu_mask`, `rt::rt_asym_lock` enforces **three strict invariants**:

```text
rt_isolated_cpu_mask != 0
  |-- [1] Fixed OPP pinning:
  |       min_khz == max_khz == pinned_khz (non-zero)
  |       DVFS / EPP / CPPC / HWP / SCMI / RPMI changes -> RtCoreLocked (-EPERM)
  |-- [2] HFI / thermal IRQ masking:
  |       (irq_mask & rt_isolated_mask) == 0
  |       Intel HFI / AMD amd-hfi & thermal IRQs routed off isolated cores
  +-- [3] Non-RT migration isolation:
          best-effort / asymmetric / EAS migrations onto isolated cores rejected
```

These rules bind directly to the `sched_ext` control plane described in
[Chapter 6](ch06-asymmetric-scheduling.md), closing the gap between scheduler
extensibility and hard-RT guarantees.

## 7.5. Fault-Tolerant Modular Redundancy (`ftmr`)

For safety-critical control loops requiring resilience against transient
hardware upsets, the pure-safe `ftmr` crate provides modular redundancy
primitives:

- **Consensus & Voting:** `exact` and `inexact` voter algorithms plus `quorum`
  evaluation and `consensus` rounds.
- **Replica Channels:** Bounded `replica_ring` buffers, typed `channel`
  endpoints, and `bus_guardian` filters preventing a babbling replica from
  monopolizing shared bandwidth.
- **Clock Synchronization:** Pure-safe `clock_sync` calculations keeping
  redundant nodes aligned within bounded skew assumptions.

## 7.6. Formal Assurance & Verification Boundaries

Both `rt` and `ftmr` ship dedicated `kani_proofs.rs`, `loom_tests.rs`, and
`proptest_tests.rs` suites, with core invariant preservation also checked
directly against production Rust definitions using Verus
{{cite:lattuada2023verus}}. Note that `ftmr` and `rt` together account for 28
documented `kani::assume` sites in `formal/proof-ratchet.json` (17 and 11
respectively), primarily bounding loop depths and frame widths for CBMC
tractability (detailed in companion paper **P2**).

As with asymmetric scheduling, deterministic lock behavior and admission logic
are verified in software; worst-case interrupt-latency histograms on bare-metal
Zen 5 hardware remain pending dedicated RT instrumentation runs.
