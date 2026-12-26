# Chapter 6. Asymmetric Scheduling & sched_ext

> **Status:** `[Shipped]` (`asym-sched`, `cpufreq`, and `sched_ext`); Zen 5 HFI thermal MSR reads remain `[hardware-blocked: DAB-638]`.

Modern processors are rarely uniform pools of identical cores. Desktop and
workstation silicon pairs 3D V-Cache core complexes (CCDs) with higher-boost
frequency CCDs; client x86 designs combine performance and efficiency cores;
and ARM SoCs span big.LITTLE clusters driven by different power domains. Elysia
models heterogeneous scheduling as a pure-safe, `#![no_std]` arbitration
problem decoupled from hardware frequency-control registers and runqueue locks.

## 6.1. Scheduler Crate Decomposition

Elysia splits scheduling policy, firmware feedback, power scaling, and
extensible hooks across focused crates:

| Crate | Modules & Focus |
| --- | --- |
| `asym-sched` | `descriptor`, `arbitration`, `eas`, `migration`, `kani_proofs`: topology descriptors, firmware class ratings, 5-layer lattice, misfit migration, integer EAS `delta-E` |
| `sched-policy` | `uclamp`: utilization clamping and policy bounds |
| `sched-state` | Pure-safe task scheduling state transitions |
| `cpufreq` | `governors`, `pelt`, `uclamp`, `kani_proofs`: platform-neutral DVFS governors and Per-Entity Load Tracking |
| `cpufreq-arm` | `amu`, `apple_dvfs`, `cppc`, `em_eas`, `scmi`, `kani_proofs`: ARM Activity Monitors, CPPC, SCMI, and Energy Model adapters |
| `rt` (`scx_cpuperf`) | `sched_ext` `cpuperf` kfuncs, lazy preemption, proxy execution |

By keeping the arbitration math in pure integer arithmetic (zero floating point
inside kernel scheduling paths), candidate selection stays deterministic and
directly verifiable by Kani bounded model checking {{cite:kroening2014cbmc}}.

## 6.2. Five-Layer Lexicographic Arbitration Lattice

When selecting a target CPU for a runnable task, `asym-sched` evaluates every
candidate through a strict **5-layer lexicographic lattice** (`ArbitrationKey`
and `arbitrate_candidates`):

1. **Hard affinity and RT isolation:** Exclude CPUs forbidden by task affinity
   or reserved in `rt_isolated_cpu_mask` before any scoring runs.
2. **Capacity fit classification:** Evaluate `util_fits_cpu` against `uclamp`
   floor/ceiling bounds so heavy tasks avoid stalling on low-capacity cores.
3. **Firmware class rating & cache-CCD preference:** Consult `CpuClassTable`
   and `ClassRating` entries (Intel HFI / AMD `amd-hfi` feedback) plus shared
   L3/V-Cache domain affinity.
4. **Integer Energy-Aware Scheduling (EAS) `delta-E`:** Estimate incremental
   power cost purely in integer units without touching floating-point state.
5. **Spare capacity, locality, `asym_priority`, and total-order tie-break:**
   Break remaining ties deterministically by CPU index so arbitration is always
   a total order with zero nondeterministic drift.

The same crate implements misfit migration and `asym_packing` helpers aligned
with modern Linux heterogeneous topologies, ensuring under-provisioned tasks
migrate promptly toward higher-capacity cores when capacity headroom exists.

## 6.3. Extensible Scheduling (`sched_ext`) & `cpuperf` Control Plane

Elysia exposes a pure-safe `sched_ext` performance-control plane
(`rt::scx_cpuperf`) aligned with Linux `v7.4` semantics
{{cite:linux2024sched_ext}}:

- **Fixed scale:** `SCX_CPUPERF_ONE = SCHED_CAPACITY_SCALE = 1024`, keeping
  policy requests unitless and independent of vendor clock tables.
- **`scx_bpf_cpuperf_{cap,cur,set}`:** Queries and adjusts relative target
  performance on a bounded CPU table (`ScxCpuPerfTable`).
- **Fail-closed safety invariants:**
  1. Any CPU set in `rt_isolated_cpu_mask` rejects `scx_bpf_cpuperf_set` with
     `PermissionDenied` (`-EPERM`), preserving hard-RT fixed-OPP determinism
     and CBS bandwidth isolation {{cite:abeni1998cbs}}
     (detailed in [Chapter 7](ch07-realtime-determinism.md)).
  2. Out-of-bounds CPU indices, targets exceeding `SCX_CPUPERF_ONE`, invalid
     HFI class indices, and cross-CPU `locked_rq` calls fail closed with
     `InvalidArg` (`-EINVAL`) to prevent ABBA lock inversions.

## 6.4. Dynamic Lazy Preemption & Proxy Execution

To cut unnecessary scheduling jitter without sacrificing wakeup responsiveness,
`scx_cpuperf` models two modern scheduler mechanisms:

- **Lazy Preemption (`PREEMPT_LAZY` / `TIF_NEED_RESCHED_LAZY`):** Permits
  throughput-oriented tasks to finish brief critical sections before
  preempting, while **immediately promoting lazy reschedules to eager
  `NEED_RESCHED` for idle wakeups**. Enabling `PreemptModel::Lazy` on hard-RT
  isolated cores is forbidden (`-EPERM`).
- **Proxy Execution (`rq->donor`):** When a high-priority task blocks on a lock
  held by a lower-priority owner, the scheduler tracks the donor on the owner's
  runqueue and preserves the highest (lowest numeric) effective priority to
  prevent unbounded priority inversion, refusing invalid non-RT proxy edges.

## 6.5. Power Governors & Advisory Geometry Experiments

Frequency scaling runs through `cpufreq` (`governors`, `pelt`, `uclamp`) and
architecture backends in `cpufreq-arm` (`amu`, `apple_dvfs`, `cppc`, `em_eas`,
`scmi`). Any dynamic DVFS, EPP, CPPC, HWP, SCMI, or RPMI change targeting an
isolated real-time core is intercepted and denied fail-closed.

Experimental geometric placement and error-budgeted governor modules (explored
in the companion `atg-sched` research crate) remain strictly **advisory**:
`rt_isolated_cpu_mask` and affinity constraints are always enforced *before*
any experimental calculation, overflow or budget exhaustion falls back
conservatively to maximum frequency / performance EPP, and unrefereed preprints
are **never** encoded as Trusted Computing Base axioms.

Hardware latency and energy-efficiency curves on bare-metal Zen 5 CCDs remain
unmeasured outside simulation; host unit tests, Miri, and Kani currently verify
logic and boundary invariants only.

## 6.6. Wave 52 Firmware-Hint Kfunc Gate (`Elysia#79`, `DAB-535`)

Merged in `Elysia#79` (`ac241c78`, `DAB-535`),
`crates/sched/rt/src/scx_hint_gate.rs` adds a `#![no_std]`,
`#![forbid(unsafe_code)]` lock-free `ScxFirmwareHintGate<N>` governing
`sched_ext` firmware-hint updates {{cite:linux2024sched_ext}}:

- Atomic per-CPU `scx_bpf_cpuperf` target words paired with a permanent,
  one-way `HINT_RT_ISOLATED_BIT` latch so isolated hard-RT cores can never
  revert to mutable firmware hints.
- Monotonic HFI firmware-update generation counter and
  `ScxCoreType` / `MAX_HFI_CLASSES` snapshot stamping.
- `validate_hint_batch` enforcing hard-RT CPU-mask disjointness and
  `SCX_CAP_PERF` checks prior to applying hint batches.

Verified on `Elysia#79` with host tests (`2/2`), Miri Tree Borrows (`2/2`,
`0` leaks), Loom DPOR (`2/2`), Kani `0.68.0` zero-`kani::assume` harnesses
(`2/2`), and Verus (`formal/verus/scx_hint_bpf_token_invariants.rs`, `20`
verified, `0` errors across both the `rt` and `bpf` invariants). Physical AMD
Zen 5 HFI thermal-throttle MSR reads remain hardware-blocked (`DAB-638`).
