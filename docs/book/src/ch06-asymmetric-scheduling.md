# Chapter 6. Asymmetric Scheduling & sched_ext

Modern processors combine heterogeneous core types—3D V-Cache vs. frequency
CCDs, performance vs. efficiency cores, and ARM big.LITTLE clusters. Elysia
models these differences with a 5-layer lexicographic arbitration lattice.

## Five-Layer Arbitration Lattice

1. Hard affinity and `rt_isolated_cpu_mask` exclusion.
2. Capacity fit classification (`util_fits_cpu` and `uclamp`).
3. Hardware Feedback Interface (HFI) class rating and cache-CCD preference.
4. Energy-Aware Scheduling (EAS) `delta-E` comparison.
5. Spare capacity, locality, `asym_priority`, and total-order CPU tie-break.

## Extensible Scheduling (`sched_ext`)

User-supplied BPF scheduling policies run strictly within bounded time slices
and cannot touch `rt_isolated_cpu_mask` cores. Relative performance control
(`scx_bpf_cpuperf_{cap,cur,set}`) rejects isolated CPUs with `-EPERM` and
cross-CPU lock inversions with `-EINVAL`. Dynamic lazy preemption bypasses
deferral immediately for idle wakeups, while proxy execution preserves
lock-owner donor priority to prevent priority inversion.
