# Chapter 7. Hard Real-Time Partitions & Determinism Locks

Real-time workloads demand bounded worst-case latency independent of
best-effort load. Elysia implements ARINC 653-inspired time partitioning,
Constant Bandwidth Server (CBS) reservations {{cite:abeni1998cbs}}, and
hardware-level determinism locks.

## Temporal Isolation

- **Major/Minor Frame Schedules:** Static validation rejects overlapping
  windows, zero-duration frames, and duplicate partition assignments.
- **Overflow-Safe CBS:** Integer utilization admission ensures summed budgets
  never exceed the configured ceiling without floating-point arithmetic.
- **Determinism Lock:** Engaged hard-RT cores fix operating performance points
  (OPPs), mask HFI and thermal interrupts onto non-RT cores, and forbid task
  migration from unisolated domains.

Invariant preservation is checked directly against production Rust code using
Verus {{cite:lattuada2023verus}}.
