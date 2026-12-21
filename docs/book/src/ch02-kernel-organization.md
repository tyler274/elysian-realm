# Chapter 2. Kernel Organization & TCB Minimization

Elysia separates kernel code into two strictly bounded tiers: a compact
**audited TCB** that encapsulates hardware registers, page-table writes,
interrupt frames, and DMA descriptors, and a large **pure-safe layer** compiled
with `#![forbid(unsafe_code)]` {{cite:levy2017tock}} {{cite:chen2025asterinas}}.

## Intra-Kernel Privilege Separation

Following lessons from both microkernel verification {{cite:klein2009sel4}}
and production Rust kernels {{cite:levy2025tock}}, Elysia keeps pure-safe
state machines decoupled from platform-specific memory access:

- Control planes validate bounds, arithmetic overflow, permissions, and state
  transitions purely on typed Rust values.
- Low-level adapters translate validated plans into MMIO, MSR, or page-table
  updates with explicit `// SAFETY:` invariants.
- Automated audits enforce zero undocumented `unsafe` blocks and reject any
  crate leaving the `#![forbid(unsafe_code)]` set.

## Current TCB Coverage

At the recorded baseline, <!-- METRIC:forbid_crate_count -->90<!-- /METRIC:forbid_crate_count -->
workspace crates (<!-- METRIC:forbid_crate_pct -->92.7%<!-- /METRIC:forbid_crate_pct -->)
and <!-- METRIC:forbid_loc_pct -->70.2%<!-- /METRIC:forbid_loc_pct --> of
tracked lines compile with `#![forbid(unsafe_code)]`, progressing toward the
<!-- METRIC:tcb_target_pct -->88%<!-- /METRIC:tcb_target_pct --> target.
