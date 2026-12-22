# elysian-vmm-cow-oracle

Pure-safe, `#![no_std]`, zero-runtime-dependency oracle covering:

- `cow_checkpoint`: `elysia-bhyve` CoW memory snapshot, checkpoint, and resume
  epoch refcounts plus vCPU, LAPIC, and monotonic TSC restore verification.
- `svm_oracle`: AMD SVM PML dirty-log ring bounds, RMPOPT permission table
  uniqueness, `guest_memfd` in-place private-to-shared folio scrub transitions
  (zero cross-domain leak), and IOMMU PerfOpt validation.

## Verification

- `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`.
- Host tests, Miri strict-provenance Tree Borrows with leak detection on,
  Loom DPOR (`LOOM_MAX_PREEMPTIONS=2`), bounded zero-`kani::assume` Kani proofs,
  and unbounded Verus SMT proofs under `verus/vmm_cow_svm_invariants.rs`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
