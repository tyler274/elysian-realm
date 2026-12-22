# elysian-zswap-crypto-proofs

Pure-safe `#![no_std]` `#![forbid(unsafe_code)]` formal verification crate covering:

- `zsmalloc` handle-slot ownership, pin safety, and lock-free generation counters
  (`DAB-303`) preventing use-after-free, double-free, and freeing pinned slots.
- Per-boot ephemeral VAES-XTS swap encryption model with strictly monotonic
  fail-closed 64-bit tweak/nonce allocation, `MI_SECURE` zero-on-free
  verification, and hard `memfd_secret` / Hard-RT / `mlock` / CVM non-swappable
  gating (`DAB-292`).
- Four-tool formal verification: Verus (`verus/zswap_vaes_slab_invariants.rs`),
  Loom DPOR (`LOOM_MAX_PREEMPTIONS=2`), Kani `0.68.0` (zero `kani::assume`), and
  Miri strict-provenance Tree Borrows with leak detection enabled.

Licensed under `MIT OR Apache-2.0`.
