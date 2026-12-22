# elysian-hvci-gmet-proofs

Pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]` formal-verification crate
for VTL0/VTL1 Nested Page Table (NPT) frame disjointness, monotonic `W^X`
sealing (`DAB-289`), and AMD Zen 5 GMET 2 MiB hugepage split/coalesce HVCI
execute-trap invariants (`DAB-282`).

## Modules

- `npt_disjoint`: `FrameOwner`, `NptPerm`, `NptFrameTable<N>`, and lock-free
  `WxSealLatch` ensuring `L0Hypervisor` and `Vtl1Private` frames are never
  mapped into `VTL0`, `W^X` is enforced monotonically after sealing, and
  reclaimed frames pass through an explicit wipe step before reuse.
- `gmet_2m`: `GmetSubpagePerm`, `GmetHugepage2M<N>`, `ExecPriv`, and
  `check_gmet_fetch` modeling AMD Zen 5 GMET independent supervisor/user
  execute permissions across split and coalesced 2 MiB NPT hugepages.
- `kani_proofs`: unconstrained bounded model-checking proofs (`cfg(kani)`).
- `loom_tests`: Loom DPOR concurrency proofs (`cfg(loom)`) for `WxSealLatch`.

## Formal Verification

- Verus SMT proofs: `verus/hvci_gmet_npt_invariants.rs`
- Kani `0.68.0` (`--solver cadical`, zero `kani::assume`)
- Loom `0.7` (`LOOM_MAX_PREEMPTIONS=2`, `--release`, `--cfg loom`)
- Miri strict-provenance Tree Borrows (leak detection ON)

## License

Licensed under `MIT OR Apache-2.0`.
