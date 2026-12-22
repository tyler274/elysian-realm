# elysian-rdma-nvirt-oracle

Pure-safe (`#![forbid(unsafe_code)]`), zero-dependency, `#![no_std]`-compatible
differential oracle for:

- **RDMA (`uverbs` / RoCEv2 / UET)**: Memory Region (MR) bounds, alignment,
  pin-quota enforcement, and remote-write/local-write invariants; Queue Pair (QP)
  state-machine transition matrix; fixed-point DCQCN/ECN congestion-control
  bounds; UET packet header checks; deterministic differential fuzzing; and a
  lock-free SPSC `CqQpRing` verified with Loom DPOR.
- **Nested Virtualization (`KVM` / `SVM` / `Hyper-V` / `bhyve`)**: VMCB shadow
  and NPT W^X policy auditing, including explicit CVE-2026-89775 (TLB/ASID
  sanitization) and CVE-2026-99312 (physical-address width & reserved-bit
  enforcement) immunity assertions and differential UX/policy comparison.

## License

Dual-licensed under `MIT OR Apache-2.0`.

## Verification

- Host tests: `cargo +1.100.1 test --target x86_64-unknown-linux-gnu`
- Miri (Tree Borrows, strict provenance, leaks enabled):
  `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --target x86_64-unknown-linux-gnu`
- Loom DPOR:
  `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test --release --target x86_64-unknown-linux-gnu --lib loom_tests`
- Kani (zero `kani::assume`):
  `cargo kani --solver cadical`
- Verus (unbounded invariants):
  `formal/verus/rdma_nvirt_oracle_invariants.rs`
