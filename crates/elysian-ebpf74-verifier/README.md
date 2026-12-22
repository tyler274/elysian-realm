# elysian-ebpf74-verifier

Pure-safe `#![no_std]` (`#![forbid(unsafe_code)]`) verifier models for Linux
7.4 eBPF features (`DAB-539`, `Refs DAB-759, DAB-740`).

## Components

- `scev`: overflow-safe affine scalar-evolution (SCEV) loop-bound verifier.
- `callx`: indirect `callx` jump-table target bounds, alignment, and
  `ld_imm64` interior-slot rejection.
- `unwind`: Rust panic `unwind_goto` and `unwind_exit` frame-balance checker
  forbidding leaked locks or references on unwind.
- `mldsa`: FIPS 204 ML-DSA (`44`/`65`/`87`) signed BPF program envelope
  validator with monotonic anti-rollback epoch gating.
- `loader`: lock-free `LoaderSlotTable<N>` enforcing single-winner atomic
  verification, load, and terminal rejection transitions.

## Verification

- Dual-arch `no_std`: `cargo +nightly check --target {x86_64-unknown-none,aarch64-unknown-none-softfloat}`
- Host tests: `cargo test`
- Clippy & rustdoc: `cargo clippy --all-targets -- -D warnings`
- Loom DPOR: `LOOM_MAX_PREEMPTIONS=2 cargo test --release --lib --features loom`
- Miri (Tree Borrows, leak detection on): `MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test --target x86_64-unknown-linux-gnu`
- Kani (zero `kani::assume`): `cargo kani --solver cadical -j --output-format=terse`
- Verus: `verus/ebpf74_verifier_invariants.rs`
