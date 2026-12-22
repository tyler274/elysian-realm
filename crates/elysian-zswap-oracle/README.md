# elysian-zswap-oracle

Pure-safe `#![no_std]` (`#![forbid(unsafe_code)]`) oracle for zswap and MGLRU
reclaim safety invariants (`DAB-317`, `Refs DAB-540, DAB-759`).

## Components

- `pool`: compact 3-bit `pool_id` + 29-bit offset packing/bounds, cold
  writeback eligibility, cold/hot inversion checker, non-kswapd hot-folio
  protection, and `memfd_secret`/RT non-swappable opt-out gate.
- `chaos`: overflow-safe `u128` memory-pressure chaos evaluator failing closed
  on RT/secret swap leaks, cold/hot inversions, non-kswapd hot evictions, and
  accounting overflows.
- `reclaim_slot`: lock-free `ReclaimTable<N>` enforcing mutual exclusion
  between `opt_out_rt_or_secret` and `try_start_writeback` plus single-winner
  writeback-to-free transitions.

## Verification

- Dual-arch `no_std`: `cargo +nightly check --target {x86_64-unknown-none,aarch64-unknown-none-softfloat}`
- Host tests: `cargo test`
- Clippy & rustdoc: `cargo clippy --all-targets -- -D warnings`
- Loom DPOR: `LOOM_MAX_PREEMPTIONS=2 cargo test --release --lib --features loom`
- Miri (Tree Borrows, leak detection on): `MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test --target x86_64-unknown-linux-gnu`
- Kani (zero `kani::assume`): `cargo kani --solver cadical -j --output-format=terse`
- Verus: `formal/verus/zswap_mglru_oracle_invariants.rs`
