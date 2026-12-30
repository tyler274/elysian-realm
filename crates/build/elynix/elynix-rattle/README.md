# elynix-rattle

Clean-room, `#![forbid(unsafe_code)]` dependently-typed Rust and AnTT
refinement frontend for ElyNix (`DAB-3418`, Milestone M50.2).

## License

Dual-licensed under `MIT OR Apache-2.0`.

## Overview

- **`.rt` parser (`parser`)**: Bounded parser for ElyNix refinement configs
  with `#[total]` / `#[never_panics]` attributes, `ghost` fields, `requires` /
  `ensures` clauses, linear `cap` / `secret` tokens, and `port` / `mount` /
  `zfs` resource claims.
- **Refinement checker (`checker`)**: Enforces exact-once linear token
  consumption, totality / panic-freedom bans, ghost-field erasure hygiene,
  HIT-normalized order-independent derivation input sets, and disjoint
  port, mount-path, and ZFS-dataset ownership across a module.
- **IR lowering (`lowering`)**: Lowers validated `.rt` modules into
  `elynix-typed-ir::TypedModule` (and end-to-end into `elynix-drv` via
  `elynix_typed_ir::lower_module`) with ghost fields erased and canonical
  sorted input sets.
- **AnTT bridge (`bridge`)**: Integrates with `elysian-antt-bridge` for
  isolated clean-cache `antt-core --show` policy rechecks and bounded
  `antt-lsp` diagnostic JSON-RPC framing.
- **Lifecycle latch (`latch`)**: Single-word lock-free absorbing
  `AtomicRattleLatch` with Loom DPOR support.

## Verification

```sh
cargo test --manifest-path crates/elynix/Cargo.toml -p elynix-rattle
cargo clippy --manifest-path crates/elynix/Cargo.toml -p elynix-rattle --all-targets -- -D warnings
cargo +1.100.1 kani --manifest-path crates/elynix/Cargo.toml -p elynix-rattle --solver cadical
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +nightly test --release --manifest-path crates/elynix/Cargo.toml -p elynix-rattle --lib loom_
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path crates/elynix/Cargo.toml -p elynix-rattle
```
