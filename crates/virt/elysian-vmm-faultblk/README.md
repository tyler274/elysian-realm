# elysian-vmm-faultblk

Pure-safe `#![no_std]` (`+ alloc`) deterministic block fault injector replacing
QEMU `blkdebug` for Milestone M46.1 (`DAB-1943`).

Composes directly with `elysian-fault-lab` for `BlkdebugRule` validation,
basis-point trigger evaluation, and power-cut replay monotonicity.

## Modules

- `state`: single-word lock-free epoch-tagged `AtomicFaultBlkState` enforcing
  bounded fault budgets, `Cut` transitions, and an absorbing `Aborted` state.
- `injector`: `BlockDevice` trait, snapshot-backed `MemBlockDisk`, and
  `FaultBlkDevice` supporting deterministic `EIO`, lost-flush, torn-sector
  partial writes (`1..=511` bytes), and mid-write power-cut snapshot rollback.

## Verification

- Verus: `formal/verus/vmm_faultblk_seedfat.rs` (standalone `fn main() {}`,
  zero escapes) bound by `formal/proof-manifest.d/m46-1-vmm-blk-seedfat.toml`.
- Lean 4: `formal/lean/VmmFaultBlkSeedFat.lean` (Core-only, zero `sorry`).
- Kani: `cargo +1.100.1 kani -p elysian-vmm-faultblk --solver cadical`.
- Loom: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test --release -p elysian-vmm-faultblk --lib`.
- Miri: `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-vmm-faultblk --lib`.
