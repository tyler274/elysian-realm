# elysian-fault-lab

Pure-safe `#![no_std]` (`+ alloc`) nested `L1`/`L2` fault-injection lab crate
for Milestone M28.2 (`DAB-1476`, `DAB-1213`).

Composes directly with `elysian-nested-virt-oracle` instead of duplicating
hypervisor capability negotiation, MMIO poison rejection, or `L0`/`L1`/`L2` DMA
isolation rules.

## Modules

- `blkdebug`: QMP `blkdebug` NVMe chaos rule validation, basis-point trigger
  evaluation, and strict `/agents/elysian/vms/` disk-path enforcement.
- `scenario`: hard power-cut / crash-replay window invariants, `MMIO` poison
  and PCIe surprise-pull fault evaluation, and validated nested `L2`-in-`L1`
  execution plans.
- `budget`: single-word lock-free epoch-tagged `AtomicFaultCampaign` state
  machine with bounded injection budgets and an absorbing `Aborted` state.

## Verification

- Verus: `formal/verus/fault_lab_schedule.rs` (standalone `fn main() {}`,
  zero escapes) bound by `formal/proof-manifest.d/m28-2-fault-lab.toml`.
- Kani: `cargo +1.100.1 kani -p elysian-fault-lab --solver cadical -j`.
- Loom: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test --release -p elysian-fault-lab --lib`.
- Miri: `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-fault-lab --lib`.
- Harness: `scripts/run-nested-fault-lab.py` and `tests/nested-fault-lab-baseline.json`.
