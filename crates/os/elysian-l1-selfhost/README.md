# elysian-l1-selfhost

Pure-safe `#![no_std]` (`alloc`), `#![forbid(unsafe_code)]` validator and
state machine for persistent `PhiLia093 -> Elysia` L1 sub-host roots
(`DAB-1631`, `M34`).

## Components

- `config`: strict policy validation for `elysia-zfs` (`ashift=12`) root
  datasets under `agents/elysian/vms/`, `ro,nosuid,nodev,noexec` cache mounts,
  `elysian-sovereign-ssh` Ed25519 loopback-only control plane, and `PhiLia093`
  boot entries.
- `state`: single-word lock-free `AtomicL1SelfhostLatch` tracking boot,
  mount, SSH verification, readiness, and absorbing fault state.

## Verification

- Standalone Verus proof: `formal/verus/w93a_l1_selfhost.rs` (`fn main() {}`).
- Drop-in proof manifest: `formal/proof-manifest.d/w93a-l1-selfhost.toml`.
- Bounded Kani harnesses (`src/kani_proofs.rs`, zero `kani::assume`).
- Exhaustive Loom DPOR tests (`src/loom_tests.rs`).

## License

Dual-licensed under `MIT OR Apache-2.0`. Clean-room implementation with zero
external runtime dependencies.
