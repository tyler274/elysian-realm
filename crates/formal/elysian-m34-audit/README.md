# elysian-m34-audit

Independent Purple-Team `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` security auditor for Milestone M34 dual-Elysia multi-hop isolation (`DAB-1635`, `DAB-1213`).

## Modules

- `denylist_bypass`: adversarial M28.6 host-storage denylist checks covering `144d:a80a`, `144d:a80c`, `rpool`, and `/boot` normalization (`//boot`, `/./boot`, `/../boot`, case folding, trailing slashes, and symlinked parent rejection).
- `viommu_escape`: nested AMD-Vi vIOMMU escape checks covering L2-then-L1 revocation ordering, poison sentinels (`0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF`), FLR gating, and bounded reclaimed-slot hygiene.
- `control_plane`: L1 `PhiLia093 -> Elysia` ZFS root (`ashift=12`, `agents/elysian/vms/`), `ro,nosuid,nodev,noexec` cache flags, loopback key-only Ed25519 SSH policy, and plain-key validation.
- `latch`: absorbing `AtomicM34AuditLatch` (`core`/`loom` dual import gated by `#[cfg(all(test, loom))]`) guaranteeing that any recorded escape or violation clears the clean-seal bit permanently.

## Verification

- Host tests: `cargo test -p elysian-m34-audit`
- Kani (zero `kani::assume`): `cargo kani --manifest-path crates/elysian-m34-audit/Cargo.toml --solver cadical`
- Loom DPOR: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release --locked -p elysian-m34-audit --lib loom_`
- Miri (leak-ON): `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --locked -p elysian-m34-audit --lib`
- Verus standalone: `verus formal/verus/m34_multihop_escape_audit.rs`
