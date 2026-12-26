# elysian-m36-audit

Independent Purple-Team `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` security auditor for Milestone M36 workstation & hardening (`DAB-1678`, `DAB-1213`).

## Modules

- `drm_audit`: atomic modesetting plane/CRTC bounds, VRR refresh range invariants, HDR metadata checks, and monotonic `DRM_SYNCOBJ_TIMELINE` wait/signal/transfer ordering.
- `gaming_kvm_audit`: bounded `futex_waitv` vector validation, lock-order-safe `NTSync` batch-wait bounds, and KVM MMIO write `next_rip > rip` + operand-decode `datamatch` invariants.
- `rt_audio_audit`: wait-free SPSC audio ring buffer power-of-2 bounds and sub-2ms quantum validation across 48/96/192 kHz sample rates.
- `hardening_closure`: case-insensitive `rpool` denylist, bounded `active_gen`/`target_gen`, word-bounded HTTP 429 parsing, and safe identifier allowlisting.
- `latch`: absorbing `AtomicM36AuditLatch` (`core`/`loom` dual import gated by `#[cfg(all(test, loom))]`).

## Verification

- Host tests: `cargo test -p elysian-m36-audit`
- Kani (zero `kani::assume`): `cargo kani --manifest-path crates/elysian-m36-audit/Cargo.toml --solver cadical`
- Loom DPOR: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release --locked -p elysian-m36-audit --lib loom_`
- Miri (leak-ON): `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --locked -p elysian-m36-audit --lib`
- Verus standalone: `verus formal/verus/w95e_m36_audit_invariants.rs`
