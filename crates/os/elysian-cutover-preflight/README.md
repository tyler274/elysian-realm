# elysian-cutover-preflight

Pure-safe `#![no_std]` + `alloc` zero-mutation cutover pre-flight verifier for the 3-device Elysian matrix (`CyreneDesktop`, `Laptop`, `Arm64Tablet`).

## Modules

- `policy`: Secure Boot PK/KEK/db and signed UKI/TPM2 quote checks, single-shot `BootNext` fallback invariants, ZFS `org.elysian:gen` rollback and M28.6 pool denylist guards, 3-device readiness matrix, and lock-free absorbing `AtomicCutoverLatch`.

## Safety and Verification

- `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]` with zero external runtime dependencies and zero `/boot` or host mutations.
- Formal proofs live in `formal/verus/cutover_preflight_policy.rs` (`formal/proof-manifest.d/w94d-cutover-preflight.toml`), `src/kani_proofs.rs`, and `src/loom_tests.rs`.
- Physical firmware enrollment and live 3-device hardware cutover remain `[hardware-blocked]` until operator opt-in.
