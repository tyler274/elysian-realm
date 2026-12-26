# elysian-m35-audit

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`, zero-C-dependency
Purple-Team security auditor for Milestone M35 (`DAB-1651`, `DAB-1213`).

## Scope

Consolidates adversarial invariant checks across Wave 94 Phase 1 (`94A`-`94D`):

- `94A` (`elysian-l1-ci-runner`, `nix/modules/l1-selfhosted-ci.nix`): `agents/elysian/ci` dataset confinement, `roCachePaths` traversal/secret exclusion, concurrency/timeout caps
- `94B` (`elysian-degraded-soak`): fail-closed OOM quota, link-flap fencing (`<= 8`), monotonic non-regression ratchet
- `94C` (`elysian-release-guard::crates_io_burst`): burst size `1..=5`, `retry-after` clamping `1..=3600`, in-memory token bounds `8..=256`
- `94D` (`elysian-cutover-preflight`): zero-mutation `BootNext` fallback preservation, case-insensitive `rpool`/`/boot` pool denylist, bounded `org.elysian:gen` rollback checks, Secure Boot + TPM2 PCR quote gating

## Verification

- Verus standalone proof: `formal/verus/m35_audit_invariants.rs`
- Proof manifest: `formal/proof-manifest.d/w94e-m35-audit.toml` (`model-bound`, `unbound=0`)
- Kani harnesses (zero `kani::assume`): `cargo kani --manifest-path crates/elysian-m35-audit/Cargo.toml --solver cadical`
- Loom DPOR: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release -p elysian-m35-audit`
- Miri strict-provenance Tree Borrows: `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-m35-audit`
