# elysian-forge-ci

Pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`) CI workflow and
runner policy crate for the self-hosted Elysian Realm forge (`DAB-1016`,
`DAB-1012`).

Builds directly on `elysian-forge-schema` (`UntrustedText`, `CiRun`,
`CheckRun`, `CiStatus`) and `elysian-forge-git` (`PreReceiveVerdict`,
`is_protected_ref`, `format_snapshot_name`).

## Modules

- `dag`: `.github/workflows/*.yml` subset parser and native Rust pipeline
  validator with deterministic Kahn topological sorting and cycle detection.
- `auth`: fail-closed owner-only CI authorization gate enforcing canonical
  owner text origin, verified owner actor, accepted pre-receive verdict,
  protected-ref checks, and explicit approval for fork pull requests.
- `runner`: ephemeral Firecracker/QEMU KVM runner lifecycle state machine with
  cancellation-during-cleanup handling, retained-resource tracking on failed
  cleanup, guaranteed teardown invariants, and a lock-free `AtomicRunnerFence`
  verified under Loom DPOR.
- `cas`: Cargo-ZFS CAS mount policy forcing shared CAS datasets read-only,
  rejecting path traversal and protected host path overlaps, and delegating
  ephemeral snapshot naming to `elysian-forge-git`.
- `reporter`: canonical `CiRun` and `CheckRun` batch builder wrapping runner
  summaries in `UntrustedText::from_bot` and aggregating `CiStatus` fail-closed.

## Verification

Formal proofs live in `formal/verus/forge_ci_invariants.rs` (registered via
`formal/proof-manifest.d/w60e-forge-ci.toml`), bounded model checks in
`src/kani_proofs.rs`, and concurrency schedules in `src/loom_tests.rs`.
