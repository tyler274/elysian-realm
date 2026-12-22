# elynix-build

Pure-safe (`#![forbid(unsafe_code)]`) sandboxed Nix derivation planner,
fixed-output derivation (FOD) verifier, and concurrent build-queue state
machine for ElyNix (`DAB-745`).

## Modules

- `sandbox`: deterministic environment rewriting, non-root namespace spec,
  resource limits, and fail-closed network policy (non-FOD derivations never
  receive network access).
- `fod`: constant-time SHA-256 verification for flat (`sha256`) and recursive
  (`r:sha256`) FOD outputs accepting SRI, Nix base32, and hex encodings.
- `planner`: cycle- and missing-input-checked topological build ordering
  reusing `elynix-drv`.
- `queue`: atomic bounded build-queue slot state machine verified under Loom
  (`LOOM_MAX_PREEMPTIONS=2`).

## Scope Note

This crate models and validates the sandbox specification and build lifecycle
purely in safe Rust. Live Linux `clone3`/seccomp/overlayfs isolation is
tracked as follow-up work under `DAB-764`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
