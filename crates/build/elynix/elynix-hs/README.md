# elynix-hs

Clean-room, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` optional GHC
9.12+ Haskell interop bridge and cross-frontend differential `.drv` hash oracle
for `elynix` (`DAB-3295`, Milestone M48.4).

## Features

- **Strict wire schema (`elynix-typed-module/v1`)**: deterministic pure-Rust
  JSON serializer and bounded parser for `elynix_typed_ir::TypedModule`,
  rejecting duplicate keys, unknown fields, trailing data, control bytes, and
  oversized payloads (`MAX_WIRE_BYTES = 262144`, `MAX_JSON_DEPTH = 32`).
- **Optional GHC 9.12+ bridge**: opt-in live subprocess runner with
  `env_clear()` (zero ambient environment leakage), path confinement checks,
  bounded wall time (`MAX_GHC_TIMEOUT_MS = 30000`) with timeout reaping, and
  bounded stdout/stderr capture. Core CI remains 100% GHC-free and reports
  `ToolchainOptional` when GHC is absent.
- **Cross-frontend differential `.drv` hash oracle**: verifies byte-identical
  canonical ATerm output and SHA-256 digests across `elynix-lang` /
  `elynix-eval`, `elynix-rs-dsl`, `elynix-dep`, and `elynix-hs` against the
  committed golden file `tests/typed-elynix-drv-oracle.json`.
- **Concurrency**: lock-free absorbing `AtomicOracleLatch` verified under Loom
  DPOR (`#[cfg(all(test, loom))]`).

## License

Dual-licensed under `MIT OR Apache-2.0`.
