# `elygit-tap-harness`

Strict zero-C TAP 13/14 parser, upstream Git `t/*.sh` conformance suite catalog
and monotonic ratchet, differential `git` vs ElyGit runner, and fail-closed
ElyOS self-hosting cutover readiness gate (`M17.5`, `DAB-1054`, `DAB-1049`).

## Security and Dependency Guarantees

- `#![forbid(unsafe_code)]`
- `#![warn(missing_docs)]`
- Zero external runtime dependencies (depends only on `elygit-core`,
  `elygit-merge`, and `elygit-transport`; `loom` is dev-only under `cfg(loom)`).
- Audited by `xtask check-zero-c-deps`.

## Modules

- `tap`: Strict zero-panic TAP 13/14 parser, summary calculator, and TAP 14
  formatter.
- `catalog`: Canonical upstream Git `t/*.sh` suite family catalog (with honest
  `skipped`/`xfail` tracking for unexecuted upstream shell scripts) and
  monotonic pass-rate ratchet comparison.
- `cutover`: Fail-closed ElyOS self-hosting cutover readiness gate (zero-C
  deps, ED25519 SSH signing, DCO sign-off, strict `fsck`, TAP pass-rate floor,
  zero failures, zero `Bail out!`) plus lock-free absorbing
  `AtomicCutoverLedger`.
- `runner`: Differential probe runner comparing host `git` against
  `elygit-core`, `elygit-merge`, and `elygit-transport` (and optionally an
  `elygit` binary) and emitting strict TAP 14 output.

## Verification

```sh
cargo +1.100.1 clippy --locked -p elygit-tap-harness --all-targets -- -D warnings
cargo +1.100.1 test --locked -p elygit-tap-harness
RUSTDOCFLAGS="-D warnings -D rustdoc::broken_intra_doc_links" \
  cargo +1.100.1 doc -p elygit-tap-harness --no-deps
LOOM_MAX_PREEMPTIONS=2 RUSTFLAGS="--cfg loom" \
  cargo +1.100.1 test --locked -p elygit-tap-harness --lib --release
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
  cargo +nightly miri test --locked -p elygit-tap-harness --lib
cargo +nightly kani -p elygit-tap-harness --solver cadical --output-format=terse -j
cargo test --offline -p xtask batch3::tests::elygit_tap_ratchet
cargo run --offline -p xtask -- elygit-tap-ratchet --baseline formal/elygit-tap-ratchet.json
```
