# xtask

Zero-dependency, `#![forbid(unsafe_code)]` pure-Rust workspace verification,
dual-mode proof discovery, ratchet check, and pre-commit hook installer for
`tyler274/elysian-realm` (`DAB-3493`, Milestone `M63.1`).

## Commands

- `cargo run --offline -p xtask -- check`
  Runs dual-mode proof manifest discovery (`formal/proof-manifest.toml`,
  `formal/proof-manifest.d/*.toml`, and `crates/**/proofs/manifest.toml`),
  verifies referenced proof files and target paths exist on disk, validates
  `formal/proof-ratchet.json`, verifies subcrate `README.md` presence, and
  checks for unexpected `kani::assume` / Verus escapes outside `crates/xtask/`.
- `cargo run --offline -p xtask -- proofs verify [--verus] [--lean] [--kani] [--loom] [--miri]`
  Runs the same manifest and ratchet checks, then optionally invokes the
  requested external proof/concurrency tools.
- `cargo run --offline -p xtask -- hooks install [--dry-run] [--force]`
  Previews or installs a POSIX `sh` pre-commit hook running
  `cargo run --offline -p xtask -- check`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
