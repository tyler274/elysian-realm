# `elynix-typed-audit`

Clean-room (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`) security audit,
adversarial regression harness, and Zen 5 `--release` benchmark driver for
Milestone M48 (`DAB-3296`, independent separation-of-duties review of
`M48.1`-`M48.4`).

## Scope

- Exercises `elynix-typed-ir` (`M48.1`), `elynix-rs-dsl` (`M48.2`),
  `elynix-dep` (`M48.3`), and `elynix-hs` (`M48.4`) against adversarial inputs:
  IFD bypass, `M28.6` PCI denylist, protected host mounts, bare `"/"`, argument
  overflow, dependency cycles, layout-parser bombs, NbE gas exhaustion, QTT
  multiplicity violations, row-label collisions, LSP header/ID smuggling,
  malformed JSON IR bombs, GHC CLI flag injection, and differential `.drv`
  hash verification against `tests/typed-elynix-drv-oracle.json`.
- Zero external runtime dependencies, zero C dependencies, zero GHC binaries.

## Verification

- `cargo test --manifest-path crates/elynix/Cargo.toml -p elynix-typed-audit`
- `cargo run --release --manifest-path crates/elynix/Cargo.toml -p elynix-typed-audit --example bench_typed_elynix`
