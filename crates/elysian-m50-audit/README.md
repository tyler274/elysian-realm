# elysian-m50-audit

Independent (`DAB-1213`) soundness and Purple-Team audit harness, clean-cache
`antt-core` policy verifier, zero-GPL/LGPL contamination checker, and Zen 5
`--release` differential benchmark driver covering Milestone `M50.1`-`M50.6`
(`DAB-3420`, Milestone `M50.7`).

## Scope

- Clean-cache `antt-core` enforcement and AnTT trust boundary
  (`elysian-antt-bridge`, `elynix-rattle`).
- Rattle frontend-to-MIR trust boundary, `no_std` target contracts, and Loom
  relaxed-memory complementarity (`elysian-rattle-target`).
- Hardware and firmware formal models: `elysian-x86-model-oracle` (`#6456`),
  `elysian-aarch64-model` (`#6458`), and `elysian-uefi-model` (`#6450`).
- Automated `MIT OR Apache-2.0` / zero-copyleft check across all six M50 crates.

`#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`, zero external dependencies.
See `docs/security/m50-rattle-antt-machine-models-audit.md` and
`docs/benchmarks/m50-rattle-antt-vs-rustc-lean.md`.
