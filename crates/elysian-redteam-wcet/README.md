# elysian-redteam-wcet

Pure-safe, zero-dependency, `#![no_std]` `#![forbid(unsafe_code)]` mitigation
WCET/overhead characterization matrix, monotonic security profile lattice, and
fail-closed red-team exploit-probe oracle for Elysian Realm (`DAB-138`).

## Scope

- Covers all 9 kernel exploit mitigations: `mseal`, `pinsyscalls`, `XOM`,
  `KCFI`, `CET SHSTK`, `Rand-KVA`, `ASI`, `PKU`, and `PAC/BTI/MTE`.
- Defines the strictly monotonic profile lattice:
  `Off < Baseline < Hardened < Maximum`.
- Provides checked ON-vs-OFF WCET/overhead ppm calculations and cumulative
  per-profile budget checks (`MitigationWcetMatrix`).
- Evaluates red-team probes (VMA unseal rejection, unregistered syscall site,
  XOM data read, KCFI type mismatch, shadow-stack mismatch, KVA bleed probe,
  ASI secret-page leak, PKU key mismatch, and PAC/BTI/MTE fault) with
  fail-closed regression reporting whenever an enabled mitigation fails to
  block its probe.

## Verification

```sh
cargo test --manifest-path crates/elysian-redteam-wcet/Cargo.toml
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path crates/elysian-redteam-wcet/Cargo.toml
cargo kani --manifest-path crates/elysian-redteam-wcet/Cargo.toml --solver cadical --output-format terse
```

Unbounded formal invariants live in `formal/verus/mitigation_wcet_invariants.rs`.
