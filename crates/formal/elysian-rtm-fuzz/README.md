# elysian-rtm-fuzz

Standalone `#![no_std]`, `#![forbid(unsafe_code)]` crate providing:

- **Safety-critical RTM completeness verifier** supporting `DO-178C`,
  `ISO 26262`, `IEC 61508`, and `AMC 20-193` traceability matrices with
  fail-closed rejection of unverified or waived `High`/`Catastrophic` items.
- **`.elysiatrace` (`ELYSIATRC1`) crash parser, monotonic minimizer, and
  lock-free corpus promoter** using write-once atomic digest slots.

## Verification

```sh
cargo +1.100.1 fmt --all -- --check
cargo +1.100.1 clippy --all-targets -- -D warnings
cargo +1.100.1 test --lib
MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test --lib
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test --release --lib
cargo-kani --solver cadical --output-format=terse
```

Unbounded SMT proofs live at `formal/verus/rtm_fuzz_promoter_invariants.rs`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
