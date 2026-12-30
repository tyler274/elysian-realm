# elysian-sass-opt

Clean-room, pure-Rust, `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`,
`#![warn(missing_docs)]` SASS optimizer built on `elysian-sass-ir` (`DAB-1607`).
Licensed `MIT OR Apache-2.0` with zero external runtime dependencies beyond
`elysian-sass-ir` and zero NVIDIA decrypted opcode tables or vendor blobs.

## Passes

- **`dead_scoreboard`**: Strips unwaited write/read barrier indices (`0..=5 -> NO_BARRIER`)
  and clears wait-mask bits for barriers that are never written.
- **`imad_fold`**: Constant-folds and strength-reduces unconditional `IMAD` /
  `IADD3` address-calculation idioms (`* 0`, `* 1`, all-immediate folding).
- **`pred_select`**: Fuses adjacent complementary `@P MOV Rd, Ra` /
  `@!P MOV Rd, Rb` pairs into unconditional `SEL Rd, Ra, Rb, P` and folds
  same-arm `SEL Rd, Ra, Ra, P` into `MOV Rd, Ra`.
- **`warp_reduce`**: Recognizes 5-step descending butterfly/down-shift warp
  reduction trees (`stride = 16, 8, 4, 2, 1`, `SHFL` + `IADD3`/`FADD`) with
  deterministic 32-lane algebraic equivalence evaluators.
- **`latch`**: Single-word lock-free `AtomicSassOptLatch` with permanent
  absorbing fault flag (`#[cfg(all(test, loom))]`).

## Verification

```sh
cargo +1.100.1 test -p elysian-sass-opt
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test --release -p elysian-sass-opt --lib loom_tests
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-sass-opt --test sass_opt_tests
RUSTUP_TOOLCHAIN=1.100.1 cargo kani -p elysian-sass-opt --solver cadical --output-format terse -j
```
