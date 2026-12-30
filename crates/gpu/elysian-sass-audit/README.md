# elysian-sass-audit

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`, zero-C-dependency
Purple-Team security auditor for the Milestone M33 clean-room SASS binary
translator stack (`DAB-1609`, `DAB-1213`).

## Scope

Audits invariants across:

- `elysian-cubin-elf` (ELF64/fatbin truncation, `.nv.info`/constant-bank bounds, LZ4/Zstd compression bombs)
- `elysian-sass-ir` and `elysian-sass-decode` (16-byte alignment, stream cap, fail-closed unknown opcode tags)
- `elysian-sass-lift` (`BSSY`/`BSYNC` structured CFG depth `<= 64`, `Workgroup` and `PhysicalStorageBuffer64` BDA bounds)
- `elysian-sass-opt` (`MAX_OPT_INSTRS = 16_384` instruction bound)
- `elysian-cuda-ml-libs` (`NCCL_MAX_RANKS = 64`, `NCCL_MAX_ELEMENTS = 1_048_576`)

## Verification

- Verus standalone proof: `formal/verus/sass_translator_security.rs`
- Proof manifest: `formal/proof-manifest.d/w91c-sass-audit.toml` (`model-bound`, `unbound=0`)
- Kani harnesses (zero `kani::assume`): `cargo kani --manifest-path crates/elysian-sass-audit/Cargo.toml --solver cadical`
- Loom DPOR: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release -p elysian-sass-audit`
- Miri strict-provenance Tree Borrows: `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-sass-audit`
