# elysian-relibc-verify

Pure-safe `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency formal verification crate for `elysian-relibc` dynamic loader (`ld_so`), memory/string primitives, ring buffers, and lock-free TLS/once initialization (`DAB-614`).

Part of the **Elysian Systems Stack**: [PhiLia093](https://github.com/tyler274/PhiLia093) | [Elysia](https://github.com/tyler274/Elysia) | [ElyLD](https://github.com/tyler274/ElyLD) | [ElyMalloc](https://github.com/tyler274/ElyMalloc) | [elysian-realm](https://github.com/tyler274/elysian-realm).

## Modules

- `ldso`: ELF dynamic relocation bounds/alignment/overflow validator, `RPATH`/`RUNPATH` traversal and `$ORIGIN` confinement checker, `PT_GNU_RELRO` page-aligned W^X protection verifier, and bounded symbol-versioning matcher.
- `mem_str`: bounded `strlcpy_model`, overlap-rejecting `memcpy_model`, and fixed-capacity ring-buffer overflow-freedom model.
- `tls_once`: lock-free TLS/once-init state machine (`UNINIT -> INITIALIZING -> READY`) with `Acquire`/`Release` ordering and `cfg(loom)`-aware atomics.
- `loom_tests`: Loom DPOR concurrency proofs for `TlsOnceInit`.
- `kani_proofs`: zero-`kani::assume` bounded model checking proofs.

## Usage

```sh
cargo +1.100.1 test --target x86_64-unknown-linux-gnu
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --target x86_64-unknown-linux-gnu
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test --release --target x86_64-unknown-linux-gnu
cargo-kani kani -j --solver cadical --output-format terse
```

## Safety and Verification

- `#![no_std]` (with `std` only under `cfg(any(test, loom))`), `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`.
- Unbounded Verus SMT proofs live in `formal/verus/relibc_ldso_invariants.rs`.

## Links and License

- Repository: https://github.com/tyler274/elysian-realm
- License: MIT OR Apache-2.0.
