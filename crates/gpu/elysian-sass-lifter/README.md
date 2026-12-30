# `elysian-sass-lifter`

Clean-room pure-safe NVIDIA fatbin/cubin inspector, SASS sm_75..sm_90 decoder, and deterministic IR-to-SPIR-V lifter prototype

## Metadata

- **Repository:** [`tyler274/elysian-realm`](https://github.com/tyler274/elysian-realm)
- **Path:** `crates/elysian-sass-lifter`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/cubin.rs`
- `src/fatbin.rs`
- `src/kani_proofs.rs`
- `src/lift.rs`
- `src/sass.rs`

## Build & Test

```sh
cargo test -p elysian-sass-lifter
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
