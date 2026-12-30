# `elysian-bpf-oracle`

Pure-safe eBPF, Rex, and PCC verifier oracle: selftests/libbpf/scx/aya conformance matrix, proof-carrying-code and FIPS 204 ML-DSA envelope validation, and lock-free differential verifier soundness ledger

## Metadata

- **Repository:** [`tyler274/elysian-realm`](https://github.com/tyler274/elysian-realm)
- **Path:** `crates/elysian-bpf-oracle`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/conformance.rs`
- `src/kani_proofs.rs`
- `src/ledger.rs`
- `src/loom_tests.rs`
- `src/pcc.rs`
- `src/tests.rs`

## Build & Test

```sh
cargo test -p elysian-bpf-oracle
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
