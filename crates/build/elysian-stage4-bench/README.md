# elysian-stage4-bench

Pure-safe `#![no_std]` Tier 3 differential Linux 7.4 vs Elysia benchmark, telemetry, latency histogram, mitigation matrix, and Book/Paper `P1`-`P8` table emitter.

Part of the **Elysian Systems Stack**: [PhiLia093](https://github.com/tyler274/PhiLia093) | [Elysia](https://github.com/tyler274/Elysia) | [ElyLD](https://github.com/tyler274/ElyLD) | [ElyMalloc](https://github.com/tyler274/ElyMalloc) | [elysian-realm](https://github.com/tyler274/elysian-realm).

## Usage

```sh
cargo run -p elysian-stage4-bench -- plan
cargo run -p elysian-stage4-bench -- self-test
cargo run -p elysian-stage4-bench -- emit-json
cargo run -p elysian-stage4-bench -- emit-markdown
```

Covers Zen 5 PMU/IBS integer telemetry, `ElyMalloc` vs `mimalloc`/`glibc`, `ElyLD` vs `mold`/`lld`, NVMe ZFS workloads, zero-alloc logarithmic hard-RT latency histograms (`p50`/`p99`/`p99.9`/`p99.99`/`max WCET`), and named mitigation profiles (`strict`, `balanced`, `performance`, `rt-deterministic`). Unrun bare-metal rows are explicitly tagged `synthetic-offline` / `skipped:hardware-required`.

## Safety and Verification

- `#![no_std]` library and `#![forbid(unsafe_code)]` with zero external dependencies.
- Verified with host unit tests, strict-provenance Miri Tree Borrows, and zero-`kani::assume` Kani/CBMC harnesses.

## Links and License

- Repository: https://github.com/tyler274/elysian-realm
- Companion harness: `nix/packages/stage4-bench/`
- License: MIT OR Apache-2.0.
